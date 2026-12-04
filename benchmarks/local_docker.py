"""Indicative local benchmark: Ferrum vs NGINX in containers on ONE shared docker VM.

NON-AUTHORITATIVE. Everything (load generator, both gateways, fixture upstream) shares
one VM and one hypervisor, so results only show relative order of magnitude. They must
not be quoted as production performance (PRD).

Usage: python3 benchmarks/local_docker.py --ferrum-image IMAGE --out DIR [--quick]
Containers and the network created here are removed on exit.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
NET = "ferrum-bench-net"
NAMES = {"upstream": "ferrum-bench-upstream", "nginx": "ferrum-bench-nginx", "ferrum": "ferrum-bench-ferrum"}
RUNNER = "ferrum-bench-runner:local"
UPSTREAM = "ferrum-bench-fixture:local"
# Pinned CPUs on the 6-vCPU VM: upstream 0-1, nginx 2, ferrum 3, load generator 4-5.
CPUSETS = {"upstream": "0,1", "nginx": "2", "ferrum": "3", "runner": "4,5"}


def docker(*args, check=True, capture=True):
    result = subprocess.run(["docker", *args], text=True, capture_output=capture)
    if check and result.returncode:
        sys.exit(f"docker {' '.join(args[:3])} failed: {result.stderr.strip()}")
    return result.stdout.strip() if capture else ""


def cleanup():
    for name in NAMES.values():
        docker("rm", "-f", name, check=False)
    docker("network", "rm", NET, check=False)


def cpu_usec(name):
    text = docker("exec", name, "cat", "/sys/fs/cgroup/cpu.stat")
    return next(int(line.split()[1]) for line in text.splitlines() if line.startswith("usage_usec"))


def mem_bytes(name):
    return int(docker("exec", name, "cat", "/sys/fs/cgroup/memory.current"))


def rss_kib(name, process):
    out = docker("exec", name, "sh", "-c", f"for p in /proc/[0-9]*; do grep -q '^Name:.*{process}' $p/status 2>/dev/null && awk '/VmRSS/{{print $2}}' $p/status; done; true")
    return sum(int(x) for x in out.split()) if out else 0


def render_configs(directory, routes, ferrum_address, nginx_address):
    directory.mkdir(parents=True, exist_ok=True)
    nginx = (HERE / "nginx.conf").read_text().replace("127.0.0.1:9000", nginx_address)
    # Plain HTTP only: drop the TLS listener, which needs certificates.
    nginx = "\n".join(line for line in nginx.splitlines()
                      if "8443" not in line and "ssl" not in line and "http2" not in line)
    (directory / "nginx.conf").write_text(nginx + "\n")
    ferrum = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": "0.0.0.0:8081", "protocol": "http"}],
        "routes": [{"id": f"r{n}", "listener": "http", "host": "*", "pathPrefix": f"/route-{n}",
                    "upstream": "fixture", "timeoutMs": 5000} for n in range(routes)],
        "upstreams": [{"id": "fixture", "endpoints": [{"address": ferrum_address, "weight": 1}]}],
    }
    (directory / "ferrum.yaml").write_text(json.dumps(ferrum, indent=2) + "\n")


SCENARIOS = [
    # name, bytes, rps, vus, keepalive
    ("1k-ka-1500rps", 1024, 1500, 64, "on"),
    ("1k-ka-4000rps", 1024, 4000, 128, "on"),
    ("1m-ka-100rps", 1048576, 100, 64, "on"),
    ("1k-nokeepalive-800rps", 1024, 800, 128, "off"),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ferrum-image", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--routes", type=int, default=10)
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument("--duration", type=int, default=30)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--quick", action="store_true", help="smoke: 1 scenario, 3 s runs, 1 repeat")
    args = parser.parse_args()
    if args.quick:
        args.warmup, args.duration, args.repeat = 2, 3, 1
    scenarios = SCENARIOS[:1] if args.quick else SCENARIOS
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    conf = out / "conf"

    cleanup()
    try:
        docker("build", "-q", "-t", UPSTREAM, "-f", str(HERE / "Dockerfile.upstream"), str(HERE))
        docker("build", "-q", "-t", RUNNER, "-f", str(HERE / "Dockerfile.runner"), str(HERE))
        docker("network", "create", NET)
        docker("run", "-d", "--name", NAMES["upstream"], "--network", NET, "--cpuset-cpus", CPUSETS["upstream"],
               UPSTREAM, "-listen", "0.0.0.0:9000")
        # Ferrum endpoints must be IP literals; NGINX gets the same address for parity.
        ip = docker("inspect", "-f", "{{(index .NetworkSettings.Networks \"%s\").IPAddress}}" % NET, NAMES["upstream"])
        render_configs(conf, args.routes, f"{ip}:9000", f"{ip}:9000")
        docker("run", "-d", "--name", NAMES["nginx"], "--network", NET, "--cpuset-cpus", CPUSETS["nginx"],
               "--cpus", "1", "--memory", "1g", "-v", f"{conf}/nginx.conf:/etc/nginx/nginx.conf:ro",
               "nginx:alpine", "nginx", "-c", "/etc/nginx/nginx.conf")
        docker("run", "-d", "--name", NAMES["ferrum"], "--network", NET, "--cpuset-cpus", CPUSETS["ferrum"],
               "--cpus", "1", "--memory", "1g", "--read-only", "-v", f"{conf}/ferrum.yaml:/etc/ferrum/ferrum.yaml:ro",
               args.ferrum_image)
        time.sleep(5)
        env = {
            "docker_version": docker("version", "--format", "{{.Server.Version}}"),
            "kernel": docker("run", "--rm", "alpine", "uname", "-r"),
            "cpus": docker("info", "--format", "{{.NCPU}} CPUs, {{.MemTotal}} bytes"),
            "cpusets": CPUSETS, "nginx_image": docker("inspect", "-f", "{{.Image}}", NAMES["nginx"]),
            "ferrum_image": args.ferrum_image,
            "nginx_version": docker("exec", NAMES["nginx"], "nginx", "-v") if False else "nginx:alpine",
            "args": {k: str(v) for k, v in vars(args).items()},
        }
        (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")

        report = []
        for name, size, rps, vus, keepalive in scenarios:
            directory = out / name
            before = {t: cpu_usec(NAMES[t]) for t in ("nginx", "ferrum")}
            docker("run", "--rm", "--name", "ferrum-bench-runner", "--network", NET, "--cpuset-cpus", CPUSETS["runner"],
                   "-v", f"{out}:/results", RUNNER,
                   "--nginx", f"http://{NAMES['nginx']}:8080", "--ferrum", f"http://{NAMES['ferrum']}:8081",
                   "--rps", str(rps), "--vus", str(vus), "--bytes", str(size), "--routes", str(args.routes),
                   "--keepalive", keepalive, "--warmup", str(args.warmup), "--duration", str(args.duration),
                   "--repeat", str(args.repeat), "--results", f"/results/{name}", capture=False)
            after = {t: cpu_usec(NAMES[t]) for t in ("nginx", "ferrum")}
            summary = json.loads((directory / "summary.json").read_text())
            requests = {}
            for target in ("nginx", "ferrum"):
                total = 0
                for run in sorted(directory.glob(f"*-{target}")):
                    for phase in ("warmup", "measurement"):
                        data = json.loads((run / f"{phase}.json").read_text())["metrics"]
                        total += int(data.get("benchmark_successful", {}).get("values", {}).get("count", 0))
                requests[target] = total
            entry = {"scenario": name, "bytes": size, "offered_rps": rps, "vus": vus, "keepalive": keepalive,
                     "summary": summary}
            for target in ("nginx", "ferrum"):
                used = after[target] - before[target]
                entry[f"{target}_cpu_us_per_successful_request"] = round(used / requests[target], 1) if requests[target] else None
            entry["rss_after_kib"] = {"nginx": rss_kib(NAMES["nginx"], "nginx"), "ferrum": rss_kib(NAMES["ferrum"], "ferrum")}
            report.append(entry)
            print(json.dumps({"scenario": name, "cpu_us_per_req": [entry["nginx_cpu_us_per_successful_request"], entry["ferrum_cpu_us_per_successful_request"]]}), flush=True)
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    except BaseException:
        for name in NAMES.values():
            print(f"--- logs {name}", file=sys.stderr)
            print(docker("logs", "--tail", "20", name, check=False), file=sys.stderr)
        raise
    finally:
        cleanup()


if __name__ == "__main__":
    main()
