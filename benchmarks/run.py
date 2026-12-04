"""Run the same open-loop HTTP load against NGINX and Ferrum."""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
from urllib.parse import urlsplit


DIRECTORY = Path(__file__).resolve().parent
PROTOCOLS = {"h1": "HTTP/1.1", "h2": "HTTP/2.0"}
METRICS = (
    "successful_rps", "failure_fraction", "failed", "dropped", "schedule_delta",
    "protocol_mismatches",
    "p50_ms", "p95_ms", "p99_ms", "downstream_tcp_connects",
)


def positive_int(value):
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def target_url(value):
    url = urlsplit(value)
    if (url.scheme not in {"http", "https"} or not url.hostname or url.username
            or url.password or url.path not in {"", "/"} or url.query or url.fragment):
        raise argparse.ArgumentTypeError("expected an HTTP(S) origin without credentials")
    return value.rstrip("/")


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def k6_run(args, url, phase, seconds, directory):
    file = directory / f"{phase}.json"
    env = {name: value for name, value in os.environ.items() if not name.startswith("K6_")}
    # The local target and the separate load generator use direct connections.
    env.update({"NO_PROXY": "*", "no_proxy": "*"})
    if args.protocol == "h1":
        godebug = [setting for setting in env.get("GODEBUG", "").split(",")
                   if setting and not setting.startswith("http2client=")]
        env["GODEBUG"] = ",".join([*godebug, "http2client=0"])
    env.update({
        "BENCH_URL": url,
        "BENCH_PROTOCOL": PROTOCOLS[args.protocol],
        "BENCH_ROUTES": str(args.routes),
        "BENCH_BYTES": str(args.bytes),
        "BENCH_VUS": str(args.vus),
        "BENCH_SECONDS": str(seconds),
        "BENCH_RPS": str(args.rps),
        "BENCH_KEEPALIVE": args.keepalive,
        "BENCH_SUMMARY": str(file),
    })
    with (directory / f"{phase}.log").open("w") as log:
        result = subprocess.run(
            [args.k6, "run", "--quiet", str(DIRECTORY / "http.js")],
            env=env, stdout=log, stderr=subprocess.STDOUT, timeout=seconds + 30,
        )
    if result.returncode:
        raise RuntimeError(f"k6 failed; see {log.name}")
    return json.loads(file.read_text())["metrics"]


def measurement(metrics, rps, seconds):
    def count(name):
        return int(metrics.get(name, {}).get("values", {}).get("count", 0))

    successful = count("benchmark_successful")
    completed = count("benchmark_completed")
    failed = completed - successful
    dropped = count("dropped_iterations")
    latency = metrics.get("http_req_duration", {}).get("values", {})
    return {
        "offered_rps": rps,
        "successful_rps": successful / seconds,
        "successful": successful,
        "completed": completed,
        "failed": failed,
        "failure_fraction": failed / completed if completed else None,
        "dropped": dropped,
        "schedule_delta": completed + dropped - rps * seconds,
        "protocol_mismatches": count("benchmark_protocol_mismatches"),
        "p50_ms": latency.get("med"),
        "p95_ms": latency.get("p(95)"),
        "p99_ms": latency.get("p(99)"),
        "downstream_tcp_connects": count("benchmark_new_downstream_connections"),
    }


def aggregate(runs):
    result = {}
    for metric in METRICS:
        values = [run[metric] for run in runs if run[metric] is not None]
        if values:
            result[metric] = {
                "median": statistics.median(values),
                "min": min(values),
                "max": max(values),
            }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=target_url)
    parser.add_argument("--ferrum", required=True, type=target_url)
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--rps", required=True, type=positive_int)
    parser.add_argument("--vus", type=positive_int, default=128)
    parser.add_argument("--bytes", type=int, choices=[1024, 1048576], default=1024)
    parser.add_argument("--routes", type=positive_int, default=1)
    parser.add_argument("--protocol", choices=PROTOCOLS, default="h1")
    parser.add_argument("--keepalive", choices=["on", "off"], default="on")
    parser.add_argument("--warmup", type=positive_int, default=60, metavar="SECONDS")
    parser.add_argument("--duration", type=positive_int, default=180, metavar="SECONDS")
    parser.add_argument("--repeat", type=positive_int, default=5)
    parser.add_argument("--k6", default="k6")
    parser.add_argument("--artifact", type=Path, action="append", default=[],
                        help="Copy a config or environment record into the results.")
    args = parser.parse_args()
    if urlsplit(args.nginx).scheme != urlsplit(args.ferrum).scheme:
        parser.error("NGINX and Ferrum must use the same URL scheme")
    if args.protocol == "h2" and urlsplit(args.nginx).scheme != "https":
        parser.error("HTTP/2 requires TLS for ALPN")

    k6 = shutil.which(args.k6)
    if k6 is None:
        parser.error("k6 executable not found")
    args.k6 = str(Path(k6).resolve())
    args.results = args.results.resolve()
    args.results.mkdir(parents=True)
    if args.artifact:
        artifacts = args.results / "artifacts"
        artifacts.mkdir()
        for index, path in enumerate(args.artifact, start=1):
            shutil.copyfile(path, artifacts / f"{index:02d}-{path.name}")
    k6_version = subprocess.check_output([args.k6, "version"], text=True).strip()
    write_json(args.results / "environment.json", {
        "platform": platform.platform(),
        "k6_version": k6_version,
        "options": {key: str(value) if isinstance(value, Path) else value
                    for key, value in vars(args).items() if key != "artifact"},
        "artifacts": [str(path) for path in args.artifact],
    })

    runs = {"nginx": [], "ferrum": []}
    for index in range(1, args.repeat + 1):
        order = ("nginx", "ferrum") if index % 2 == 1 else ("ferrum", "nginx")
        for target in order:
            directory = args.results / f"{index:02d}-{target}"
            directory.mkdir()
            url = getattr(args, target)
            print(f"Run {index}/{args.repeat} {target} {url}", flush=True)
            warmup = measurement(k6_run(args, url, "warmup", args.warmup, directory),
                                 args.rps, args.warmup)
            if warmup["protocol_mismatches"] or warmup["successful_rps"] == 0:
                raise SystemExit(f"Warm-up received no valid replies or used the wrong protocol. See {directory}")
            run = measurement(k6_run(args, url, "measurement", args.duration, directory),
                              args.rps, args.duration)
            write_json(directory / "result.json", run)
            runs[target].append(run)
    write_json(args.results / "summary.json", {
        target: aggregate(results) for target, results in runs.items()
    })
    if any(run["protocol_mismatches"] for results in runs.values() for run in results):
        raise SystemExit("Measured responses used the wrong protocol. Inspect the saved results.")


if __name__ == "__main__":
    main()
