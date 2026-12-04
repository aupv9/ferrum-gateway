"""Run a bounded local soak and emit JSON lines with RSS samples and request totals."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic

from failure_smoke import fixture, gateway, replace_config
from pingora_smoke import HOST


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def rss_kib(pid):
    output = subprocess.check_output(
        ["ps", "-o", "rss=", "-p", str(pid)], text=True, timeout=3,
    )
    return int(output.strip())


def send_requests(port, delay, stop):
    requests = errors = 0
    with closing(HTTPConnection(HOST, port, timeout=2)) as connection:
        while not stop.is_set():
            start = monotonic()
            try:
                connection.request("GET", "/echo", headers={"Host": "localhost"})
                response = connection.getresponse()
                if response.read() != b"soak" or response.status != 200:
                    errors += 1
            except (OSError, HTTPException):
                connection.close()
                errors += 1
            requests += 1
            stop.wait(max(0, delay - (monotonic() - start)))
    return requests, errors


def soak(binary, config_path, port, duration, workers, rate, period):
    stop = Event()
    with gateway(binary, config_path, port, quiet=True) as process, ThreadPoolExecutor(max_workers=workers) as executor:
        initial = peak = rss_kib(process.pid)
        start = monotonic()
        workers_running = [
            executor.submit(send_requests, port, workers / rate, stop) for _ in range(workers)
        ]
        try:
            while (elapsed := monotonic() - start) < duration:
                if process.poll() is not None:
                    raise RuntimeError(f"gateway exited during soak with status {process.returncode}")
                current = rss_kib(process.pid)
                peak = max(peak, current)
                print(json.dumps({"elapsed_s": round(elapsed, 3), "rss_kib": current}), flush=True)
                stop.wait(min(period, duration - elapsed))
        finally:
            stop.set()
        totals = [worker.result(timeout=3) for worker in workers_running]
        completed = sum(requests for requests, _ in totals)
        errors = sum(errors for _, errors in totals)
        end = rss_kib(process.pid)
        print(json.dumps({
            "duration_s": round(monotonic() - start, 3),
            "workers": workers,
            "target_rps": rate,
            "requests": completed,
            "errors": errors,
            "initial_rss_kib": initial,
            "peak_rss_kib": max(peak, end),
            "final_rss_kib": end,
        }), flush=True)
        return int(completed == 0 or errors * 1_000 >= completed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--seconds", type=positive, default=60)
    parser.add_argument("--workers", type=positive, default=4)
    parser.add_argument("--rate", type=positive, default=100)
    parser.add_argument("--sample-seconds", type=positive, default=5)
    args = parser.parse_args()

    with TemporaryDirectory() as temporary, fixture("soak") as backend:
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            gateway_port = listener.getsockname()[1]
        config_path = Path(temporary) / "ferrum.yaml"
        replace_config(config_path, {
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": [{"name": "http", "bind": f"{HOST}:{gateway_port}", "protocol": "http"}],
            "routes": [{
                "id": "echo", "listener": "http", "host": "localhost",
                "pathPrefix": "/echo", "upstream": "echo",
            }],
            "upstreams": [{
                "id": "echo", "endpoints": [{"address": f"{HOST}:{backend.server_port}", "weight": 1}],
            }],
        })
        return soak(
            args.binary.resolve(strict=True), config_path, gateway_port,
            args.seconds, args.workers, args.rate, args.sample_seconds,
        )


if __name__ == "__main__":
    raise SystemExit(main())
