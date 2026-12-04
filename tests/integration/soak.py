"""Run a bounded local soak and emit JSON lines with RSS samples and request totals."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import signal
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
    requests = errors = retries = 0
    with closing(HTTPConnection(HOST, port, timeout=2)) as connection:
        while not stop.is_set():
            start = monotonic()
            # An idempotent GET on a reused connection may be retried once, as
            # any HTTP client does when the peer closed an idle keep-alive.
            for attempt in (0, 1):
                try:
                    connection.request("GET", "/echo", headers={"Host": "localhost"})
                    response = connection.getresponse()
                    if response.read() != b"soak" or response.status != 200:
                        errors += 1
                    break
                except (OSError, HTTPException):
                    connection.close()
                    if attempt:
                        errors += 1
                    else:
                        retries += 1
            requests += 1
            stop.wait(max(0, delay - (monotonic() - start)))
    return requests, errors, retries


def soak(binary, config_path, port, duration, workers, rate, period, reload_period=0, config=None):
    stop = Event()
    with gateway(binary, config_path, port, quiet=True) as process, ThreadPoolExecutor(max_workers=workers) as executor:
        initial = peak = rss_kib(process.pid)
        start = monotonic()
        reloads = 0
        next_reload = reload_period
        workers_running = [
            executor.submit(send_requests, port, workers / rate, stop) for _ in range(workers)
        ]
        try:
            while (elapsed := monotonic() - start) < duration:
                if process.poll() is not None:
                    raise RuntimeError(f"gateway exited during soak with status {process.returncode}")
                if reload_period and elapsed >= next_reload:
                    # Alternate the endpoint weight so every SIGHUP applies a real config change.
                    reloads += 1
                    next_reload += reload_period
                    config["upstreams"][0]["endpoints"][0]["weight"] = 1 + reloads % 2
                    replace_config(config_path, config)
                    process.send_signal(signal.SIGHUP)
                current = rss_kib(process.pid)
                peak = max(peak, current)
                print(json.dumps({"elapsed_s": round(elapsed, 3), "rss_kib": current}), flush=True)
                stop.wait(min(period, duration - elapsed))
        finally:
            stop.set()
        totals = [worker.result(timeout=3) for worker in workers_running]
        completed = sum(item[0] for item in totals)
        errors = sum(item[1] for item in totals)
        retried = sum(item[2] for item in totals)
        end = rss_kib(process.pid)
        print(json.dumps({
            "duration_s": round(monotonic() - start, 3),
            "workers": workers,
            "target_rps": rate,
            "requests": completed,
            "errors": errors,
            "reloads": reloads,
            "keepalive_retries": retried,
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
    parser.add_argument("--reload-seconds", type=int, default=0,
                        help="send SIGHUP with a changed config every N seconds (0 disables)")
    args = parser.parse_args()

    with TemporaryDirectory() as temporary, fixture("soak") as backend:
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            gateway_port = listener.getsockname()[1]
        config_path = Path(temporary) / "ferrum.yaml"
        config = {
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": [{"name": "http", "bind": f"{HOST}:{gateway_port}", "protocol": "http"}],
            "routes": [{
                "id": "echo", "listener": "http", "host": "localhost",
                "pathPrefix": "/echo", "upstream": "echo",
            }],
            "upstreams": [{
                "id": "echo", "endpoints": [{"address": f"{HOST}:{backend.server_port}", "weight": 1}],
            }],
        }
        replace_config(config_path, config)
        return soak(
            args.binary.resolve(strict=True), config_path, gateway_port,
            args.seconds, args.workers, args.rate, args.sample_seconds,
            args.reload_seconds, config,
        )


if __name__ == "__main__":
    raise SystemExit(main())
