"""Startup readiness, bind failure and the single shutdown deadline (security-review blockers 3 and 4).

Usage: python3 tests/integration/lifecycle_smoke.py target/debug/ferrum
"""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from failure_smoke import config, fixture, gateway, get, replace_config
from health_smoke import eventually
from pingora_smoke import HOST


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def environment(**overrides):
    env = os.environ.copy()
    env.pop("FERRUM_METRICS_ADDR", None)
    env.update(overrides)
    return env


def check_bind_failures(binary, directory):
    """A required listener or the operations listener on an occupied port aborts startup."""
    for occupied_role in ("listener", "operations"):
        with socket.socket() as occupied:
            occupied.bind((HOST, 0))
            occupied.listen()
            busy = occupied.getsockname()[1]
            port, metrics = (busy, free_port()) if occupied_role == "listener" else (free_port(), busy)
            path = directory / f"bind-{occupied_role}.yaml"
            replace_config(path, config(port, 1, 1, 1))
            started = monotonic()
            result = subprocess.run(
                [binary, "run", path], env=environment(FERRUM_METRICS_ADDR=f"{HOST}:{metrics}"),
                capture_output=True, text=True, timeout=10,
            )
            assert result.returncode != 0 and f"{HOST}:{busy}" in result.stderr, result.stderr
            assert monotonic() - started < 5, "bind failure was not reported promptly"
    print("PASS bind failure of the listener or operations port exits nonzero naming the address")


def check_readiness(binary, directory):
    with fixture("ready") as backend:
        port, metrics = free_port(), free_port()
        path = directory / "ready.yaml"
        replace_config(path, config(port, backend.server_port, backend.server_port, backend.server_port))
        with gateway(binary, path, port, metrics_port=metrics, quiet=True):
            assert get(metrics, "/readyz") == (200, b"ready\n")
            assert get(metrics, "/healthz")[0] == 200
            body = get(metrics, "/metrics")[1]
            for name in ("connections_rejected_total", "header_timeouts_total", "deadline_expired_total"):
                assert name.encode() in body, name
    print("PASS /readyz is ready once every required listener accepts; budget counters exported")


def check_shutdown(binary, directory):
    os.environ["FERRUM_SHUTDOWN_GRACE_MS"] = "1500"
    try:
        # 1. An admitted request that finishes inside the grace window completes; exit is clean.
        with fixture("finishes") as backend:
            port, metrics = free_port(), free_port()
            path = directory / "grace-ok.yaml"
            replace_config(path, config(port, backend.server_port, backend.server_port, backend.server_port))
            with gateway(binary, path, port, metrics_port=metrics, quiet=True) as process, \
                    ThreadPoolExecutor(max_workers=1) as worker:
                in_flight = worker.submit(get, port, "/echo/hold", 8)
                assert backend.entered.wait(timeout=3)
                process.terminate()
                eventually(lambda: get(metrics, "/readyz")[0] == 503, "readiness to drop at the signal")
                backend.release.set()
                assert in_flight.result(timeout=4) == (200, b"finishes")
                assert process.wait(timeout=4) == 0
        print("PASS a request finishing within the shutdown grace completes and the process exits 0")

        # 2. A request that outlives the grace is abandoned, and the process exits at the deadline.
        with fixture("abandoned") as backend:
            port, metrics = free_port(), free_port()
            path = directory / "grace-expired.yaml"
            replace_config(path, config(port, backend.server_port, backend.server_port, backend.server_port))
            with gateway(binary, path, port, metrics_port=metrics, quiet=True) as process, \
                    ThreadPoolExecutor(max_workers=1) as worker:
                in_flight = worker.submit(get, port, "/echo/hold", 15)
                assert backend.entered.wait(timeout=3)
                signalled = monotonic()
                process.terminate()
                code = process.wait(timeout=6)
                elapsed = monotonic() - signalled
                assert 1.2 <= elapsed < 4.0, f"exit at {elapsed:.1f}s, expected near the 1.5s deadline"
                try:
                    outcome = in_flight.result(timeout=4)
                except Exception:  # connection reset or closed: the request was abandoned
                    outcome = None
                assert outcome is None or outcome[0] != 200, outcome
                backend.release.set()
        print(f"PASS a request outliving the grace is abandoned; process exited {code} after {elapsed:.1f}s")
    finally:
        os.environ.pop("FERRUM_SHUTDOWN_GRACE_MS", None)


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        check_bind_failures(binary, directory)
        check_readiness(binary, directory)
        check_shutdown(binary, directory)
