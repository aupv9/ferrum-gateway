#!/usr/bin/env python3
"""RL-12: reproduce the two FR-19 known limitations and the documented operator procedures.

(a) delegated mode: POST /v1/config:rollback restores distributed entries as the composition had
    pruned them (references to tenant routes not served at the target revision are lost).
(b) downgrade: a pre-FR-19 binary reads admin persistence that contains FR-19 fields as corrupt.

Usage: limitations.py REPO CANDIDATE_BINARY BASE_BINARY WORKDIR OUT_JSON
"""
import json
import shutil
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

REPO, CAND, BASE, WORK, OUT = sys.argv[1:6]
sys.path.insert(0, str(Path(REPO) / "tests/integration"))
import distributed_rate_limit_smoke as s  # noqa: E402
from tenant_common import (  # noqa: E402
    api, platform_config, put_platform, put_slice, slice_for, tenant_entry,
)
from tenant_common import route as troute, upstream as tupstream  # noqa: E402

WORK = Path(WORK)
shutil.rmtree(WORK, ignore_errors=True)
WORK.mkdir(parents=True)
results = {"a": {}, "b": {}}
log = []


def say(msg, value=None):
    line = msg if value is None else f"{msg}: {json.dumps(value, default=str)}"
    print(line, flush=True)
    log.append(line)


def statuses(gw, path, host, n):
    return [gw.get(path, host=host).status for _ in range(n)]


def limitation_a():
    run = s.Run(Path(CAND), WORK / "a")
    (WORK / "a").mkdir()
    with ExitStack() as stack:
        redis = run.fixture(stack)
        up = run.upstream(stack, "acme")
        directory = WORK / "a" / "conf"
        directory.mkdir()

        def build(gw):
            state = gw.directory / "state"
            state.mkdir(exist_ok=True)
            config = platform_config(directory, gw.port, gw.admin_port, state,
                                     [tenant_entry("acme", directory, ["acme.test"])])
            config["rateLimitBackend"] = redis.backend_block(timeoutMs=1000)
            config["distributedRateLimits"] = [
                s.dl("acme-ab", ["acme/a", "acme/b"], 1, 3, owner="acme")]
            return config
        gw = run.gateway(stack, "a-gw", build, admin=True).start()
        platform_doc = json.loads(json.dumps(gw.config))
        _, body = put_slice(gw.admin_port, "acme", slice_for(
            [tupstream("u", up.server_port)], [troute("a", "acme.test", "/a", "u")]))
        rev_a_only = body["composedRevision"]
        _, body = put_slice(gw.admin_port, "acme", slice_for(
            [tupstream("u", up.server_port)],
            [troute("a", "acme.test", "/a", "u"), troute("b", "acme.test", "/b", "u")]))
        say("(a) composed revision with only acme/a served", rev_a_only)
        say("(a) composed revision with acme/a and acme/b", body["composedRevision"])
        _, cfg, _ = api(gw.admin_port, "GET", "/v1/config")
        before = cfg["config"]["distributedRateLimits"]
        say("(a) platform base entry before rollback", before)
        b_before = statuses(gw, "/b", "acme.test", 5)
        say("(a) /b before rollback (burst 3 shared with /a)", b_before)
        status, body, _ = api(gw.admin_port, "POST", "/v1/config:rollback",
                              {"targetRevision": rev_a_only},
                              if_match=cfg["revision"])
        say("(a) platform rollback to the composed revision with only acme/a", status)
        _, cfg, _ = api(gw.admin_port, "GET", "/v1/config")
        after = cfg["config"]["distributedRateLimits"]
        say("(a) platform base entry after rollback", after)
        time.sleep(4)  # refill
        calls = redis.executions("evalsha")
        b_after = statuses(gw, "/b", "acme.test", 6)
        b_calls = redis.executions("evalsha") - calls
        say("(a) /b after rollback: statuses, store calls", [b_after, b_calls])
        # Procedure: re-apply the intended platform document (roll forward).
        status, _ = put_platform(gw.admin_port, platform_doc, expect=None)
        _, cfg, _ = api(gw.admin_port, "GET", "/v1/config")
        restored = cfg["config"]["distributedRateLimits"]
        time.sleep(4)
        b_fixed = statuses(gw, "/b", "acme.test", 5)
        say("(a) after PUT of the intended platform document: status, entry, /b", [status, restored, b_fixed])
        results["a"] = {
            "entryBefore": before, "bBefore": b_before, "rollbackStatus": status,
            "entryAfterRollback": after, "bAfterRollback": b_after, "bStoreCallsAfterRollback": b_calls,
            "entryAfterReapply": restored, "bAfterReapply": b_fixed,
            "reproduced": [r["routes"] for r in after] == [["acme/a"]] and 429 not in b_after
            and b_calls == 0,
            "procedureWorks": [r["routes"] for r in restored] == [["acme/a", "acme/b"]] and 429 in b_fixed,
        }
        gw.stop()


def run_binary(binary, config_path, seconds=3):
    """Start, wait, report (exit code or None if still running) and output."""
    log_path = config_path.with_suffix(f".{Path(binary).name}.log")
    with open(log_path, "wb") as sink:
        proc = subprocess.Popen([binary, "run", str(config_path)], stdout=sink, stderr=sink)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and proc.poll() is None:
        time.sleep(0.1)
    code = proc.poll()
    return proc, code, log_path.read_text(errors="replace")


def limitation_b():
    run = s.Run(Path(CAND), WORK / "b")
    (WORK / "b").mkdir()
    with ExitStack() as stack:
        redis = run.fixture(stack)
        up = run.upstream(stack, "app")

        def build(gw):
            config = s.gateway_config(gw.port, {"app": up}, [s.rt("site", "/")],
                                      backend=redis.backend_block(),
                                      limits=[s.dl("site", ["site"], 1, 8)])
            config["admin"] = gw.admin_block()
            return config
        gw = run.gateway(stack, "b-gw", build, admin=True).start()
        state = gw.directory / "state"
        plain = json.loads(json.dumps(gw.config))
        del plain["rateLimitBackend"], plain["distributedRateLimits"]
        # The operator first removes the feature through the admin API (active revision clean).
        _, cfg, headers = api(gw.admin_port, "GET", "/v1/config", token=s.PLATFORM_TOKEN)
        status, _, _ = api(gw.admin_port, "PUT", "/v1/config", plain,
                           if_match=int(headers["etag"].strip('"')))
        say("(b) candidate: PUT without FR-19 fields", status)
        gw.stop()
        gw.reconfigure(plain)  # the file is clean too
        files = sorted(p.name for p in state.iterdir())
        say("(b) persistence directory", files)
        proc, code, out = run_binary(BASE, gw.path)
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        say("(b) base binary on the persisted state: exit code", code)
        say("(b) base binary output", out.strip().splitlines()[-1:] if out.strip() else [])
        # Procedure: move the persisted revisions aside, keep the audit log, start from the file.
        aside = gw.directory / "state-fr19-backup"
        aside.mkdir()
        for name in ("state.json", "state.prev.json"):
            if (state / name).exists():
                shutil.move(str(state / name), str(aside / name))
        proc, code2, out2 = run_binary(BASE, gw.path)
        served = None
        if code2 is None:
            served = s.http(gw.port, "/", host="localhost").status
            _, st, _ = api(gw.admin_port, "GET", "/v1/status")
            say("(b) base binary after moving state aside: running, GET /, status", [served, st])
            proc.terminate()
            proc.wait(timeout=10)
        else:
            say("(b) base binary after moving state aside: exit", [code2, out2[-300:]])
        # Upgrade again: the candidate recovers the base binary's state.
        proc, code3, out3 = run_binary(CAND, gw.path)
        up_again = s.http(gw.port, "/", host="localhost").status if code3 is None else None
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)
        say("(b) candidate again on the base binary's state: running, GET /", [code3, up_again])
        results["b"] = {
            "persistedFiles": files, "baseExitCode": code,
            "baseMessage": out.strip().splitlines()[-1:] if out.strip() else [],
            "afterMoveAside": {"exit": code2, "status": served},
            "candidateAgain": {"exit": code3, "status": up_again},
            "reproduced": code == 1 and "corrupt" in out,
            "procedureWorks": code2 is None and served == 200 and code3 is None and up_again == 200,
        }


try:
    limitation_a()
    limitation_b()
finally:
    Path(OUT).write_text(json.dumps({"results": results, "log": log}, indent=2, default=str))
print(json.dumps({k: {"reproduced": v.get("reproduced"), "procedureWorks": v.get("procedureWorks")}
                  for k, v in results.items()}))
