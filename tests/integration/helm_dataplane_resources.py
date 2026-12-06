#!/usr/bin/env python3
"""NFR (data-plane sizing): the chart passes dataPlane.resources to the controller as --data-plane-resources.

Renders the chart twice (defaults, and a request + memory limit override) and checks the controller args.
Static check; skipped when helm is missing.
"""
import json
import os
import shutil
import subprocess
import sys

if not shutil.which("helm"):
    print("SKIP helm not installed")
    sys.exit(0)
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def args_for(extra):
    return subprocess.run(
        ["helm", "template", "x", "deploy/helm/ferrum-gateway"] + extra,
        check=True, capture_output=True, text=True,
    ).stdout


def arg(extra):
    out = subprocess.run(
        ["helm", "template", "x", "deploy/helm/ferrum-gateway"] + extra,
        check=True, capture_output=True, text=True,
    ).stdout
    lines = [l.strip() for l in out.splitlines() if "--data-plane-resources=" in l]
    assert len(lines) == 1, lines
    return json.loads(lines[0].split("=", 1)[1].lstrip("- ").strip())


d = arg([])
assert d == {"requests": {"cpu": "25m", "memory": "96Mi"}}, d
assert "limits" not in d, "no memory limit by default"
o = arg(["--set", "dataPlane.resources.requests.memory=128Mi", "--set", "dataPlane.resources.limits.memory=256Mi"])
assert o["requests"]["memory"] == "128Mi" and o["limits"]["memory"] == "256Mi", o
# Review fix: a null or empty value omits the flag (the controller then uses its built-in default) instead of
# rendering --data-plane-resources=null, which the controller rejects at start.
assert "--data-plane-resources" not in args_for(["--set", "dataPlane.resources=null"])
# An empty object merges into the default (Helm merges maps), so it keeps the default rather than clearing it.
assert arg(["--set-json", "dataPlane.resources={}"]) == d
# Helm deletes a default key with null, so the cpu request can be dropped while memory is overridden.
c = arg(["--set", "dataPlane.resources.requests.cpu=null"])
assert c == {"requests": {"memory": "96Mi"}}, c
print("helm data-plane resources ok")
