#!/usr/bin/env python3
"""FR-16: the chart passes the image pull secrets on to the data-plane pods.

The controller creates the data-plane Deployments, so pull secrets that only reach the controller's own pod leave every
Gateway in ImagePullBackOff with a private registry. Static check; skipped when helm is missing.
"""
import os
import shutil
import subprocess
import sys

HELM = os.environ.get("HELM") or shutil.which("helm")
if not HELM:
    print("SKIP helm not installed")
    sys.exit(0)
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FLAG = "--data-plane-image-pull-secrets="


def flag(*extra):
    out = subprocess.run([HELM, "template", "x", "deploy/helm/ferrum-gateway", *extra],
                         check=True, capture_output=True, text=True).stdout
    found = [line.split(FLAG, 1)[1].strip() for line in out.splitlines() if FLAG in line]
    assert len(found) <= 1, found
    return found[0] if found else None


chart_wide = ("--set", "imagePullSecrets[0].name=regcred", "--set", "imagePullSecrets[1].name=second")
assert flag() is None, "no flag without pull secrets"
assert flag(*chart_wide) == "regcred,second"
assert flag(*chart_wide, "--set", "dataPlane.imagePullSecrets[0].name=other") == "other"
assert flag(*chart_wide, "--set-json", "dataPlane.imagePullSecrets=[]") is None, "[] means none"
print("helm image pull secrets ok")
