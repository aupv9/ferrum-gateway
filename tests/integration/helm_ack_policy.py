#!/usr/bin/env python3
"""Review finding 2: the ACK admission policy cannot be opted out of by removing the label.

Renders the chart (helm template) and checks the CEL text: the match condition must read the
OLD object, and the label must be required to survive the write. Static check; the CEL is also
sent through `kubectl apply --dry-run=server` by tests/k8s/run.sh when a cluster is available.
"""
import os
import re
import shutil
import subprocess
import sys

if not shutil.which("helm"):
    print("SKIP helm not installed")
    sys.exit(0)
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
out = subprocess.run(
    ["helm", "template", "x", "deploy/helm/ferrum-gateway", "--set", "dataPlane.ackPolicy.enabled=true"],
    check=True, capture_output=True, text=True,
).stdout
policy = out.split("kind: ValidatingAdmissionPolicy\n", 1)[1].split("\n---", 1)[0]
match = policy.split("matchConditions:", 1)[1].split("variables:", 1)[0]
assert "object.metadata.labels" not in re.sub(r"oldObject\.metadata\.labels", "", match), \
    "matchConditions must not depend on the new object's labels"
assert "oldObject.metadata.labels['app.kubernetes.io/managed-by']" in match
validations = policy.split("validations:", 1)[1]
assert "cannot be removed or changed" in validations, "label must be required to survive the write"
print("helm ack policy ok")
