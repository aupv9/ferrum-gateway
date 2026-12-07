#!/usr/bin/env python3
"""Tables for the round-7 lead verification runs (final binary) in this directory.

Reuses the extraction of ../tables.py; the sweep here has 3 repetitions per step, not 5.
"""
import importlib.util, os

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("r7tables", os.path.join(HERE, "..", "tables.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)
t.H = HERE

if __name__ == "__main__":
    import json, sys
    print("(sweep: 3 repetitions per step; the '/5' in the flagged and verified columns reads '/3')")
    t.sweep("sweep-4000-12000")
    # ../tables.py reads f-100k-run{i}; the lead runs are named conns100k-run{i}
    for i in (1, 2, 3):
        src = os.path.join(HERE, f"conns100k-run{i}")
        dst = os.path.join(HERE, f"f-100k-run{i}")
        if not os.path.exists(dst):
            os.symlink(src, dst)
    try:
        t.conns()
    finally:
        for i in (1, 2, 3):
            p = os.path.join(HERE, f"f-100k-run{i}")
            if os.path.islink(p):
                os.unlink(p)
    for i in (1, 2, 3):
        d = json.load(open(os.path.join(HERE, f"conns100k-run{i}", "conns.json")))
        print(f"run {i}: binary {d.get('binary_sha256', d['meta'].get('binary_sha256'))}")
