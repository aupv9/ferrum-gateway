#!/usr/bin/env python3
"""Extract the ```sh blocks of a markdown page, in order, into one bash script with step markers.
Usage: extract.py PAGE.md OUT.sh [SUBST_FROM SUBST_TO]..."""
import sys, re
page, out, *subs = sys.argv[1:]
text = open(page).read()
blocks = re.findall(r"```sh\n(.*?)```", text, re.S)
pairs = list(zip(subs[0::2], subs[1::2]))
with open(out, "w") as f:
    f.write("set -u\n")
    for i, b in enumerate(blocks, 1):
        for a, c in pairs:
            b = b.replace(a, c)
        f.write(f"echo '===== block {i} ====='\n")
        f.write(b)
print(len(blocks), "blocks")
