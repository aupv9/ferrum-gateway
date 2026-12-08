#!/usr/bin/env python3
"""Checks the documentation links: relative links and #anchors in the book and the top-level docs, and that
links to https://github.com/aupv9/ferrum-gateway/(blob|tree)/main/<path> name files that exist.
Run from the repository root: python3 -B tests/docs/linkcheck.py (exit code 1 on any problem)."""
import os, re, sys, glob
ROOT = os.getcwd()
SRC = os.path.join(ROOT, 'docs/book/src')
GH = 'https://github.com/aupv9/ferrum-gateway/'
def slug(h):
    h = re.sub(r'<[^>]+>', '', h)
    h = re.sub(r'`', '', h).strip().lower()
    out = []
    for ch in h:
        if ch.isalnum() or ch in '-_': out.append(ch)
        elif ch.isspace(): out.append('-')
    return ''.join(out)
def anchors(path):
    ids, seen = set(), {}
    try: text = open(path).read()
    except: return ids
    text = re.sub(r'```.*?```', '', text, flags=re.S)
    for m in re.finditer(r'^#{1,6}\s+(.*?)\s*#*$', text, re.M):
        s = slug(m.group(1)); n = seen.get(s, 0); seen[s] = n + 1
        ids.add(s if n == 0 else f"{s}-{n}")
    for m in re.finditer(r'id="([^"]+)"', text): ids.add(m.group(1))
    return ids
bad = 0
files = sorted(glob.glob(SRC + '/**/*.md', recursive=True)) + [os.path.join(ROOT, f) for f in ('README.md','CONTRIBUTING.md','SECURITY.md','CODE_OF_CONDUCT.md','CHANGELOG.md')]
for f in files:
    text = open(f).read()
    text_nocode = re.sub(r'```.*?```', '', text, flags=re.S)
    links = re.findall(r'\]\(([^)\s]+)\)', text_nocode) + re.findall(r'(?:href|src|srcset)="([^"]+)"', text_nocode)
    for l in links:
        if l.startswith(('mailto:', 'http://', 'https://')) and not l.startswith(GH):
            continue
        if l.startswith(GH):
            rest = l[len(GH):]
            m = re.match(r'(blob|tree|edit)/main/([^#?]*)', rest)
            if m:
                p = m.group(2).rstrip('/')
                if p and not os.path.exists(os.path.join(ROOT, p)):
                    print(f"GH-MISSING {os.path.relpath(f, ROOT)} -> {l}"); bad += 1
            continue
        path, _, frag = l.partition('#')
        target = f if not path else os.path.normpath(os.path.join(os.path.dirname(f), path))
        if path and not os.path.exists(target):
            print(f"MISSING {os.path.relpath(f, ROOT)} -> {l}"); bad += 1; continue
        if frag and target.endswith('.md') and frag not in anchors(target):
            print(f"ANCHOR {os.path.relpath(f, ROOT)} -> {l}"); bad += 1
print("problems:", bad)
sys.exit(1 if bad else 0)
