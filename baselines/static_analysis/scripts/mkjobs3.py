#!/usr/bin/env python3
"""mkjobs3.py OUT: one job line per (unit, analyzer, setting) without a result; a module-only unit runs the mod arms only."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("STATIC_ROOT") or os.path.dirname(HERE)
ARMS = [("csa", "mod"), ("csa", "h"), ("csa", "hd"), ("ikos", "mod"), ("ikos", "h"), ("codeql", "mod"), ("codeql", "h")]
n = 0
with open(sys.argv[1], "w") as out:
    for a, s in ARMS:
        for t in sorted(os.listdir(os.path.join(W, "units"))):
            for v in sorted(os.listdir(os.path.join(W, "units", t))):
                u = os.path.join(W, "units", t, v); mp = os.path.join(u, "meta.json")
                if not os.path.exists(mp) or os.path.exists(os.path.join(u, "out", f"{a}_{s}.json")):
                    continue
                if s != "mod" and json.load(open(mp)).get("module_only"):
                    continue
                out.write(f"{u} {a} {s}\n"); n += 1
print(n, "jobs")
