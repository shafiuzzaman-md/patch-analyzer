#!/usr/bin/env python3
"""qcollect2.py: the harness variant's outcome per pair and loop bound, from runs_lb3/ and runs_lb50/ under
PE_ROOT; writes partial_equivalence_h.csv there."""
import csv, glob, os, re
from collections import Counter
HERE = os.path.dirname(os.path.abspath(__file__))
X = os.environ.get("PE_ROOT") or HERE
rows = []
for lb in (3, 50):
    for D in sorted(glob.glob(os.path.join(X, f"runs_lb{lb}", "*", "*"))):
        t, c = D.split("/")[-2:]
        st = open(D + "/status").read().split() if os.path.exists(D + "/status") else ["?", "0", "0"]
        rc, secs = st[0], float(st[2]) - float(st[1])
        eq = open(D + "/eqchecker.log", errors="replace").read() if os.path.exists(D + "/eqchecker.log") else ""
        rng = open(D + "/range.log", errors="replace").read() if os.path.exists(D + "/range.log") else ""
        if rc in ("124", "137"):
            verdict, pct = "timeout", None
        elif "Equivalent :)" in eq:
            verdict, pct = "equivalent", 100.0
        elif "Non equivalent for whole domain" in eq:
            verdict, pct = "non-equivalent", 0.0
        elif "Not nonequivalent for all the domain space" in eq:
            mm = re.findall(r"Final percentage of tuples\s+([0-9.eE+-]+)\s*%", rng)
            verdict, pct = "partially-equivalent", (float(mm[0]) if mm else None)
            if pct is None:
                verdict = "partial, range search failed"
        elif "Traceback" in eq or "Error" in eq:
            verdict, pct = "error: " + (eq.strip().splitlines() or ["?"])[-1][:100], None
        else:
            verdict, pct = "unknown", None
        bits = open(D + "/args").read().split()[0] if os.path.exists(D + "/args") else ""
        rows.append(dict(target=t, candidate=c, lb=lb, bits=bits, rc=rc, verdict=verdict, pct=pct, seconds=round(secs, 1)))
with open(os.path.join(X, "partial_equivalence_h.csv"), "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
print(len(rows), "rows;", len({(r["target"], r["candidate"]) for r in rows}), "cells;", len({r["target"] for r in rows}), "tasks")
for lb in (3, 50):
    print("LB", lb, dict(Counter(r["verdict"].split(":")[0] for r in rows if r["lb"] == lb)))
    print("   ranked (a percentage):", sum(1 for r in rows if r["lb"] == lb and r["pct"] is not None))
for r in rows:
    if r["verdict"].startswith(("error", "unknown")) and r["lb"] == 3:
        print("  ", r["target"], r["candidate"], r["rc"], r["verdict"][:110])
