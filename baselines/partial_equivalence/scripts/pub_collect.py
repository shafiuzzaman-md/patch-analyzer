#!/usr/bin/env python3
"""pub_collect.py OUT_CSV: one row per pair from runs_lb3/ under PE_PUB_ROOT, the runs of pub_all.sh.
A pair that did not build has rc "nobuild"; rc 124 or 137 is a timeout; otherwise the verdict is the one
EqChecker.py printed, and the percentage is the one EnsembleRangeSearch.py printed."""
import csv, glob, os, re, sys
from decimal import Decimal

B = os.environ.get("PE_PUB_ROOT") or "."
V = {"Equivalent :)": "equivalent", "Non equivalent for whole domain": "non-equivalent",
     "Not nonequivalent for all the domain space": "partially-equivalent"}


def read(p):
    return open(p, errors="replace").read() if os.path.exists(p) else ""


rows = []
for d in sorted(glob.glob(os.path.join(B, "runs_lb3", "*", "*"))):
    if not os.path.exists(d + "/status"):
        continue
    rc, s0, s1 = open(d + "/status").read().split()[:3]
    t, c = d.split("/")[-2:]
    eq, rng = read(d + "/eqchecker.log"), read(d + "/range.log")
    m = re.search(r"Equivalent :\)|Non equivalent for whole domain|Not nonequivalent for all the domain space", eq)
    p = re.search(r"Final percentage of tuples +([0-9.eE+-]+)", rng)
    verdict = "nobuild" if rc == "nobuild" else "timeout" if rc in ("124", "137") else V.get(m.group(0) if m else "") or "error"
    pct = "100.0" if verdict == "equivalent" else "0.0" if verdict == "non-equivalent" else (p.group(1) if p else "")
    last = [l for l in eq.splitlines() if "warning" not in l.lower()]
    rows.append([t, c, 3, rc, verdict, pct, Decimal(s1) - Decimal(s0),
                 "" if verdict in V.values() else ((last[-1] + " ") if last else "").replace(",", " ")[:90]])
with open(sys.argv[1], "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["target", "candidate", "lb", "rc", "verdict", "pct", "seconds", "last_line"])
    w.writerows(rows)
print(len(rows), "pairs")
