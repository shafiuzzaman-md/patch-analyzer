#!/usr/bin/env python3
"""qcells2.py [STATE ...]: the runs of RUNS_LIST that the harness variant can take (default: state FINALIZED). A
run is taken when its contract's domain is the input's bytes and the bytes the harness declares, at most four in
all, which is the one unsigned scalar the implementation's entry point receives. Writes logs/cells.txt (task label bits run) and logs/cells_out.txt."""
import csv, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
X = os.environ.get("PE_ROOT") or HERE
states = set(sys.argv[1:]) or {"FINALIZED"}
BITS = {1: "unsigned_8", 2: "unsigned_16", 3: "unsigned_32", 4: "unsigned_32"}
LABEL = (("patched", "developer"), ("claude", "claude"), ("gemini", "gemini"), ("gpt", "gpt"))
take, out = [], []
for r in csv.reader(open(os.environ["RUNS_LIST"]), delimiter="\t"):
    if len(r) < 8 or r[1] not in states:
        continue
    task, cand, run = r[0], r[2], r[7]
    label = next((l for k, l in LABEL if cand.startswith(k)), None)
    try:
        c = json.load(open(os.path.join(run, "contract_synthesis", "contract.json")))
    except (OSError, ValueError):
        out.append(f"{task} {label} no contract ({r[3]})")
        continue
    so, dm = c.get("sink_object") or {}, c.get("domain") or {}
    D = (so.get("input_bytes") or 0) + ((so.get("declared") or {}).get("bytes") or 0)
    if not r[6].strip():
        out.append(f"{task} {label} no verdict ({r[3]})")
    elif 1 <= D <= 4 and dm.get("space") == 256 ** D:
        take.append(f"{task} {label} {BITS[D]} {run}")
    else:
        out.append(f"{task} {label} domain D={D} space={dm.get('space')}")
os.makedirs(os.path.join(X, "logs"), exist_ok=True)
open(os.path.join(X, "logs", "cells.txt"), "w").write("\n".join(take) + "\n")
open(os.path.join(X, "logs", "cells_out.txt"), "w").write("\n".join(out) + "\n")
print(len(take), "cells taken over", len({x.split()[0] for x in take}), "tasks;", len(out), "cells not taken over",
      len({x.split()[0] for x in out}), "tasks")
