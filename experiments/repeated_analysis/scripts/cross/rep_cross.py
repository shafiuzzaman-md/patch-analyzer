#!/usr/bin/env python3
"""rep_cross.py WORKDIR OUT N INPUTS_FILE: inside the image, the judge's own candidate
replay binary of one batch (work/poc_replay, own_poc or cand_witness) runs on the given domain inputs (one hex line each),
on the domain bytes alone. Violates = M declared, or a fault at the object. Read-only on the batch."""
import json, os, sys, shutil
for d in ("common", "contract_synthesis", "differential_analysis", "patch_impact_analysis"):
    sys.path.insert(0, "/opt/vp/" + d)
sys.path.insert(0, "/opt/vp")
W, OUT, N, INP = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
import engine, contract
lines = [l.strip() for l in open(INP) if l.strip()]
CAND = next((d for d in ("poc_replay", "own_poc", "cand_witness") if os.path.exists(os.path.join(W, d, "replay"))), None)
res = {"N": N, "cand_binary": CAND, "inputs": len(lines), "sink_mode": engine.sink_mode()}
if CAND is None:
    print("XJSON " + json.dumps(dict(res, error="no replay binary"))); sys.exit(0)
work = os.path.join(OUT, "cand"); os.makedirs(work, exist_ok=True)
b2 = os.path.join(work, "replay"); shutil.copy2(os.path.join(W, CAND, "replay"), b2)
rows = {}
for l, r in zip(lines, contract._replay_lines_full(b2, lines, work)):
    if not r:
        rows[l] = {"ran": False}; continue
    declared, faulted, excluded, _na, off, at_obj = r[:6]
    rows[l] = {"ran": True, "declared": bool(declared), "faulted": bool(faulted), "excluded": bool(excluded and excluded > 0),
               "at_object": bool(at_obj), "violates": bool(declared) or (bool(faulted) and bool(at_obj))}
res["ran"] = sum(v["ran"] for v in rows.values()); res["violates"] = sorted(l for l, v in rows.items() if v.get("violates"))
res["excluded"] = sorted(l for l, v in rows.items() if v.get("excluded")); res["n_violates"] = len(res["violates"])
print("XJSON " + json.dumps(res))
