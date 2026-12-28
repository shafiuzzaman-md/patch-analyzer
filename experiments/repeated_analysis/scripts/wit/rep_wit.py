#!/usr/bin/env python3
"""rep_wit.py WORKDIR N: inside the image, the class and the domain bytes of every path of one candidate's run
(handoff.json and the kept tests). Read-only."""
import json, os, sys, collections
for d in ("common", "contract_synthesis", "differential_analysis", "patch_impact_analysis"):
    sys.path.insert(0, "/opt/vp/" + d)
sys.path.insert(0, "/opt/vp")
import engine
W, N = sys.argv[1], int(sys.argv[2])
P = json.load(open(os.path.join(W, "handoff.json"))).get("paths") or []
kle = os.path.join(W, "kleeout"); out = collections.defaultdict(list)
for p in P:
    try:
        out[p.get("class")].append(bytes(engine.witness(kle, p["ktest"], N)).hex())
    except Exception as e:
        out[p.get("class")].append("unreadable:" + type(e).__name__)
print("WITJSON " + json.dumps({k: sorted(set(v)) for k, v in out.items()}))
