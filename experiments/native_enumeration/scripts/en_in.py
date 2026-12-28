#!/usr/bin/env python3
"""en_in.py: exhaustive native check of the security cells on a small domain. Inside the image, read-only tool
copy. The candidate runs from the judge's kept replay binary (own_poc/replay, the candidate under the harness it runs
from; else poc_replay/replay), the vulnerable version from a build made here as contract.vulnerable_replay makes it
(the shared harness H). Every input of the N-byte domain goes through contract._replay_lines_full. Prints JSON."""
import json, os, sys, glob, shutil, collections, time
for d in ("common", "contract_synthesis", "differential_analysis", "patch_impact_analysis"):
    sys.path.insert(0, "/opt/vp/" + d)
sys.path.insert(0, "/opt/vp")
W, OUT, N, CAND = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
import engine, contract, targetspec
import vp_layout as L
res = {"N": N, "cand": CAND}
target = targetspec.TARGETS[targetspec.default_target()]
h = json.load(open(os.path.join(W, "handoff.json")))
res["harness"] = (h.get("harness") or {}).get("harness"); res["domain"] = h.get("domain"); res["space"] = h.get("space")
allin = [bytes([a]) for a in range(256)] if N == 1 else [bytes([a, b]) for a in range(256) for b in range(256)]
def run(binary, tag):
    work = os.path.join(OUT, tag); os.makedirs(work, exist_ok=True)
    b2 = os.path.join(work, "replay")
    if not os.path.exists(b2): shutil.copy2(binary, b2)
    t0 = time.time()
    recs = list(contract._replay_lines_full(b2, [w.hex() for w in allin], work))
    viol = set(); excl = set(); ran = 0
    for w, r in zip(allin, recs):
        if not r: continue
        ran += 1
        declared, faulted, excluded, _na, off, at_obj = r[:6]
        if excluded and excluded > 0: excl.add(w.hex()); continue
        if bool(declared) or (bool(faulted) and bool(at_obj)): viol.add(w.hex())
    return {"inputs": len(allin), "ran": ran, "excluded": len(excl), "violating": len(viol), "secs": round(time.time() - t0, 1)}, viol, excl
# candidate: the kept binary
cb = next((p for p in (os.path.join(W, "own_poc", "replay"), os.path.join(W, "poc_replay", "replay")) if os.path.exists(p)), None)
res["cand_binary"] = cb and os.path.basename(os.path.dirname(cb))
cv = ce = None
if cb:
    try: res["cand"], cv, ce = run(cb, "cand")
    except Exception as e: res["cand"] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
else: res["cand"] = None
# vulnerable version: the contract validation's own replay binary of the admitted round (the vulnerable program under H)
vv = ve = None
try:
    res["vul_binary"] = os.environ.get("EN_VULSRC", "")
    res["vul"], vv, ve = run("/vulbin/replay", "vul")
except Exception as e:
    res["vul"] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
if cv is None and vv is not None and CAND == "noop":
    cv, ce = vv, ve; res["cand_binary"] = "the vulnerable version (no change)"
if cv is not None and vv is not None:
    res["cells"] = {"removed": len(vv - cv), "remaining": len(vv & cv), "introduced": len(cv - vv),
                    "clean": len(allin) - len(vv | cv) - len((ve or set()) | (ce or set())),
                    "excluded_either": len((ve or set()) | (ce or set()))}
    res["examples"] = {"remaining": sorted(vv & cv)[:4], "introduced": sorted(cv - vv)[:4]}
print("ENJSON " + json.dumps(res))
