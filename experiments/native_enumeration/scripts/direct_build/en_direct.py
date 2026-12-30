#!/usr/bin/env python3
"""en_direct.py: en_in.py with both native binaries built here by the tool's own step (contract._build_replay_sink,
the build crash_witness and vulnerable_replay use), under the shared harness H of the admitted contract. For a cell
whose own harness equals the shared one. Prints JSON, with the digest of each instrumented module."""
import json, os, sys, glob, shutil, time, hashlib
for d in ("common", "contract_synthesis", "differential_analysis", "patch_impact_analysis"):
    sys.path.insert(0, "/opt/vp/" + d)
sys.path.insert(0, "/opt/vp")
W, OUT, N, CAND = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
import engine, contract, targetspec
import vp_layout as L
res = {"N": N, "cand": CAND, "method": "direct build under the shared harness"}
target = targetspec.TARGETS[targetspec.default_target()]
cpath = contract.contract_path(target, N)
c = json.load(open(cpath))
hname = (c.get("harness") or {}).get("name")
harness = next(p for p in L.harness_places(target.directory, hname) if os.path.exists(p))
res["harness"] = os.path.basename(harness)
allin = [bytes([a]) for a in range(256)] if N == 1 else [bytes([a, b]) for a in range(256) for b in range(256)]
def dig(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()[:16] if os.path.exists(p) else None
def run(binary, tag):
    work = os.path.join(OUT, tag)
    t0 = time.time()
    recs = list(contract._replay_lines_full(binary, [w.hex() for w in allin], work))
    viol = set(); excl = set(); ran = 0
    for w, r in zip(allin, recs):
        if not r: continue
        ran += 1
        declared, faulted, excluded, _na, off, at_obj = r[:6]
        if excluded and excluded > 0: excl.add(w.hex()); continue
        if bool(declared) or (bool(faulted) and bool(at_obj)): viol.add(w.hex())
    return {"inputs": len(allin), "ran": ran, "excluded": len(excl), "violating": len(viol), "secs": round(time.time() - t0, 1)}, viol, excl
def build(tag, module):
    work = os.path.join(OUT, tag); os.makedirs(work, exist_ok=True)
    binary, checks = contract._build_replay_sink(target, harness, N, work, module=module)
    return binary, checks, dig(os.path.join(work, "vul.ll"))
cv = ce = vv = ve = None
ext = os.path.splitext(target.vulnerable)[1] or ".c"
try:
    b, k, d = build("cand", target.path(CAND + ext))
    res["cand_binary"] = "built here"; res["cand_checks"] = k; res["cand_ll"] = d
    res["witness_ll"] = dig(os.path.join(W, "witness_replay", "vul.ll"))
    res["cand"], cv, ce = run(b, "cand")
except Exception as e:
    res["cand"] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
try:
    b, k, d = build("vul", None)
    res["vul_binary"] = "built here"; res["vul_checks"] = k; res["vul_ll"] = d
    res["vul"], vv, ve = run(b, "vul")
except Exception as e:
    res["vul"] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
if cv is not None and vv is not None:
    res["cells"] = {"removed": len(vv - cv), "remaining": len(vv & cv), "introduced": len(cv - vv),
                    "clean": len(allin) - len(vv | cv) - len((ve or set()) | (ce or set())),
                    "excluded_either": len((ve or set()) | (ce or set()))}
print("ENJSON " + json.dumps(res))
