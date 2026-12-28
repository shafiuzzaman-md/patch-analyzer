#!/usr/bin/env python3
"""wr_in.py: inside the image, the judge's own candidate replay binary (the cell's
work/poc_replay/replay, built by contract.crash_witness with module=candidate under the harness the candidate runs
from) run on the witnesses of the cell's convicting paths, and on the whole domain where N == 2. Prints JSON."""
import json, os, sys, collections
for d in ("common", "contract_synthesis", "differential_analysis", "patch_impact_analysis"):
    sys.path.insert(0, "/opt/vp/" + d)
sys.path.insert(0, "/opt/vp")
W, OUT, N = sys.argv[1], sys.argv[2], int(sys.argv[3])
full = len(sys.argv) > 4 and sys.argv[4] == "full"
import engine, contract
h = json.load(open(os.path.join(W, "handoff.json")))
paths = h.get("paths") or []
classes = collections.Counter(p.get("class") for p in paths)
conv = [p for p in paths if p.get("class") in ("candidate_violates_bound", "still_crashes", "crash_remains",
                                                 "violation_remains", "candidate_violates")]
if not conv:   # whatever the class is called on this tree: every class naming a violation that is not removed
    conv = [p for p in paths if "violat" in (p.get("class") or "") or "remain" in (p.get("class") or "")]
kle = os.path.join(W, "kleeout")
wit = {}
for p in conv[:256]:
    try:
        wit.setdefault(bytes(engine.witness(kle, p["ktest"], N)), []).append(p["ktest"])
    except Exception as e:
        wit.setdefault(None, []).append(f"{p['ktest']}:{type(e).__name__}")
res = {"N": N, "classes": dict(classes), "convicting_paths": len(conv), "regression_paths": sum(1 for p in conv if p.get("regression")),
       "unreadable": wit.pop(None, []), "sink_mode": engine.sink_mode(), "runs": {}}
def symbolize(binary, addrs):
    import shutil, subprocess, re
    if hasattr(contract, "_symbolize"):
        return contract._symbolize(binary, addrs)
    addrs = sorted(set(addrs)); where = {}
    tool = shutil.which("llvm-symbolizer-14") or shutil.which("llvm-symbolizer")
    if not (addrs and tool):
        return where
    r = subprocess.run([tool, f"--obj={binary}", "--output-style=LLVM", "--functions=linkage"] + [hex(a) for a in addrs],
                       capture_output=True, text=True)
    for a, block in zip(addrs, r.stdout.strip("\n").split("\n\n")):
        ls = block.split("\n")
        m = re.match(r"(.+?):(\d+)(?::\d+)?$", ls[1]) if len(ls) >= 2 else None
        if m:
            where[a] = (ls[0], os.path.basename(m.group(1)), int(m.group(2)))
    return where


def run(binary, tag, inputs, lines=None):
    if not os.path.exists(binary):
        return None
    work = os.path.join(OUT, tag); os.makedirs(work, exist_ok=True)
    b2 = os.path.join(work, "replay")
    if not os.path.exists(b2):
        import shutil; shutil.copy2(binary, b2)
    recs = list(contract._replay_lines_full(b2, lines if lines is not None else [w.hex() for w in inputs], work))
    out = []
    frames_all = []
    for w, r in zip(inputs, recs):
        if not r:
            out.append({"input": w if isinstance(w, str) else w.hex(), "ran": False}); frames_all.append([]); continue
        declared, faulted, excluded, _na, off, at_obj = r[:6]
        frames = list(r[6]) if len(r) > 6 and r[6] else []
        frames_all.append(frames)
        out.append({"input": w if isinstance(w, str) else w.hex(), "ran": True, "declared": bool(declared), "faulted": bool(faulted),
                    "excluded": bool(excluded and excluded > 0), "at_object": bool(at_obj), "first_off": off,
                    "violates": bool(declared) or (bool(faulted) and bool(at_obj))})
    try:
        where = symbolize(b2, sorted({a for fr in frames_all for a in fr})[:3000])
        for o, fr in zip(out, frames_all):
            o["site"] = [f"{where[a][0]} {where[a][1]}:{where[a][2]}" for a in fr if a in where
                         and where[a][1] != "replay.c"][:3]
    except Exception as e:
        res.setdefault("symbolize_error", f"{type(e).__name__}: {e}")
    return out
inputs = sorted(wit)
CAND = "poc_replay" if os.path.exists(os.path.join(W, "poc_replay", "replay")) else "own_poc"   # both are crash_witness builds of the candidate
res["cand_binary"] = CAND
for tag, d in (("cand", CAND), ("vul", "vul_witness")):
    try:
        r = run(os.path.join(W, d, "replay"), tag, inputs)
    except Exception as e:
        r = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
    res["runs"][tag] = r
res["witness_ktests"] = {w.hex(): ks[:4] for w, ks in wit.items()}
# the path's whole witness: every object its ktest carries but the engine's records, as the validation replays it
try:
    import ktest as _kt
    stems = [p["ktest"] for p in conv[:256]]
    wl = []
    for st in stems:
        try:
            wl.append(contract._witness_line(_kt.read(os.path.join(kle, st + ".ktest"))))
        except Exception as e:
            wl.append(None)
    pairs = [(st, l) for st, l in zip(stems, wl) if l]
    for tag, d in (("cand_w", CAND), ("vul_w", "vul_witness")):
        try:
            r = run(os.path.join(W, d, "replay"), tag, [st for st, _ in pairs], lines=[l for _, l in pairs])
        except Exception as e:
            r = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
        res["runs"][tag] = r
    res["wit_lines"] = {st: l[:400] for st, l in pairs[:6]}
except Exception as e:
    res["runs"]["cand_w"] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
try:
    import ktest
    objs = collections.Counter()
    for p in conv[:256]:
        for nm, bb in ktest.read(os.path.join(kle, p["ktest"] + ".ktest")):
            objs[f"{nm}[{len(bb)}]"] += 1
    res["ktest_objects"] = dict(objs)
except Exception as e:
    res["ktest_objects"] = f"{type(e).__name__}: {e}"
if full and N == 2:
    allin = [bytes([a, b]) for a in range(256) for b in range(256)]
    for tag, d in (("cand_full", CAND), ("vul_full", "vul_witness")):
        try:
            r = run(os.path.join(W, d, "replay"), tag, allin)
        except Exception as e:
            res["runs"][tag] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}; continue
        if r is None:
            res["runs"][tag] = None; continue
        ran = [x for x in r if x.get("ran")]
        viol = [x for x in ran if x["violates"] and not x["excluded"]]
        sites = collections.Counter(tuple(x.get("site") or [])[:1] for x in viol)
        res["runs"][tag] = {"inputs": len(r), "ran": len(ran), "excluded": sum(1 for x in ran if x["excluded"]),
                            "violating": len(viol), "declared": sum(1 for x in viol if x["declared"]),
                            "faulted_at_object": sum(1 for x in viol if x["faulted"] and x["at_object"]),
                            "examples": [x["input"] for x in viol[:6]],
                            "sites": [[list(k), v] for k, v in sites.most_common(4)]}
print("WRJSON " + json.dumps(res))
