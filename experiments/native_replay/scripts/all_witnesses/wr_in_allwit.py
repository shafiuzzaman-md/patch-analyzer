#!/usr/bin/env python3
"""wr_in_allwit.py WORKDIR OUT N: wr_in.py without its cap of 256 paths and with one row per
convicting path. Inside the image, the judge's own candidate replay binary (work/poc_replay/replay or own_poc/replay)
and, where kept, the vulnerable version's (vul_witness/replay) run on the witness of EVERY convicting path of the cell:
on its domain bytes alone, and on its whole witness (every non-record object of the ktest). Read-only on the cell."""
import json, os, sys, collections, shutil
for d in ("common", "contract_synthesis", "differential_analysis", "patch_impact_analysis"):
    sys.path.insert(0, "/opt/vp/" + d)
sys.path.insert(0, "/opt/vp")
W, OUT, N = sys.argv[1], sys.argv[2], int(sys.argv[3])
import engine, contract, ktest as _kt
h = json.load(open(os.path.join(W, "handoff.json")))
paths = h.get("paths") or []
classes = collections.Counter(p.get("class") for p in paths)
conv = [p for p in paths if p.get("class") in ("candidate_violates_bound", "still_crashes", "crash_remains",
                                                 "violation_remains", "candidate_violates")]
if not conv:
    conv = [p for p in paths if "violat" in (p.get("class") or "") or "remain" in (p.get("class") or "")]
kle = os.path.join(W, "kleeout")
rows = []
for p in conv:
    r = {"ktest": p["ktest"], "class": p.get("class"), "regression": bool(p.get("regression"))}
    try:
        r["input"] = bytes(engine.witness(kle, p["ktest"], N)).hex()
    except Exception as e:
        r["unreadable"] = type(e).__name__
    try:
        objs = _kt.read(os.path.join(kle, p["ktest"] + ".ktest"))
        r["objects"] = [f"{nm}[{len(bb)}]" for nm, bb in objs]
        r["line"] = contract._witness_line(objs)
    except Exception as e:
        r["line_error"] = type(e).__name__
    rows.append(r)


def run(binary, tag, lines):
    if not os.path.exists(binary) or not lines:
        return None
    work = os.path.join(OUT, tag); os.makedirs(work, exist_ok=True)
    b2 = os.path.join(work, "replay")
    if not os.path.exists(b2):
        shutil.copy2(binary, b2)
    out = {}
    for l, r in zip(lines, contract._replay_lines_full(b2, lines, work)):
        if not r:
            out[l] = {"ran": False}; continue
        declared, faulted, excluded, _na, off, at_obj = r[:6]
        out[l] = {"ran": True, "declared": bool(declared), "faulted": bool(faulted), "excluded": bool(excluded and excluded > 0),
                  "at_object": bool(at_obj), "violates": bool(declared) or (bool(faulted) and bool(at_obj))}
    return out


CAND = next((d for d in ("poc_replay", "own_poc", "cand_witness") if os.path.exists(os.path.join(W, d, "replay"))), "poc_replay")   # cand_witness: the judge's own replay of the candidate alone under the guard page
res = {"N": N, "classes": dict(classes), "convicting_paths": len(conv), "cand_binary": CAND,
       "vul_binary": os.path.exists(os.path.join(W, "vul_witness", "replay")), "sink_mode": engine.sink_mode()}
dom = sorted({r["input"] for r in rows if r.get("input")})
whole = sorted({r["line"] for r in rows if r.get("line")})
got = {}
for tag, d, lines in (("cand", CAND, dom), ("vul", "vul_witness", dom), ("cand_w", CAND, whole), ("vul_w", "vul_witness", whole)):
    try:
        got[tag] = run(os.path.join(W, d, "replay"), tag, lines)
    except Exception as e:
        got[tag] = None; res.setdefault("errors", {})[tag] = f"{type(e).__name__}: {str(e)[:300]}"
for r in rows:
    for tag, key in (("cand", "input"), ("vul", "input"), ("cand_w", "line"), ("vul_w", "line")):
        g = got.get(tag)
        r[tag] = (g or {}).get(r.get(key)) if g is not None and r.get(key) else None
    r.pop("line", None)
res["rows"] = rows
res["distinct_inputs"] = len(dom); res["distinct_whole"] = len(whole)
print("WRJSON " + json.dumps(res))
