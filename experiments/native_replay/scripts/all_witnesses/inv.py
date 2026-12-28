#!/usr/bin/env python3
"""inv.py: read-only inventory of the witnesses on record for the 84 verdicts."""
import sys, os, glob, json, collections
A = os.environ["RUNS_ROOT"]
VIOL = ("candidate_violates_bound", "still_crashes", "crash_remains", "violation_remains", "candidate_violates")
def conv(paths):
    c = [p for p in paths if p.get("class") in VIOL]
    return c or [p for p in paths if "violat" in (p.get("class") or "") or "remain" in (p.get("class") or "")]
for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "list.tsv")):
    v, t, s, b, lab = l.rstrip("\n").split("\t")
    pat = "patched" if s == "developer" else s + "*"
    tools = sorted(glob.glob(f"{A}/{b}/{t}/tool_{pat}"))
    if not tools:
        print("\t".join([v, t, s, b, "NO_TOOL"])); continue
    tool = tools[0]; c = os.path.basename(tool)[5:]
    ws = sorted(glob.glob(f"{tool}/src/work/work_{t}_{c}_N*"), key=os.path.getmtime)
    runs = sorted(glob.glob(f"{tool}/runs/{t}_{c}_N*"), key=os.path.getmtime)
    n = None; hp = None
    for r in reversed(runs):
        h = os.path.join(r, "differential_analysis", "handoff.json")
        if os.path.exists(h):
            hp = h; n = r.rsplit("_N", 1)[1]; break
    wsel = [w for w in ws if n and f"_N{n}" in os.path.basename(w)]
    info = {"cand": c, "N": n, "works": [os.path.basename(w) for w in wsel], "runs": len(runs)}
    if hp:
        try:
            paths = json.load(open(hp)).get("paths", [])
        except Exception as e:
            paths = []; info["handoff_err"] = type(e).__name__
        cls = collections.Counter(p.get("class") for p in paths)
        want = [p["ktest"] for p in paths if p.get("class") == "effects_differ"] if v == "diff" else [p["ktest"] for p in conv(paths)]
        info["classes"] = dict(cls); info["want"] = len(want)
        have = 0; kd = []
        for w in wsel:
            for d in sorted(glob.glob(os.path.join(w, "kleeout*"))):
                if os.path.isdir(d):
                    k = sum(os.path.exists(os.path.join(d, x + ".ktest")) for x in want)
                    kd.append((os.path.basename(w)[-12:] + "/" + os.path.basename(d), k))
        info["kleeout"] = kd; info["have"] = max([k for _, k in kd], default=0)
        info["linked"] = [os.path.basename(w)[-8:] for w in wsel if os.path.exists(os.path.join(w, "linked.bc"))]
        info["poc_replay"] = any(os.path.exists(os.path.join(w, d, "replay")) for w in wsel for d in ("poc_replay", "own_poc"))
        info["vul_witness"] = any(os.path.exists(os.path.join(w, "vul_witness", "replay")) for w in wsel)
        info["work_handoff"] = any(os.path.exists(os.path.join(w, "handoff.json")) for w in wsel)
        info["g2"] = any(os.path.exists(os.path.join(w, "own", "g2_edit.json")) for w in wsel)
    rerun = sorted(glob.glob(f"{A}/tmp/rerun/scratch/{b}_{t}_{c}*"))
    info["rerun"] = [os.path.basename(x) for x in rerun]
    print("\t".join([v, t, s, b, json.dumps(info)]))
