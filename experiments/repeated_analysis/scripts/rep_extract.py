#!/usr/bin/env python3
"""rep_extract.py BATCH:TASK ...: the measures of each batch as one JSON line.
Reads progress.txt, each candidate's newest run manifest and its contract.json, and hashes harness.c. Opens no patch."""
import glob, hashlib, json, os, re, sys
A = os.environ["RUNS_ROOT"]

def sha(p):
    try:
        return hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]
    except OSError:
        return None

def one(b, t):
    d = os.path.join(A, b)
    out = {"batch": b, "task": t, "cands": {}}
    pl = open(os.path.join(d, "progress.txt"), errors="replace").read().splitlines() if os.path.exists(os.path.join(d, "progress.txt")) else []
    for l in pl:
        if l.startswith("== %s start" % t): out["start"] = l.split()[-1]
        if l.startswith("TASK_DONE %s" % t): out["done"] = l.split()[-1]
    out["progress"] = [l[:420] for l in pl if re.match(r"(PROVENANCE|LOOP|UNDECIDED|AGENT_UNAVAILABLE|AGENT_CALLS|CANDIDATE_SIDE|CANDIDATE_PROVENANCE|RATE_LIMIT_WAIT|DRAFT|L_AGENT_DERIVE|L_LOOP_DERIVE|.* SLOT_WAIT|.* DISK_WAIT|.* CAPTURE_FAILED)", l)
                       or re.search(r"_N[0-9-]+: ", l)]
    dls = sorted(glob.glob(os.path.join(d, t, "logs", "derive*.log")))   # derive2.log: the derivation after a second capture
    if dls:
        out["derive"] = [l.rstrip()[:300] for dl in dls for l in open(dl, errors="replace")
                         if re.search(r"^  round [0-9]+:|agent edit round [0-9]+:|contract admitted|^(UNDECIDED|AGENT_UNAVAILABLE|AGENT_RATE_LIMITED|AGENT_REFUSED|SYNTHESIS_BUDGET_EXHAUSTED|CARVE_[A-Z_]*|OBJECT_[A-Z_]*): ", l)]
    for td in sorted(glob.glob(os.path.join(d, t, "tool_*"))):
        c = os.path.basename(td)[5:]
        runs = sorted(glob.glob(os.path.join(td, "runs", "*", "manifest.json")), key=os.path.getmtime)
        r = {"runs": len(runs)}
        if runs:
            rd = os.path.dirname(runs[-1]); r["run"] = os.path.basename(rd)
            try:
                m = json.load(open(runs[-1]))
            except Exception as e:
                r["manifest_error"] = str(e)[:100]; out["cands"][c] = r; continue
            res = m.get("result") or {}
            r.update(N=m.get("N"), exit=m.get("exit"), seconds=m.get("seconds"), verdict=res.get("verdict"), completeness=res.get("completeness"),
                     harness_kind=res.get("harness"), impact_status=(m.get("impact") or {}).get("status"),
                     cells={k: v for k, v in (m.get("cells") or {}).items() if not k.endswith("_pct")},
                     phase_seconds=m.get("phase_seconds"), cand_prov=res.get("candidate_provenance"),
                     budget=(res.get("budget") or {}).get("verdict_from"), stopped_by=(res.get("budget") or {}).get("base_stopped_by"))
            sy = m.get("synthesis") or {}; pv = sy.get("provenance") or {}
            hist = sy.get("history") or []
            r["synth"] = {"rounds": sy.get("rounds"), "harness_digest": hist[-1].get("harness") if hist else None,
                          "inputs_digest": hist[-1].get("inputs") if hist else None,
                          "kind": pv.get("kind"), "agent_rounds": pv.get("agent_rounds"), "agent_calls": pv.get("agent_calls"),
                          "cost": pv.get("cost_usd"), "round": pv.get("round"), "checks": pv.get("checks"),
                          "admitted_round": (pv.get("loop") or {}).get("admitted_round"), "label": (pv.get("loop") or {}).get("label"),
                          "edits": [(e.get("round"), e.get("kinds"), e.get("outcome")) for e in ((pv.get("loop") or {}).get("edits") or [])],
                          "domain": pv.get("domain"), "seconds": sy.get("seconds"), "usage": sy.get("usage")}
            cp = os.path.join(rd, "contract_synthesis", "contract.json")
            if os.path.exists(cp):
                try:
                    cj = json.load(open(cp))
                    lv = cj.get("leaves") or {}
                    parts = sorted(json.dumps(p, sort_keys=True) for p in (lv.get("parts") or []))
                    r["contract"] = {"admitted": cj.get("admitted"), "harness_digest": (cj.get("harness") or {}).get("digest"),
                                     "input_bytes": (cj.get("domain") or {}).get("input_bytes"), "parts": parts,
                                     "parts_hash": hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16], "leaves_rule": lv.get("rule"),
                                     "space": (cj.get("domain") or {}).get("space"), "paths": (cj.get("domain") or {}).get("paths"),
                                     "exploration_completed": (cj.get("domain") or {}).get("exploration_completed"),
                                     "violating_paths": (cj.get("violation") or {}).get("paths"),
                                     "stubs": len(cj.get("stubs") or []), "spec_digest": (cj.get("spec") or {}).get("digest"),
                                     "sources": cj.get("sources"), "tool_fp": (cj.get("tool") or {}).get("fingerprint")}
                except Exception as e:
                    r["contract_error"] = str(e)[:100]
            r["harness_c"] = sha(os.path.join(rd, "contract_synthesis", "harness.c"))
            r["closure_h"] = sha(os.path.join(rd, "contract_synthesis", "closure.h"))
            r["ktests"] = len(glob.glob(os.path.join(rd, "**", "*.ktest"), recursive=True))
        out["cands"][c] = r
    return out

for a in sys.argv[1:]:
    b, t = a.split(":")
    print(json.dumps(one(b, t)))
