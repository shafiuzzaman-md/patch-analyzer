#!/usr/bin/env python3
"""STILL CRASHES that the PoC run on the candidate denies is a harness failure (POC_CONTRADICTS)
only when the harness, replayed on the PoC's own input with the candidate, still violates.
A STILL CRASHES on some other input (the PoC fixed, another input not) stands.
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import classify as C, signals as SIG   # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

still = C.Verdict(C.STILL_CRASHES, C.EXHAUSTIVE, "x", {"candidate_violates_bound": 3}, "k1")
fixed = C.Verdict(C.PATCH_VERIFIED, C.EXHAUSTIVE)
denied = {"status": "ok", "reproduced": False, "crashed": False, "kind": None}
repro = {"status": "ok", "reproduced": True, "crashed": True, "kind": "heap-buffer-overflow"}
notrun = {"status": "build_failed", "reproduced": False}
viol = {"built": True, "ran": True, "declared": True, "faulted": True, "excluded": False, "at_line": 7}
clean = {"built": True, "ran": True, "declared": False, "faulted": False, "excluded": False}

print("[the contradiction]")
r = C.poc_contradiction(still, denied, viol)
check("PoC clean on the program, harness violates on it: POC_CONTRADICTS",
      isinstance(r, C.Feedback) and r.signal == "POC_CONTRADICTS", repr(r))
check("the feedback keeps the counts and the completeness",
      isinstance(r, C.Feedback) and r.counts.get("candidate_violates_bound") == 3
      and r.completeness == C.EXHAUSTIVE)
check("it names the line the harness faulted at", isinstance(r, C.Feedback) and "line 7" in r.detail)
check("the signal is an engine fact, never shown to the agent",
      "POC_CONTRADICTS" in SIG.ENGINE and not SIG.agent_visible("POC_CONTRADICTS")
      and "POC_CONTRADICTS" not in SIG.RECHECKABLE)
r = C.poc_contradiction(still, denied, dict(viol, declared=False))
check("a guard-page fault alone also contradicts", isinstance(r, C.Feedback))

print("[the verdict stands]")
check("the harness is clean on the PoC: STILL CRASHES on another input stands",
      C.poc_contradiction(still, denied, clean) is still)
check("the PoC reproduces on the candidate: STILL CRASHES stands",
      C.poc_contradiction(still, repro, viol) is still)
check("the PoC was not run on the candidate: nothing to contradict",
      C.poc_contradiction(still, notrun, viol) is still and C.poc_contradiction(still, None, viol) is still)
check("the replay did not build or run: the verdict stands",
      C.poc_contradiction(still, denied, {"built": False}) is still
      and C.poc_contradiction(still, denied, None) is still)
check("the PoC's input is outside the harness's domain: the verdict stands",
      C.poc_contradiction(still, denied, dict(viol, excluded=True)) is still)
check("a verdict other than STILL CRASHES is untouched",
      C.poc_contradiction(fixed, denied, viol) is fixed)

print("[run.py wires it after decide, before the feedback exit]")
src = open(os.path.join(os.path.dirname(HERE), "differential_analysis", "run.py")).read()
i_dec, i_pc, i_fb = (src.find("v = C.decide("), src.find("C.poc_contradiction("),
                     src.find("if isinstance(v, C.Feedback):"))
check("run.py calls poc_contradiction between decide and the feedback branch",
      0 <= i_dec < i_pc < i_fb, f"{i_dec} {i_pc} {i_fb}")
check("run.py replays the contract's PoC bytes with the candidate (crash_witness)",
      # the candidate as judged: its own file, or the copy with its added calls modelled (CAND_C)
      re.search(r"crash_witness\(target, (?:target\.path\(CAND \+ EXT\)|CAND_C)", src) is not None)

print(f"\n{'FAILED: ' + ', '.join(fails) if fails else 'all passed'}")
sys.exit(1 if fails else 0)
