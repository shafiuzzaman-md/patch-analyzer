#!/usr/bin/env python3
"""An exploration cut short (EXPLORATION_PARTIAL) on a candidate that leaves the bug in place
is decided by the contract's own
violating input replayed through the harness with the candidate: where the bound still fires
there, STILL CRASHES [PARTIAL]; otherwise the feedback stands.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import classify as C   # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

partial = C.Feedback("EXPLORATION_PARTIAL", "x", {"patch_not_reached": 711}, "", C.INCOMPLETE)
lost = C.Feedback("VIOLATION_LOST", "x", {}, "", C.EXHAUSTIVE)
fixed = C.Verdict(C.PATCH_VERIFIED, C.EXHAUSTIVE)
viol = {"built": True, "ran": True, "input": [207, 6, 124, 0], "declared": True, "faulted": True,
        "excluded": False}

r = C.witness_still(partial, viol)
check("the violating input still reads past the bound: STILL CRASHES",
      isinstance(r, C.Verdict) and r.label == C.STILL_CRASHES, repr(r))
check("incomplete, with the input as its witness and a flag saying how",
      isinstance(r, C.Verdict) and r.completeness == C.INCOMPLETE and r.witness == "cf067c00"
      and "WITNESS_REPLAY" in r.flags, repr(r))
check("a guard-page fault alone is not the declared bound", C.witness_still(
      partial, dict(viol, declared=False)) is partial)
check("the input clean on the candidate: the feedback stands",
      C.witness_still(partial, dict(viol, declared=False, faulted=False)) is partial)
check("outside the domain, not replayed or not built: the feedback stands",
      C.witness_still(partial, dict(viol, excluded=True)) is partial
      and C.witness_still(partial, {"built": True, "ran": False}) is partial
      and C.witness_still(partial, None) is partial)
check("any other feedback or a verdict is untouched",
      C.witness_still(lost, viol) is lost and C.witness_still(fixed, viol) is fixed)

src = open(os.path.join(os.path.dirname(HERE), "differential_analysis", "run.py")).read()
i_dec, i_ws, i_pc, i_fb = (src.find("v = C.decide("), src.find("C.witness_still("),
                           src.find("C.poc_contradiction("), src.find("if isinstance(v, C.Feedback):"))
check("run.py replays the witness after decide, before the PoC guard and the feedback exit",
      0 <= i_dec < i_ws < i_pc < i_fb, f"{i_dec} {i_ws} {i_pc} {i_fb}")

print("FAIL" if fails else "ALL TESTS PASSED")
sys.exit(1 if fails else 0)
