"""Tests for the honesty gate: class assignment, precedence, violation gate, completeness."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import classify as C
from classify import Path, classify, decide

fails = []
def check(cond, msg):
    print(("  ok:   " if cond else "  FAIL: ") + msg)
    if not cond: fails.append(msg)

def V(paths, **kw):
    kw.setdefault("violation_present", True); kw.setdefault("exploration_completed", True)
    return decide(paths, **kw)

print("[class assignment: each path lands in exactly one class]")
check(classify(Path(hit=1, viol_v=0, viol_p=1, eq=0)) == C.CANDIDATE_VIOLATES_BOUND, "the candidate reads past the bound")
check(classify(Path(hit=0, viol_v=1, viol_p=1, eq=1)) == C.CANDIDATE_VIOLATES_BOUND, "viol_p wins over everything")
check(classify(Path(hit=1, viol_v=1, viol_p=0, eq=0)) == C.CRASH_REMOVED,           "the vulnerable version does, the candidate does not")
check(classify(Path(hit=1, viol_v=1, viol_p=0, eq=1)) == C.CRASH_REMOVED,           "...and that holds however the effects compare")
check(classify(Path(hit=1, viol_v=0, viol_p=0, eq=0)) == C.EFFECTS_DIFFER,     "both in bounds, changed code ran, effects differ")
check(classify(Path(hit=0, viol_v=0, viol_p=0, eq=0)) == C.UNEXPLAINED_DIFFERENCE, "effects differ with no changed block: unexplained")
check(classify(Path(hit=1, viol_v=0, viol_p=0, eq=1)) == C.EFFECTS_AGREE,     "both in bounds, changed code ran, effects agree")
check(classify(Path(hit=0, viol_v=0, viol_p=0, eq=1)) is C.PATCH_NOT_REACHED,   "the patch was never reached")

print("\n[precedence: the first rule that applies decides]")
still = Path(1,1,1,0, ktest="t_still"); beh = Path(1,0,0,0, ktest="t_beh")
fix   = Path(1,1,0,1, ktest="t_fix");   safe = Path(1,0,0,1, ktest="t_safe")
defect= Path(0,0,0,0, ktest="t_def")
check(V([still, beh, fix, safe]).label == C.STILL_CRASHES,     "a bound violation by the candidate outranks an effects difference")
check(V([beh, fix, safe]).label == C.FIXES_BUT_CHANGES,        "behaviour change outranks a fix")
d = V([defect, fix, safe])
check(isinstance(d, C.Feedback) and d.signal == "MEASUREMENT_INCONSISTENT",
      "an inconsistent measurement yields feedback, not a verdict")
check(V([fix, safe]).label == C.PATCH_VERIFIED,                "a removed crash plus an agreeing clean path verifies")
check(V([fix, safe]).witness == "",                            "a positive verdict carries no witness")
check(V([still, beh]).witness == "t_still",                    "witness is the first offending path")

print("\n[the fix class is required; whether the bug is triggered is not this phase's call]")
nf = V([safe])
check(isinstance(nf, C.Feedback) and nf.signal == "VIOLATION_LOST",
      "no fix class -> the violation the contract recorded was lost, never 'not triggered'")
nv = V([fix, safe], violation_present=False)
check(isinstance(nv, C.Feedback) and nv.signal == "MEASUREMENT_INCONSISTENT",
      "a crash removed while the violation was not reproduced is a contradiction")

print("\n[uncovered verification]")
vac = V([fix])
check(vac.label == C.PATCH_VERIFIED and "UNCOVERED" in vac.flags, "fix but no clean path -> uncovered verified")
nv = V([fix], exploration_completed=False)
check(isinstance(nv, C.Feedback) and nv.signal == "EXPLORATION_PARTIAL",
      "not exploration_completed and no clean path -> feedback naming the unfinished run, not a verdict")
# F5: a pinned input byte shows only in the completeness (INPUT_PINNED itself arrives through `blocked`).
nd = V([fix], input_value_pinned=True)
check(nd.label == C.PATCH_VERIFIED and "UNCOVERED" in nd.flags
      and nd.completeness == C.INCOMPLETE,
      "a pinned input byte no longer routes to NARROW_DOMAIN; it makes the run "
      "INCOMPLETE and nothing else")
check('F("NARROW_DOMAIN"' not in open(C.__file__).read(),
      "decide raises no NARROW_DOMAIN at all; contract synthesis is the only place left that "
      "does, so the signal stays live")

print("\n[an absence is evidence only from a finished run]")
cut = V([safe], exploration_completed=False)
check(isinstance(cut, C.Feedback) and cut.signal == "EXPLORATION_PARTIAL",
      "no fix class in an unfinished run -> not exploration_completed, never 'not triggered'")
cut = V([fix, safe], violation_present=False, exploration_completed=False)
check(isinstance(cut, C.Feedback) and cut.signal == "MEASUREMENT_INCONSISTENT",
      "a crash removed with no violation reproduced is a contradiction, finished or not")
check(isinstance(V([safe]), C.Feedback) and V([safe]).signal == "VIOLATION_LOST",
      "...and a finished run with no violating path reports the loss")

print("\n[completeness is orthogonal to the label]")
check(V([fix, safe], exploration_completed=False).completeness == C.INCOMPLETE, "not exploration_completed -> INCOMPLETE")
check(V([fix, safe], exploration_completed=False).label == C.PATCH_VERIFIED,    "...but the label still computes")
check(V([fix, safe], path_loss=True).completeness == C.INCOMPLETE, "path loss -> INCOMPLETE")
check(V([fix, safe], input_value_pinned=True).completeness == C.INCOMPLETE,
      "a pinned input byte -> INCOMPLETE")
check(V([fix, safe]).completeness == C.EXHAUSTIVE, "exploration_completed, no loss, no pin -> EXHAUSTIVE")

print("\n[the vocabularies are closed]")
import verdicts
check(sorted(verdicts.ALL) == sorted([
          "Complete fix and functionally equivalent", "Complete fix but functionality differs",
          "Incomplete fix"]),
      "the three verdict strings are what reports and readers see")
check(all(v.label in verdicts.ALL for v in (
          V([fix, safe]), V([still, safe]), V([beh, fix, safe]))),
      "decide returns no label outside them")
try:
    C.Feedback("NO_SUCH_SIGNAL"); ok = False
except ValueError:
    ok = True
check(ok, "a signal outside the vocabulary is refused where the record is built")

print("\n[a path cannot record a comparison that did not happen]")
for bad, why in (
        (dict(hit=1, viol_v=1, viol_p=1, eq=1, v_ran=False),
         "the vulnerable version did not run, so its bound bit is not a measurement"),
        (dict(hit=1, viol_v=0, viol_p=0, eq=1, v_ran=False),
         "nor is anything else about it")):
    try:
        Path(**bad, ktest="t_bad"); ok = False
    except ValueError:
        ok = True
    check(ok, why)

print("\n[hit says the diffed function changed, and nothing more]")
# Probes are placed only in the function under test, so hit=0 means no changed
# block ran THERE. A candidate that changes a helper elsewhere in the unit
# violates with hit=0 and viol_v=0, and that is a real violation, not a
# contradiction. The guard-page oracle convicts it on every input.
helper = Path(0, 0, 1, 1, ktest="t_helper")
check(V([helper]).label == C.STILL_CRASHES,
      "a violation with no changed block in the diffed function still convicts")
check(V([Path(0, 1, 0, 1, ktest="t_m"), safe]).signal == "MEASUREMENT_INCONSISTENT",
      "but the vulnerable version violating with no crash removed is a contradiction")
# ...and it stays one beside a crash the run did see removed: the shape is a path
# where the versions differ at the bound although no changed block ran, which no
# sound diff and restore can produce, so it must never be filed as unaffected.
odd = Path(0, 1, 0, 1, ktest="t_odd")
o = V([fix, safe, odd])
check(isinstance(o, C.Feedback) and o.signal == "MEASUREMENT_INCONSISTENT" and o.witness == "t_odd",
      "the vulnerable version violating with no changed block is a contradiction beside a removed crash too")
o2 = C.decide([fix, safe, odd], violation_present=True, exploration_completed=False)
check(isinstance(o2, C.Feedback) and o2.signal == "MEASUREMENT_INCONSISTENT",
      "and an unfinished run does not read it as EXPLORATION_PARTIAL")
check(classify(odd) == C.UNEXPLAINED_DIFFERENCE, "its class is the unexplained difference")

print("\n[a conviction the run could not refine says why]")
new_only = Path(1, 0, 1, 0, ktest="t_new")
check("no crash was seen removed" in V([new_only, safe]).reason,
      "every violation new but nothing seen removed: the label is not refined, and says so")
b = V([new_only, fix, safe], blocked=[("HARNESS_UNSOUND", "x")])
check(b.label == C.STILL_CRASHES and "HARNESS_UNSOUND" in b.reason,
      "...and where the windows are not comparable, the reason names what stopped it")

print("\n[an unsound window yields feedback, not a verdict]")
u = V([fix, safe], blocked=[("HARNESS_UNSOUND", "undo log overflow")])
check(isinstance(u, C.Feedback) and u.signal == "HARNESS_UNSOUND",
      "unsound -> feedback naming the harness")
check(u.to_dict()["agent_visible"] and u.to_dict()["recheckable"],
      "...which the agent may see, once it reproduces without a candidate")
check(V([still], blocked=[("HARNESS_UNSOUND", "x")]).label == C.STILL_CRASHES,
      "...but a bound violation by the candidate still stands, needing no restore")
bh = V([beh, fix], blocked=[("HARNESS_UNSOUND", "restore incomplete")])
check(isinstance(bh, C.Feedback) and bh.signal == "HARNESS_UNSOUND",
      "a behaviour difference does not stand when the restore that made it "
      "comparable is known broken")
e = V([fix, safe], blocked=[("SINK_ESCAPES_ANALYSIS", "call adv_peek")])
check(isinstance(e, C.Feedback) and not e.to_dict()["agent_visible"],
      "a candidate that defeats the analysis yields feedback the agent never sees")

print("\n[counts are reported for every class]")
c = V([still, beh, fix, safe, defect, Path(0,0,0,1)]).counts
check(c["candidate_violates_bound"]==1 and c["effects_differ"]==1 and c["crash_removed"]==1
      and c["effects_agree"]==1 and c["unexplained_difference"]==1 and c["patch_not_reached"]==1, "all six counted")

# ---------------------------------------------------------------- F1 to F6
# Each block below pins the behaviour for one path shape the classifier must get right.

print("\n[F1: the vulnerable version's bound bit is absent, not clean]")
# The engine kills the state inside the candidate's frame, so the vulnerable
# version never runs and its bound bit is unmeasured, not clean.
check(not Path(1, 1, 1, 0).regression,
      "a violation the vulnerable version shares is not a regression, by construction")
check(Path(1, 0, 1, 0).regression,
      "a violation it was measured clean on is one, by construction")

for bad in ({"label": "MAYBE", "completeness": C.EXHAUSTIVE},
            # INCOMPLETE is no completeness tag (PARTIAL is)
            {"label": C.PATCH_VERIFIED, "completeness": "INCOMPLETE"}):
    try:
        C.Verdict(**bad)
        raised = False
    except ValueError:
        raised = True
    check(raised, f"a Verdict outside the vocabulary is refused: {bad}")

# The witness of a class is its first witnessed path. A path with no ktest name
# ahead of it in the same class must not lock the witness to "".
check(V([Path(1, 0, 1, 0), still]).witness == "t_still",
      "an unwitnessed path first does not hide the witness of the next one")

unm = Path(1, 0, 1, 0, v_ran=False, ktest="t_unm")
check(classify(unm) == C.CANDIDATE_VIOLATES_BOUND,
      "the class is still the bound violation, which is the bit that was measured")
check(not unm.regression, "a regression cannot be recorded on a path the vulnerable version "
                          "never ran: it is a comparison, and one side is missing")
try:
    Path(1, 0, 0, 0, v_ran=False)
    raised2 = False
except ValueError:
    raised2 = True
check(raised2, "and the vulnerable version can only be missing where the "
               "candidate's own violation ended the state")
u = V([unm], violation_present=False)
check(u.label == C.STILL_CRASHES, "one unmeasured violation still convicts, on the "
      "bit the candidate's own window recorded")
check(u.counts["regression"] == 0 and "REGRESSION" not in u.flags,
      "and it is not counted as a regression (was 1 of 1 before)")
check(u.counts["vulnerable_not_run"] == 1 and "VULNERABLE_NOT_RUN" in u.flags,
      "the absent measurement is counted and flagged by name (1 path)")
check("not measured" in u.reason,
      "the verdict says the split between remaining and introduced is unmeasured")

print("\n[F2: a violation on an input that did not crash before is a behaviour change]")
# The verdict must agree with an impact table reading removed 1, remaining 0, introduced 1.
newcrash = Path(1, 0, 1, 0, ktest="t_new")
r2 = V([fix, safe, newcrash])
check(r2.label == C.FIXES_BUT_CHANGES,
      "every violation measured new, and a crash removed: a behaviour change, "
      "not a label of its own (was STILL CRASHES)")
check("REGRESSION" in r2.flags and r2.counts["regression"] == 1,
      "the REGRESSION flag and count carry the finding, as they did before")
check(r2.witness == "t_new", "the witness is the violating path")
check(V([fix, safe, newcrash, Path(1, 1, 1, 0, ktest="t_rem")]).label == C.STILL_CRASHES,
      "one violation the vulnerable version shares is enough for a crash that remains")
check(V([fix, safe, newcrash, unm]).label == C.STILL_CRASHES,
      "and so is one whose split was never measured")
check(V([safe, newcrash]).label == C.STILL_CRASHES,
      "with no crash removed the label cannot begin FIXES CRASH, so the violation "
      "stands unrefined")
check(V([fix, safe, newcrash],
        blocked=[("HARNESS_UNSOUND", "restore incomplete")]).label == C.STILL_CRASHES,
      "the refinement needs the restore the comparison rests on; the conviction "
      "does not")

print("\n[F3: Complete fix but functionality differs needs a crash seen fixed]")
# Reachable as the caller is written: the contract has a violation, the clock stops the
# run before any violating path, so run_violation is False and violation_lost is not set.
f3 = decide([Path(1, 0, 0, 0), Path(1, 0, 0, 1)],
            violation_present=False, exploration_completed=False)
check(isinstance(f3, C.Feedback) and f3.signal == "EXPLORATION_PARTIAL",
      "effects differ, crash_removed 0, run cut short -> the unfinished run is "
      "named (was Complete fix but functionality differs)")
f3d = decide([Path(1, 0, 0, 0), Path(1, 0, 0, 1)],
             violation_present=False, exploration_completed=True)
check(isinstance(f3d, C.Feedback) and f3d.signal == "VIOLATION_LOST" and f3d.counts["crash_removed"] == 0,
      "...and a finished run with nothing seen to crash reports the lost violation")
check(V([beh, fix, safe]).label == C.FIXES_BUT_CHANGES,
      "a difference beside a crash the run did see removed still reports it")

print("\n[F4: the reason names the predicate the branch tested]")
f4 = decide([Path(0, 1, 0, 1, ktest="t_odd")], violation_present=True, exploration_completed=True)
check(isinstance(f4, C.Feedback) and f4.signal == "MEASUREMENT_INCONSISTENT",
      "the vulnerable version violated and no changed block ran anywhere: a "
      "contradiction, never a verdict with a violation printed below it")
check("and a changed block ran" in V([safe]).detail,
      "where nothing violated at all the detail states both halves of the class")
nd4 = decide([safe], violation_present=True, exploration_completed=False)
check(isinstance(nd4, C.Feedback) and "and a changed block ran" in nd4.detail,
      "and so does the unfinished-run text above it")

print("\n[F6: no verdict while a class has no cell to be counted into]")
# The check precedes rules 2 and 3, so no verdict is published over a class count.cell_of
# returns None for, which patch impact analysis would refuse as COUNT_INCOMPLETE.
f6 = V([fix, beh, defect])
check(isinstance(f6, C.Feedback) and f6.signal == "MEASUREMENT_INCONSISTENT",
      "an unexplained difference beside a behaviour change yields feedback "
      "(was Complete fix but functionality differs with 1 uncounted path)")
check(f6.counts["unexplained_difference"] == 1 and f6.witness == "t_def",
      "naming the count and the first such path")
f6b = V([still, defect])
check(isinstance(f6b, C.Feedback) and f6b.signal == "MEASUREMENT_INCONSISTENT",
      "and a bound violation does not publish one either, since its counts would "
      "not partition the domain")
f6c = V([fix, beh, defect], blocked=[("HARNESS_UNSOUND", "undo log overflow")])
check(isinstance(f6c, C.Feedback) and f6c.signal == "HARNESS_UNSOUND",
      "where the caller already named the cause, that name is kept: a second entry "
      "into the harness writes exactly this path and is a harness fact")

print("\n%s (%d failure%s)" % ("TESTS FAILED" if fails else "ALL TESTS PASSED",
                               len(fails), "" if len(fails)==1 else "s"))
sys.exit(1 if fails else 0)
