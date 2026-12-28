#!/usr/bin/env python3
"""test_unaccounted_path_uncounted.py -- a path neither version accounts for leaves its inputs uncounted, and does not void
the verdict the other paths support. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), SRC]
import classify as C                                                              # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def path(**kw):
    p = C.Path(**{"hit": True, "eq": True, "viol_v": False, "viol_p": False, "v_ran": True, **kw})
    return p


UNATTR = [("PATHS_UNATTRIBUTED", "1 path(s) ended in a way neither version accounts for")]

# a run that removed a crash and agrees elsewhere, with one path unattributed
paths = [path(viol_v=True, viol_p=False), path()]
v = C.decide(paths, violation_present=True, exploration_completed=True, path_loss=True, blocked=list(UNATTR))
check("the verdict stands", isinstance(v, C.Verdict), getattr(v, "signal", v))
check("it is not exhaustive", getattr(v, "completeness", None) == C.INCOMPLETE, v)
check("and it says the paths were uncounted", "PATHS_UNCOUNTED" in getattr(v, "flags", []), getattr(v, "flags", None))

# another blocker still voids it, and is the one reported
both = [("RETURN_NOT_OBSERVED", "pointers outside the pre-state")] + UNATTR
f = C.decide(paths, violation_present=True, exploration_completed=True, path_loss=True, blocked=both)
check("a different blocker still ends the run", isinstance(f, C.Feedback) and f.signal == "RETURN_NOT_OBSERVED", f)

# every path unattributed: no class has a count, so the run ends in feedback, not in a verdict
g = C.decide([], violation_present=True, exploration_completed=True, path_loss=True, blocked=list(UNATTR))
check("a run with nothing attributed still ends in feedback", isinstance(g, C.Feedback), g)

# the caller's list is not mutated
blk = list(UNATTR)
C.decide(paths, violation_present=True, exploration_completed=True, path_loss=True, blocked=blk)
check("the caller's blockers are untouched", blk == UNATTR, blk)

# a replayed call's recorded write past the recorded object loses its path the same way
REPLAY = [("REPLAY_WRITE_PAST_RECORD", "on 3 path(s) a replayed call's recorded write extends past "
           "the recorded object it lands in")]
r = C.decide(paths, violation_present=True, exploration_completed=True, path_loss=True, blocked=list(REPLAY))
check("a dropped replay write leaves the verdict standing", isinstance(r, C.Verdict), getattr(r, "signal", r))
check("and the verdict names that cause", "REPLAY_WRITE_PAST_RECORD" in getattr(r, "flags", []),
      getattr(r, "flags", None))
check("it is not exhaustive either", getattr(r, "completeness", None) == C.INCOMPLETE, r)

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
