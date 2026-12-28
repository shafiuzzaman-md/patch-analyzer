#!/usr/bin/env python3
"""test_unsound_reason_reported.py -- the runtime's reason for an unsound path reaches the tool, and an engine table that
filled is not charged to the harness.

The runtime emits the reason from vp__mark_unsound_at, and KLEE prefixes a warning with the emitting function's
name. The parser's pattern is derived here from the runtime's own function name, so a rename fails this test
instead of silently emptying the feedback, and a reason no harness change reaches ("undo log overflow") is not
charged to the harness. Ends with ALL TESTS PASSED."""
import os, re, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), SRC]
import engine, signals                                                            # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


# the function the runtime actually warns from, read from the runtime, not assumed
rt = open(os.path.join(SRC, "runtime", "vp_undolog.c")).read()
m = re.search(r"static void (\w+)\(const char \*why[^)]*\) \{(?:[^}]|\n)*?klee_warning\(why\);", rt)
check("the runtime warns from a function this test can name", m is not None)
fn = m.group(1) if m else "vp__mark_unsound_at"
print(f"    (the runtime warns from {fn})")

d = tempfile.mkdtemp(prefix="vp_test_unsound_reason_reported_")
with open(os.path.join(d, "warnings.txt"), "w") as fh:
    fh.write("KLEE: WARNING: executable has module level assembly (ignoring)\n")
    fh.write(f"KLEE: WARNING: {fn}: undo log overflow\n")
    fh.write(f"KLEE: WARNING: {fn}: undo log overflow\n")
    fh.write(f"KLEE: WARNING: {fn}: store outside the registered pre-state\n")
w = engine.unsound_reasons(d)
check("the reason is read back, with its path count", w.get("undo log overflow", (0,))[0] == 2, w)
check("and so is a harness reason beside it", "store outside the registered pre-state" in w, w)

# the earlier spelling still parses, so an old run's output is not lost
d2 = tempfile.mkdtemp(prefix="vp_test_unsound_reason_reported_old_")
with open(os.path.join(d2, "warnings.txt"), "w") as fh:
    fh.write("KLEE: WARNING: vp__mark_unsound: undo log overflow\n")
check("the older spelling still parses", engine.unsound_reasons(d2).get("undo log overflow", (0,))[0] == 1,
      engine.unsound_reasons(d2))

cap_only = {"unsound": True, "unsound_why": {"undo log overflow": (1, [])}}
txt = engine.unsound_detail(cap_only)
check("the detail names the reason", "undo log overflow" in txt, txt)
check("and says a harness change cannot reach it", "engine capacity limit" in txt, txt)
hp = engine.unsound_detail({"unsound": True, "unsound_why": {"store outside the registered pre-state": (3, [])}})
check("a harness reason is not called a capacity limit", "engine capacity limit" not in hp, hp)

check("the undo log is a capacity reason", "undo log overflow" in engine.CAPACITY_REASONS)
check("an escaping store is not", "store outside the registered pre-state" not in engine.CAPACITY_REASONS)

check("ENGINE_CAPACITY exists", "ENGINE_CAPACITY" in signals.ALL)
check("the agent is never shown it", "ENGINE_CAPACITY" not in signals.AGENT_VISIBLE)
check("and it is not sent back to be re-derived", "ENGINE_CAPACITY" not in signals.RECHECKABLE)
check("HARNESS_UNSOUND still reaches the agent", "HARNESS_UNSOUND" in signals.AGENT_VISIBLE)

# the routing itself, not the text that implements it: a source match does not show whether the signal
# comes out right
sys.path[:0] = [os.path.join(SRC, "contract_synthesis")]
import synthesize                                                                 # noqa: E402
_c = {"function": "f", "violation": {"present": True, "paths": 2},
      "domain": {"inputs": 65536, "space": 65536, "paths": 3},
      "observation": {"bytes": [4]}, "coverage": {"reached": 1},
      "bound_validation": {"checked": True, "missed": 0, "spurious": 0, "by": "paths"}}


def _diag(why):
    f = {"queries": 7, "exploration_completed": True, "path_loss": False, "reasons": []}
    return synthesize.diagnose(dict(_c), f, [object(), object()],
                               {"unsound": True, "unsound_why": why})[0]


check("diagnose routes a capacity-only run away from the agent",
      _diag({"call log overflow": (1, [])}) == "ENGINE_CAPACITY", _diag({"call log overflow": (1, [])}))
check("and a harness reason to it", _diag({"store outside the registered pre-state": (3, [])}) == "HARNESS_UNSOUND",
      _diag({"store outside the registered pre-state": (3, [])}))

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
