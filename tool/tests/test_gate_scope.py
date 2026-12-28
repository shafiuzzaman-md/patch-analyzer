#!/usr/bin/env python3
"""The gate scoped to the target object.

A replayed input that faults off the target object, in off-criteria code reached through a
null-frontier word, is an environment boundary the checker M does not score, not a missed
violation. These checks cover the record parse (the at_obj field), the fault tally
(fault_class), and that diagnose raises GATE_INCOMPLETE on a fault AT the object but not on
an environment fault. No ARVO image, no KLEE. Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import contract as K                                            # noqa: E402
from synthesize import diagnose                                 # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


# --- the record carries at_obj as the trailing integer ---------------------- #
# declared faulted first in_obj off_obj excluded assumes at_obj
def parse_one(line):
    # parse a single record line the way _replay_lines does, via the Rec builder
    p = line.split()
    return K.Rec(int(p[0]), int(p[1]), int(p[5]) if len(p) > 5 else 0,
                 int(p[6]) if len(p) > 6 else 0, int(p[2]) if len(p) > 2 else -1,
                 int(p[7]) if len(p) > 7 else 0)


r = parse_one("0 1 5 0 1 0 0 0")        # faulted off the object (off_obj=1, at_obj=0)
check(r.faulted == 1 and r.declared == 0 and r.at_obj == 0,
      "a record with at_obj=0 parses: faulted, not declared, off the object")
r = parse_one("0 1 5 1 0 0 0 1")        # faulted on the object (at_obj=1)
check(r.at_obj == 1, "a record with at_obj=1 parses as at the object")
r = parse_one("1 1")                    # a minimal record has no at_obj (defaults 0)
check(r.at_obj == 0, "a minimal 2-field record defaults at_obj to 0")

# the record regex admits the 8-integer line
check(K.RECORD.fullmatch("0 1 5 1 0 0 0 1\n") is not None,
      "the RECORD regex admits the 8-integer record (at_obj appended)")
check(K.RECORD.fullmatch("0 1 5 1 0 0 0 1 bt=0x4011aa,0x401234\n") is not None,
      "the RECORD regex admits at_obj before the bt= field")

# --- the fault tally scopes missed to the target object --------------------- #
check(K.fault_class(declared=0, faulted=1, at_obj=1) == "ok",
      "a fault in the target object's guard span is M failing, as KLEE's out-of-bound pointer on it is")
check(K.fault_class(declared=0, faulted=1, at_obj=0) == "env",
      "a fault off the target object is an environment boundary, not missed")
check(K.fault_class(declared=1, faulted=0, at_obj=0) == "spurious",
      "the bound firing with no fault is spurious (inherently at the object)")
check(K.fault_class(declared=1, faulted=1, at_obj=1) == "ok",
      "the bound firing on a real fault at the object is agreement, not a miss")


# --- diagnose: GATE_INCOMPLETE fires at the object, not on env faults -------- #
def contract_with(missed, spurious, env_faults):
    """A minimal admitted-shaped contract whose only open question is the gate tally."""
    return {
        "function": "f", "admitted": True,
        "domain": {"queries": 10, "exploration_completed": True, "paths": 20, "reasons": [],
                   "space": 65536, "inputs": 450},
        "sink_object": {"enabled": True, "E_is_object_end": True},
        "coverage": {"reached": 5, "blocks": 5, "fraction": 1.0},
        "observation": {"bytes": [8]},
        "violation": {"present": True, "paths": 1, "witness": [0]},
        "bound_validation": {"checked": True, "scope": "x", "E_is_object_end": True,
                             "missed": missed, "spurious": spurious, "env_faults": env_faults,
                             "first_missed": [], "first_spurious": [], "first_env": [1, 2],
                             "per_path_mismatch": 0, "fires_on": 1, "replayed": 450,
                             "full": False},
        "escapes_v": [], "harness_unsound": False,
    }


sig, _ = diagnose(contract_with(missed=1, spurious=0, env_faults=0),
                  {"queries": 10, "exploration_completed": True, "reasons": []},
                  [None] * 20, {"unsound": False})
check(sig == "GATE_INCOMPLETE",
      "a missed violation AT the target object raises GATE_INCOMPLETE")

sig, _ = diagnose(contract_with(missed=0, spurious=0, env_faults=135),
                  {"queries": 10, "exploration_completed": True, "reasons": []},
                  [None] * 20, {"unsound": False})
check(sig != "GATE_INCOMPLETE",
      "135 environment faults off the target object do NOT raise GATE_INCOMPLETE")
check(sig is None,
      "with no missed/spurious at the object, the contract is admitted (diagnose -> None)")

# a real overrun of the target object is still caught: detection is untouched
sig, _ = diagnose(contract_with(missed=3, spurious=0, env_faults=10),
                  {"queries": 10, "exploration_completed": True, "reasons": []},
                  [None] * 20, {"unsound": False})
check(sig == "GATE_INCOMPLETE",
      "a missed violation at the object still blocks even when env faults also occur")

# no path finished before the engine's limit (KLEE killed with no test):
# a budget fact, EXPLORATION_PARTIAL, not "no block ran" (NO_WRITE_SET)
c0 = contract_with(missed=0, spurious=0, env_faults=0)
c0["violation"] = {"present": True, "paths": 0, "witness": None}
c0["coverage"] = {"reached": 0, "blocks": 5, "fraction": 0.0}
sig, _ = diagnose(c0, {"queries": 10, "exploration_completed": False, "reasons": ["killed"]}, [], {"unsound": False})
check(sig == "EXPLORATION_PARTIAL", "a run that finished no path before its limit is EXPLORATION_PARTIAL (%s)" % sig)

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
