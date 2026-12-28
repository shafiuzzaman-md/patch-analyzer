#!/usr/bin/env python3
"""A domain the counter measures is not refused (synthesize.diagnose). A harness that evaluates a
klee_assume over a domain too large to enumerate gets inputs=None and by="counting" (contract.py), and run.py reports its
size as the counter measures it, so diagnose does not answer DOMAIN_NOT_COUNTED for it.
No ARVO image, no KLEE. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
from synthesize import diagnose                                 # noqa: E402

fails = []


def check(ok, msg):
    print(("  ok:   " if ok else "  FAIL: ") + msg)
    if not ok:
        fails.append(msg)


def contract_with(dom):
    """test_gate_scope's admitted-shaped contract, with the domain given."""
    return {
        "function": "f", "admitted": True,
        "domain": dict({"queries": 10, "exploration_completed": True, "paths": 20, "reasons": []}, **dom),
        "sink_object": {"enabled": True, "E_is_object_end": True},
        "coverage": {"reached": 5, "blocks": 5, "fraction": 1.0},
        "observation": {"bytes": [8]},
        "violation": {"present": True, "paths": 1, "witness": [0]},
        "bound_validation": {"checked": True, "scope": "x", "E_is_object_end": True, "missed": 0, "spurious": 0,
                             "env_faults": 0, "first_missed": [], "first_spurious": [], "first_env": [],
                             "per_path_mismatch": 0, "fires_on": 1, "replayed": 450, "full": False},
        "escapes_v": [], "harness_unsound": False,
    }


facts = {"queries": 10, "exploration_completed": True, "reasons": []}
sig, _ = diagnose(contract_with({"inputs": None, "assumes": True, "by": "counting", "space": 1 << 64}), facts, [None] * 20,
                  {"unsound": False})
check(sig != "DOMAIN_NOT_COUNTED", f"an assume over a large domain the counter measures is not refused ({sig})")
sig, _ = diagnose(contract_with({"inputs": None, "assumes": True, "space": 1 << 64}), facts, [None] * 20, {"unsound": False})
check(sig == "DOMAIN_NOT_COUNTED", f"one marked for no counting still is ({sig})")
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
