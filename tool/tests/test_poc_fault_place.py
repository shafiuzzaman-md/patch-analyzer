#!/usr/bin/env python3
"""Where the reported input faults decides what C4 says.

A fault off the target object, before the reported access, is POC_NOT_REPRODUCED naming its line, not
GATE_INCOMPLETE. A fault in the
object's guard span is M failing, as KLEE's out-of-bound pointer on the object is, so the gate tally counts it as
agreement (the pointer stored and loaded again, so the probe does not see it based on the
object). The replay's guard is a span, not a page, and a region the capture cut short is allocated whole. No ARVO image, no KLEE. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import contract as K                                            # noqa: E402
from synthesize import diagnose                                 # noqa: E402

fails = []


def check(ok, msg):
    print(("  ok:   " if ok else "  FAIL: ") + msg)
    if not ok:
        fails.append(msg)


def contract_with(poc):
    return {"function": "f", "admitted": False, "poc": poc,
            "domain": {"queries": 0, "exploration_completed": True, "paths": 0, "reasons": []},
            "sink_object": {"enabled": True, "E_is_object_end": True}}


FACTS = {"queries": 0, "exploration_completed": True, "reasons": []}
base = {"bytes": [1, 0], "in_domain": True, "faulted": True, "declared": False, "checks_in_function": 3,
        "excluded_by_assume": False}

print("[a fault off the target object]")
sig, why = diagnose(contract_with(dict(base, at_obj=False, fault_line=499)), FACTS, [], {"unsound": False})
check(sig == "POC_NOT_REPRODUCED" and "line 499" in why and "off the target object" in why, f"{sig}: {why}")
sig, why = diagnose(contract_with(dict(base, at_obj=False, fault_line=None)), FACTS, [], {"unsound": False})
check(sig == "POC_NOT_REPRODUCED" and "line" not in why.split("faults")[1][:6], f"no line known: {why}")

print("[a fault at the object the probe missed]")
sig, why = diagnose(contract_with(dict(base, at_obj=True, fault_line=515)), FACTS, [], {"unsound": False})
check(sig == "GATE_INCOMPLETE", f"a record with declared unset at the object is still the gate's miss: {sig}")
sig, why = diagnose(contract_with(dict(base)), FACTS, [], {"unsound": False})
check(sig == "GATE_INCOMPLETE", f"the default mode (no at_obj) keeps its old reading: {sig}")

print("[the tally]")
check(K.fault_class(declared=0, faulted=1, at_obj=1) == "ok", "a fault in the object's guard span is M failing")
check(K.fault_class(declared=0, faulted=1, at_obj=0) == "env", "a fault elsewhere is still the environment's")

print("[the replay's guard spans]")
import replaygen                                                # noqa: E402
src = open(replaygen.__file__).read()
check("VP_GUARD_SPAN" in src and "MAP_NORESERVE" in src and "fa >= vp_d - vp_gd" in src
      and "fa < vp_d + vp_span + vp_gd" in src, "PROT_NONE spans before and after the object, and at_obj over them")
print("[a region the capture cut short]")
import materialize                                              # noqa: E402
check(materialize.region_alloc_size({"size": 65584, "alloc_size": 131102, "truncated": True}) == 131102,
      "A task's src is allocated at its 131102 bytes")
check(materialize.region_alloc_size({"size": 8, "alloc_size": None}) == 8, "an unknown allocation keeps the captured size")
check(materialize.region_alloc_size({"size": 64, "alloc_size": 1 << 30}) == 64, "past the cap, the captured size")
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
