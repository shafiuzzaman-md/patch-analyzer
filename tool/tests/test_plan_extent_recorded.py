#!/usr/bin/env python3
"""A plan's object extent is recorded whether or not the plan names a redzone.

carve_plan.json is written for a plan with an extent and no redzone too, so a later process reads the extent the
contract recorded and phase 1 does not set the admitted contract aside as stale.

1. carve_plan_record: an extent without a redzone is recorded at the redzone in effect; a redzone alone, a split
   and a frontier are recorded too; a plan with neither records nothing.
2. the record read back (targetspec.carve_extent) is the extent synthesis gave the target, so the contract's
   recorded extent and a later process's agree (contract.retry_reasons).

Ends with ALL TESTS PASSED.
"""
import json, os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_plan_extent_recorded_")
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis", "differential_analysis",
                                               "patch_impact_analysis")] + [SRC, os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

td, T = gtoy.make(TMP)
os.environ.update(VP_TARGETS=td, VP_TARGET="gtoy", VP_SINK_OBJECT="1", VP_RZ="8", VP_ZERO_SLACK="1")
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import targetspec, contract as contract_mod                             # noqa: E402
import synthesize as SY                                                 # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


EXT = {"object_size": 2040, "neighbour": True, "object_size_reported": 2056}

print("\n[1.] carve_plan_record")
r = SY.carve_plan_record({"layout": "OWN", "extent": dict(EXT)})
check("an extent without a redzone is recorded", r is not None and r.get("object_size") == 2040, r)
check("at the redzone in effect", r and r["rz"] == 8, r)
check("with the rest of the extent beside the size",
      r and r.get("object_extent") == {"neighbour": True, "object_size_reported": 2056}, r)
check("a redzone alone is recorded as before",
      SY.carve_plan_record({"rz": 24}) == {"rz": 24, "split": False}, SY.carve_plan_record({"rz": 24}))
check("a plan's own redzone is kept beside an extent",
      SY.carve_plan_record({"rz": 40, "extent": dict(EXT)})["rz"] == 40)
check("a split and a frontier are recorded as before",
      SY.carve_plan_record({"rz": 8, "assume": {"split": True}}, True) == {"rz": 8, "split": True, "frontier": True})
check("neither a redzone nor an extent records nothing", SY.carve_plan_record({"layout": "OWN"}) is None)

print("\n[2.] the record read back is the extent synthesis gave the target")
d = os.path.join(TMP, "t1"); os.makedirs(d)
tg = types.SimpleNamespace(directory=d)
check("no record, no extent", targetspec.carve_extent(tg) == {}, targetspec.carve_extent(tg))
with open(os.path.join(d, "carve_plan.json"), "w") as fh:
    json.dump(r, fh)
check("carve_extent reads the plan's extent", targetspec.carve_extent(tg) == EXT, targetspec.carve_extent(tg))
check("carve_rz reads the redzone in effect", targetspec.carve_rz(tg) == 8, targetspec.carve_rz(tg))

target = targetspec.TARGETS["gtoy"]
was = getattr(target, "object_extent", None)
try:
    target.object_extent = dict(EXT)                       # as propose leaves it in the synthesis process
    c = {"object_extent": dict(target.object_extent)}      # as contract.derive records it
    target.object_extent = targetspec.carve_extent(tg)     # as a later process reads it
    why = [w for w in contract_mod.retry_reasons(target, c) if "object extent" in w]
    check("phase 1 finds no changed extent", why == [], why)
    target.object_extent = {}                              # nothing recorded
    why = [w for w in contract_mod.retry_reasons(target, c) if "object extent" in w]
    check("and still names one that did change", len(why) == 1 and "none, not the 2040" in why[0], why)
finally:
    target.object_extent = was

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
