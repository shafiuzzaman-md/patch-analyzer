#!/usr/bin/env python3
"""A plan built without a base takes the carried keys synthesis recorded for the carve.

1. carried: the carve's own record, else carve_carried.json's, filtered to CARRIED; {} on a missing or broken file.
2. plan_for: no base takes the recorded keys; a base, even an empty one, is used as given.
3. the emitted harness of a base-less plan is the one the base gives.
4. synthesize records the keys before the domain step and in carve_carried.json; the tools and widen pass no base.

Ends with ALL TESTS PASSED.
"""
import json, os, re, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_plan_carried_keys_")
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis", "differential_analysis",
                                               "patch_impact_analysis")] + [SRC, os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

td, T = gtoy.make(TMP)
os.environ.update(VP_TARGETS=td, VP_TARGET="gtoy", VP_SINK_OBJECT="1", VP_RZ="8", VP_ZERO_SLACK="1")
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import materialize, domain_gate as DG, targetspec                       # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


CP = os.path.join(T, DG.CARRIED_FILE)
PLAN = os.path.join(T, "carve_plan.json")
REC = {"layout": "OWN", "sink_local": True, "local_size": 64, "global_bytes": {"_bfd_std_section": 1120},
       "reads_through": [{"kind": "param", "index": 0}], "arg_pairs": [[0, 1]],
       "count_bounds": [{"region": 0, "off": 0, "width": 4, "max": 3}], "oracle": {"status": "ok"}}


def fresh():
    return materialize.Carve.load(T)


def put(d):
    with open(CP, "w") as fh:
        fh.write(d if isinstance(d, str) else json.dumps(d))


print("[1. carried]")
if os.path.exists(CP):
    os.remove(CP)
check("no record: nothing carried", DG.carried(fresh()) == {})
with open(PLAN, "w") as fh:
    json.dump({"rz": 8, "split": False, "carried": REC}, fh)
check("carve_plan.json is not the record", DG.carried(fresh()) == {})
put(dict(REC, extent={"object_size": 9}, n=4))
check("the file's record, CARRIED keys only", DG.carried(fresh()) == REC, DG.carried(fresh()))
put("{not json")
check("a broken file: nothing carried", DG.carried(fresh()) == {})
put([1, 2])
check("a record that is no object: nothing carried", DG.carried(fresh()) == {})
check("a carve with no directory: nothing carried", DG.carried(object()) == {})
put(REC)
c = fresh()
got = DG.carry(c, {"layout": "OWN", "local_size": 16, "n": 4, "parts": []})
check("carry returns the plan's CARRIED keys", got == {"layout": "OWN", "local_size": 16}, got)
check("the carve's own record comes before the file's", DG.carried(c) == {"layout": "OWN", "local_size": 16})
check("carried hands out a copy", DG.carried(c) is not c.carried)
check("an empty own record is still the carve's", DG.carry(c, {}) == {} and DG.carried(c) == {})
check("targetspec still reads the redzone beside it", targetspec.carve_rz(targetspec.TARGETS["gtoy"]) == 8)

print("[2. plan_for]")
c = fresh()
locs = [(1, 0)]
p = DG.plan_for(c, locs, 1)
check("no base: the recorded keys", all(p.get(k) == v for k, v in REC.items()), {k: p.get(k) for k in REC})
check("and the plan is the gate's", p.get("domain_rule") == DG.RULE and p["parts"] == [
    {"kind": "region", "region": 1, "off": 0}], p.get("parts"))
p = DG.plan_for(c, locs, 1, {})
check("an empty base is used as given", not any(k in p for k in REC if k != "layout") and p["layout"] == "OWN", p)
p = DG.plan_for(c, locs, 1, {"local_size": 16, "sink_local": True, "n": 9})
check("a base is used as given", p.get("local_size") == 16 and "global_bytes" not in p and p["n"] == 1, p)
os.remove(CP)
p = DG.plan_for(fresh(), locs, 1)
check("no base and no record: the plain plan", not any(k in p for k in REC if k != "layout"), p)

print("[3. the emitted harness]")
# Closure.h declares an object of a type only the project's headers name
CLOSURE = "extern asection _bfd_std_section[4];\n"
SIZED = "unsigned char _bfd_std_section[1120] __attribute__((aligned(16)));"
base = {"layout": "OWN", "oracle": {}, "global_bytes": {"_bfd_std_section": 1120}}
c = fresh()
want = materialize.emit_harness(c, DG.plan_for(c, locs, 1, base), CLOSURE, gtoy.SIG, blob_dir=TMP)
bare = materialize.emit_harness(c, DG.plan_for(c, locs, 1), CLOSURE, gtoy.SIG, blob_dir=TMP)
check("the base's harness sizes the object in bytes", SIZED in want, want[:600])
check("with no record a base-less plan declares the project's type", SIZED not in bare and "asection" in bare)
put(base)
c2 = fresh()
got = materialize.emit_harness(c2, DG.plan_for(c2, locs, 1), CLOSURE, gtoy.SIG, blob_dir=TMP)
check("with the record it emits the base's harness", got == want)
c3 = fresh()
DG.carry(c3, base)
os.remove(CP)
got = materialize.emit_harness(c3, DG.plan_for(c3, locs, 1), CLOSURE, gtoy.SIG, blob_dir=TMP)
check("as it does from the carve's own record, with no file", got == want)

print("[4. the wiring]")
syn = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
i, j = syn.find("DG.carry(carve, plan)   "), syn.find("plan = self.domain_step(carve, plan, n_job")
check("synthesize records the keys before the domain step", 0 < i < j, (i, j))
check("and writes them beside the carve, not into carve_plan.json",
      "DG.CARRIED_FILE), json.dumps(car))" in syn and '"carried"' not in syn)
tools = open(os.path.join(SRC, "agent", "phase1_tools.py")).read()
check("check_domain passes no base", re.search(r"DG\.check\(tgt, carve, locs, self\._n\(\), self\._closure_text\(\),"
                                               r"\s*self\._scratch\(\"domain\"\)\)", tools) is not None)
wd = open(os.path.join(SRC, "contract_synthesis", "widen.py")).read()
check("widen builds its plans with no base", len(re.findall(r"DG\.plan_for\(carve, locs, (?:n|len\(locs\))\)", wd)) == 3)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
