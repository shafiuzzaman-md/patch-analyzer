#!/usr/bin/env python3
"""The frontier is turned on where the specification run never reaches it.

  Where the vulnerable F faults before it calls anything, every callee is one the PoC run never reached, and a
  candidate would run on through their zero-returning stubs to a fault no version owns. At admission the
  specification run is made once more with the frontier on; where it is the same run and no path ends at the
  frontier, carve_plan.json records the frontier.

Ends with ALL TESTS PASSED.
"""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
os.environ.setdefault("VP_TARGET", "strntol")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis")]
import synthesize as S                                                  # noqa: E402
import wrapper                                                          # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def C(paths, viol, done=True):
    return {"domain": {"paths": paths, "exploration_completed": done}, "violation": {"paths": viol}}


print("frontier_same")
check("the same completed run with no path at the frontier", S.frontier_same(C(2, 1), C(2, 1), 0))
check("a path ended at the frontier", not S.frontier_same(C(2, 1), C(2, 1), 1))
check("another number of paths", not S.frontier_same(C(2, 1), C(3, 1), 0))
check("another number of violating paths", not S.frontier_same(C(2, 1), C(2, 2), 0))
check("the second run stopped at its limit", not S.frontier_same(C(2, 1), C(2, 1, False), 0))
check("the admitted run stopped at its limit", not S.frontier_same(C(2, 1, False), C(2, 1), 0))
check("no contract from the second run", not S.frontier_same(C(2, 1), None, 0))

print("frontier_stops")
check("the specification hook warns", 'klee_warning("vp_frontier_stop");' in wrapper.FRONTIER_SPEC.format())
with tempfile.TemporaryDirectory() as d:
    check("no run, no stop", S.frontier_stops(d) == 0)
    os.makedirs(os.path.join(d, "spec", "kleeout"))
    with open(os.path.join(d, "spec", "kleeout", "warnings.txt"), "w") as fh:
        fh.write("KLEE: WARNING: vp__frontier_spec: vp_frontier_stop\nKLEE: WARNING: undefined reference\n"
                 "KLEE: WARNING: vp__frontier_spec: vp_frontier_stop\n")
    check("one per path that ended there", S.frontier_stops(d) == 2)


class T:
    name = "t202"
    def __init__(self, directory, frontier=False):
        self.directory, self.frontier = directory, frontier


print("frontier_unreached")
keep = (S.L.WORK, S.engine.frontier_names, S.contract_mod.derive, S.blind.runtime_confiner)
with tempfile.TemporaryDirectory() as d:
    tdir, work = os.path.join(d, "target"), os.path.join(d, "work")
    os.makedirs(tdir); os.makedirs(work)
    plan = os.path.join(tdir, "carve_plan.json")
    made = []

    def derive(stops, c2):
        def f(target, harness, n, w, max_time=900):
            made.append((target.frontier, harness, n, max_time))
            os.makedirs(os.path.join(w, "spec", "kleeout"), exist_ok=True)
            with open(os.path.join(w, "spec", "kleeout", "warnings.txt"), "w") as fh:
                fh.write("KLEE: WARNING: vp__frontier_spec: vp_frontier_stop\n" * stops)
            if c2 is None:
                raise RuntimeError("no build")
            return c2, {}, [], {}
        return f
    try:
        S.L.WORK = work
        S.blind.runtime_confiner = lambda t: None
        S.engine.frontier_names = lambda t: ["callee_a", "callee_b"]

        def reset():
            with open(plan, "w") as fh:
                json.dump({"rz": 16, "split": False}, fh)
            del made[:]

        reset(); t = T(tdir)
        S.contract_mod.derive = derive(0, C(2, 1))
        check("on: the same run, no path at the frontier", S.frontier_unreached(t, C(2, 1), "h.c", 8, 60) is True)
        check("the trial ran with the frontier on, at the admitted harness and width",
              made == [(True, "h.c", 8, 60)], str(made))
        check("the target keeps it", t.frontier is True)
        check("carve_plan.json records it beside the redzone",
              json.load(open(plan)) == {"rz": 16, "split": False, "frontier": True}, open(plan).read())

        reset(); t = T(tdir)
        S.contract_mod.derive = derive(1, C(2, 1))
        check("off: a path of the specification run ends at the frontier",
              S.frontier_unreached(t, C(2, 1), "h.c", 8, 60) is False and t.frontier is False)
        check("carve_plan.json is left as it was", json.load(open(plan)) == {"rz": 16, "split": False})

        reset(); t = T(tdir)
        S.contract_mod.derive = derive(0, C(3, 1))
        check("off: another number of paths", S.frontier_unreached(t, C(2, 1), "h.c", 8, 60) is False
              and t.frontier is False and "frontier" not in json.load(open(plan)))

        reset(); t = T(tdir)
        S.contract_mod.derive = derive(0, None)
        check("off: the trial did not build", S.frontier_unreached(t, C(2, 1), "h.c", 8, 60) is False
              and t.frontier is False and "frontier" not in json.load(open(plan)))

        reset(); t = T(tdir, frontier=True)
        S.contract_mod.derive = derive(0, C(2, 1))
        check("the probe's frontier is left alone", S.frontier_unreached(t, C(2, 1), "h.c", 8, 60) is False
              and not made and t.frontier is True)

        reset(); t = T(tdir)
        check("no trial where the admitted run stopped at its limit",
              S.frontier_unreached(t, C(2, 1, False), "h.c", 8, 60) is False and not made)

        S.engine.frontier_names = lambda t: []
        reset(); t = T(tdir)
        check("no trial where the PoC run reached every callee",
              S.frontier_unreached(t, C(2, 1), "h.c", 8, 60) is False and not made)

        S.engine.frontier_names = lambda t: ["callee_a"]
        os.remove(plan); del made[:]; t = T(tdir)
        S.contract_mod.derive = derive(0, C(2, 1))
        check("a target with no carve plan gets one", S.frontier_unreached(t, C(2, 1), "h.c", 8, 60) is True
              and json.load(open(plan)).get("frontier") is True and json.load(open(plan)).get("rz"))
    finally:
        S.L.WORK, S.engine.frontier_names, S.contract_mod.derive, S.blind.runtime_confiner = keep

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}"); sys.exit(1)
print("ALL TESTS PASSED")
