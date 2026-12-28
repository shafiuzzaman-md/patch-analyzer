#!/usr/bin/env python3
"""The agent's check_harness passes the loop's state_bound (VP_L_STATE_BOUND, loop.other_seen()) to
harness_check.check in the synthesis phase, as the submission check does. Host only.
Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile, time, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), os.path.join(SRC, "agent"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ["VP_L_LOOP"] = "1"
import phase1_tools as P                                                        # noqa: E402
import harness_check as hc                                                      # noqa: E402
import synthesize as SY                                                         # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_check_harness_state_bound_", dir=os.environ.get("TMPDIR"))
draft = "void vp_harness_setup(void)\n{\n}\nint vp_harness_call(void)\n{\n  return 0;\n}\n"
open(os.path.join(d, "draft.c"), "w").write(draft)
os.environ["VP_L_DRAFT"] = os.path.join(d, "draft.c")
os.environ["VP_L_ROUND"] = "2"
os.environ["VP_L_N"] = "2"
os.environ["VP_L_POC"] = "0102"
os.environ.pop("VP_G2_CTX", None)
inst = P.Instruments.__new__(P.Instruments)
inst.target = types.SimpleNamespace(name="toy", function="F", directory=d, poc={}, report={},
                                    path=lambda n: os.path.join(d, n), source_tree=lambda: None, source_file="F.c")
inst.root, inst.budget, inst.deadline, inst.calls = d, 1800, time.time() + 1800, 0
inst.arts = None
inst.build = lambda harness, closure="": "ok. the engine's object is 8 bytes"
inst.klee = lambda harness, closure="", max_time=None, bound_t=None: "V yes | COV complete"
inst.validate = lambda harness, closure="": "found: 0102 faults at line 9, the report's line."
inst._carve = lambda: types.SimpleNamespace(d={"function": "F"})
inst._leak = lambda h, c: None
inst._place = lambda dd, h, c: (open(os.path.join(dd, "harness.c"), "w").write(h), os.path.join(dd, "harness.c"))[1]
inst._loop_extra = lambda *a, **k: "pass"
seen = []
_check, _fid = hc.check, SY.f_identifiers
hc.check = lambda *a, **k: (seen.append(k.get("state_bound")), {"ok": True})[1]
SY.f_identifiers = lambda t: ()
try:
    print("[check_harness's state_bound]")
    for phase, flag, want in (("synthesis", "1", True), ("synthesis", "0", False), ("synthesis", None, False),
                              ("own", "1", False)):
        os.environ["VP_L_PHASE"] = phase
        os.environ.pop("VP_L_STATE_BOUND", None)
        if flag is not None:
            os.environ["VP_L_STATE_BOUND"] = flag
        del seen[:]
        inst.deadline = time.time() + 1800
        out = inst.call("check_harness", {"harness": draft})
        check(f"phase {phase}, VP_L_STATE_BOUND {flag}: state_bound is {want}", seen[:1] == [want], (seen, out[-300:]))
finally:
    hc.check, SY.f_identifiers = _check, _fid

print("[the loop exports what its submission check passes]")
src = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
check("synthesize sets VP_L_STATE_BOUND from loop.other_seen() with the round's phase",
      'os.environ["VP_L_STATE_BOUND"] = "1" if self.loop.other_seen() else "0"' in src)
check("the submission check still takes loop.other_seen()",
      "state_bound=bool(self.loop is not None and self.loop.other_seen())" in src)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
