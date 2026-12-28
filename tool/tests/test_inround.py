#!/usr/bin/env python3
"""The agent reasons inside a round: check_harness reports the loop's checks before submission (a
draft that fails C2 is reported), the round limit is 3 on both sides, the tool budget warns before it ends, and every
in-round call is logged by kind. Host only. Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile, time, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), os.path.join(SRC, "agent"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ["VP_L_LOOP"] = "1"
import phase1_tools as P                                                        # noqa: E402
import synthesize as SY                                                         # noqa: E402
import own_edit as OE                                                           # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


os.environ.pop("VP_G_ROUNDS", None)
os.environ.pop("VP_G2_ROUNDS", None)
check("own_edit's round limit is 3", OE.rounds() == 3, OE.rounds())
src = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
check("synthesis's agent round limit defaults to 3", 'os.environ.get("VP_G_ROUNDS") or 3' in src)

d = tempfile.mkdtemp(prefix="vp_test_inround_", dir=os.environ.get("TMPDIR"))
draft = "void vp_harness_setup(void)\n{\n}\nint vp_harness_call(void)\n{\n  return 0;\n}\n"
open(os.path.join(d, "draft.c"), "w").write(draft)
os.environ["VP_L_DRAFT"] = os.path.join(d, "draft.c")
os.environ["VP_L_ROUND"] = "1"
inst = P.Instruments.__new__(P.Instruments)
inst.target = types.SimpleNamespace(name="toy", function="F", directory=d, poc=[1], report={},
                                    path=lambda n: os.path.join(d, n), source_tree=lambda: None, source_file="F.c")
inst.root, inst.budget, inst.deadline, inst.calls = d, 1800, time.time() + 1800, 0
inst.arts = None
inst.build = lambda harness, closure="": "ok. the engine's object is 8 bytes"
inst.klee = lambda harness, closure="", max_time=None, bound_t=None: "V yes | COV complete"
inst.validate = lambda harness, closure="": "found: 0102 faults at line 9, the report's line."
inst._carve = lambda: None
inst._leak = lambda h, c: None
inst._place = lambda dd, h, c: (open(os.path.join(dd, "harness.c"), "w").write(h), os.path.join(dd, "harness.c"))[1]
agent = draft + ("/* VP_STUB_PLAN\n helper: influences=functionality; preserves=symbolic; how=x\n*/\n"
                 "int helper(int x)\n{\n  return 0;\n}\n")
out = inst.call("check_harness", {"harness": agent})
check("check_harness reports a draft that fails C2 (a fixed value on a callee the tool cannot rule out)",
      "STUB PLAN (C2)" in out and "fixed value" in out and "BUILD: ok" in out and "CONCRETE" in out, out)
log = [json.loads(x) for x in open(os.path.join(d, "tool_calls.jsonl"))]
check("the in-round call is logged with its kind and round",
      log and log[-1]["tool"] == "check_harness" and log[-1]["kind"] == "check_harness" and log[-1]["round"] == "1", log)
tc = SY.tool_calls_of(d, 1)
check("the round's tool calls are counted by kind for the provenance",
      tc["by_kind"].get("check_harness") == 1 and tc["check_harness"], tc)
inst.deadline = time.time() + 60
out2 = inst.call("check_harness", {"harness": draft})
check("the tool budget warns before it ends, telling the agent to submit", "WARNING" in out2 and "Submit" in out2, out2[-300:])
inst.deadline = time.time() + 1700
out3 = inst.call("check_harness", {"harness": draft})
check("no warning while the budget is ample", "WARNING" not in out3, out3[-200:])

import contract as C                                                            # noqa: E402
os.environ["VP_L_N"] = "2"
inst.deadline = time.time() + 1700
_d, _g = C.derive, SY.diagnose
C.derive = lambda *a, **k: ({"domain": {"paths": 1}, "violation": {"paths": 1}}, {"exploration_completed": True}, [None], {})
SY.diagnose = lambda c, f, p, n: ("DOMAIN_ALL_CRASHING", "M fails on every one of the 1 paths of the domain")
try:
    out4 = inst.call("check_harness", {"harness": draft})
finally:
    C.derive, SY.diagnose = _d, _g
check("check_harness reports the round's own diagnosis (DOMAIN_ALL_CRASHING)",
      "DERIVATION (the round's own diagnosis): DOMAIN_ALL_CRASHING" in out4, out4)

import harness_check as HCK                                                     # noqa: E402
seen_poc = {}
_chk, _carve = HCK.check, inst._carve
HCK.check = lambda tgt, carve, draft, agent, poc, n, work, **k: (seen_poc.update(poc=poc, tgt=tgt), {"ok": True})[1]
inst._carve = lambda: object()
inst.real_target = types.SimpleNamespace(name="real", poc=[9, 9])
os.environ["VP_L_POC"] = "0102"
inst.deadline = time.time() + 1700
try:
    inst.call("check_harness", {"harness": draft})
finally:
    HCK.check, inst._carve = _chk, _carve
check("check_harness checks against the loop's PoC (VP_L_POC) and the real target, not the blind view's empty one",
      seen_poc.get("poc") == bytes([1, 2]) and getattr(seen_poc.get("tgt"), "name", None) == "real", seen_poc)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
