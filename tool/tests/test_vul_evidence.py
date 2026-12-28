"""test_vul_evidence.py -- a constraint on the vulnerability domain stands where the vulnerable version supports it
: (a) an assume inside a stub whose stated constraint the evidence supports is admitted by the
domain lock; (b) one inside a stub whose evidence fails, and one outside any stub, are refused with the rule named;
(c) both agents are told the rule they validate by."""
import os, sys
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
import harness_check as hc, loop, own_edit                            # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
    if not cond:
        FAILS.append(name)


draft = "void vp_harness_setup(void)\n{\n}\n"
agent = ("int open_res(int k)\n{\n    int vp_code;\n    klee_make_symbolic(&vp_code, sizeof(vp_code), \"r\");\n"
         "    klee_assume(vp_code == 0 || vp_code == -9);\n    return vp_code;\n}\n"
         "int other(int k)\n{\n    int v;\n    klee_make_symbolic(&v, sizeof(v), \"o\");\n    klee_assume(v == 1);\n"
         "    return v;\n}\n" + draft)
ok_rec = [{"callee": "open_res", "kind": "stub", "constraint_evidence": {"ok": True}, "failures": []},
          {"callee": "other", "kind": "stub", "constraint_evidence": {"ok": False}, "failures": ["C2: ..."]}]
allowed = hc.evidence_allows({}, hc.stub_assumes(agent, ok_rec))
out = hc.locked_check(draft, agent, "f", allowed_assume=allowed)
check("(a) the assume in the stub whose constraint the vulnerable version supports is admitted",
      not any("vp_code" in x for x in out), out)
check("(b) the assume in the stub whose evidence fails is refused, the rule named",
      any("v == 1" in x and "no evidence from the vulnerable version" in x for x in out), out)
glob_agent = draft.replace("{\n}", "{\n    klee_assume(vp_a0 < 4);\n}")
out2 = hc.locked_check(draft, glob_agent, "f", allowed_assume=hc.evidence_allows({}, set()))
check("(b) an assume outside any checked form is refused", any("vp_a0 < 4" in x for x in out2), out2)
src = open(loop.__file__).read()
check("(c) the synthesis agent is told the rule", "Constraints are the vulnerable version's" in src
      and "check_harness applies exactly these rules" in src)
check("(c) the candidate-side agent is told the rule", "Constraints are the vulnerable version's" in own_edit.PROMPT)
print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED")
sys.exit(1 if FAILS else 0)
