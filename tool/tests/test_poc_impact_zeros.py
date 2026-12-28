"""test_poc_impact_zeros.py -- the PoC line replayed on a candidate's contract C holds C's impact objects at the captured
state: C_vul's line keeps its domain bytes, then zeros for vp_impact / vp_intro_*, then its own tail."""
import json, os, sys, tempfile
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
import own_harness as O                                               # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
    if not cond:
        FAILS.append(name)


d = tempfile.mkdtemp()
poc = [115, 21, 160, 1, 9, 1, 255, 255, 0, 0]
cv = {"poc": {"bytes": poc}, "domain": {"input_bytes": 2}}
json.dump(cv, open(os.path.join(d, "cvul.json"), "w"))
h = ("    /* vp_impact_begin */\n    static unsigned char vp_imp[12];\n    vp_make_symbolic(vp_imp, sizeof vp_imp, \"vp_impact\");\n"
     "    {\n    static unsigned char vp_reach[4];\n    vp_make_symbolic(vp_reach, sizeof vp_reach, \"vp_intro_reach\");\n"
     "    static unsigned char other[3];\n    vp_make_symbolic(other, sizeof other, \"stub_out\");\n")
open(os.path.join(d, "h.c"), "w").write(h)
c = {"impact_extension": {"extends": "cvul.json"}, "harness": {"name": "h.c"}, "poc": {"bytes": [97] * 14}}
cp = os.path.join(d, "c.json")
check("the impact objects' bytes are read from C's harness (12 + 4, not the stub's 3)", O.impact_bytes(c, cp) == 16,
      O.impact_bytes(c, cp))
got = O.poc_input(c, cp, "C")
check("C's PoC line: the domain bytes, 16 zeros, then C_vul's tail",
      got == poc[:2] + [0] * 16 + poc[2:], got)
check("under C_vul the line is C_vul's own", O.poc_input(cv, os.path.join(d, "cvul.json"), "C_vul") == poc)
check("a line no longer than the domain is unchanged", O.impact_zeros([1, 2], 2, 16) == [1, 2])
check("no impact objects: unchanged", O.impact_zeros(poc, 2, 0) == poc)
c2 = dict(c, harness={"name": "missing.c"})
check("an unreadable harness leaves the line as before", O.poc_input(c2, cp, "C") == poc)
print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED")
sys.exit(1 if FAILS else 0)
