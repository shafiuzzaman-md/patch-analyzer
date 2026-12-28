#!/usr/bin/env python3
"""split_by_spec's conjunction renames the vulnerable version's non-input arrays apart, so a candidate
path's vp_mfail is not equated with the spec run's. A noop's violation is remaining, so S_vul is the
same for every candidate. Needs z3 and ganak (run under /opt/counting/bin/python). Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "patch_impact_analysis"), os.path.join(SRC, "common"),
                os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
try:
    import count as CT
except SystemExit as e:
    print(f"counting needs z3: {e}")
    sys.exit(1)

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_split_apart_", dir=os.environ.get("TMPDIR"))
DECL = ("(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
        "(declare-fun vp_mfail () (Array (_ BitVec 32) (_ BitVec 8) ) )\n")
IN = "(select  vp_input (_ bv0 32) )"
MF = "(select  vp_mfail (_ bv0 32) )"


def text(*cs):
    body = cs[0]
    for c in cs[1:]:
        body = f"(and  {body} {c})"
    return DECL + f"(assert {body})\n(check-sat)\n(exit)\n"


# the candidate's path: input 2, on which it violates; its own M record reads 2
p = os.path.join(d, "test000002.smt2")
open(p, "w").write(text(f"(=  (_ bv2 8) {IN})", f"(=  (_ bv2 8) {MF})"))
# the vulnerable version's violating term over the same input, its own M record reading 1
viol = text(f"(=  (_ bv2 8) {IN})", f"(=  (_ bv1 8) {MF})")
arrays = {"vp_input": 1, "vp_mfail": 1}
CT.PATH_DEPENDENT = set()
n, _ = CT.count_path(p, arrays, "ganak")
check("the path holds one input", n == 1, n)
parts = CT.split_by_spec(p, n, {"excluded": [], "violating": [viol], "complete": True}, arrays)
check("the vulnerable version's violation on it is remaining", parts and parts["remaining"] == 1, parts)
check("nothing is introduced", parts and parts["introduced"] == 0, parts)
# an input the vulnerable version does not violate on stays introduced
viol3 = text(f"(=  (_ bv3 8) {IN})", f"(=  (_ bv1 8) {MF})")
parts = CT.split_by_spec(p, n, {"excluded": [], "violating": [viol3], "complete": True}, arrays)
check("a violation f does not share is introduced", parts and parts["introduced"] == 1 and parts["remaining"] == 0, parts)
print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
