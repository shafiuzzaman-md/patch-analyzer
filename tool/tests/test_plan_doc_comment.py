#!/usr/bin/env python3
"""A plan block opened as a doc comment is read, and a leaf's bound on a callee's result may cite the
callee's return statements (ecoff_set_symbol_info returns only true, so its result is at most 1).
Ends with ALL TESTS PASSED."""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC, evidence as EV                                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("\n[the plan blocks]")
DOC = """/*
 * VP_STUB_PLAN
 * f: influences=vulnerability; preserves=symbolic; constraint=source t.c:4, t.c:6; bound=vp_r <= 1
 * vprr__f: constraint=source t.c:4, t.c:6; bound=vp_r <= 1
 */
"""
plan = HC.stub_plan(DOC)
check("a doc-comment VP_STUB_PLAN is read", plan.get("f", {}).get("bound") == "vp_r <= 1"
      and "vprr__f" in plan, plan)
check("the one-line form still is", HC.stub_plan("/* VP_STUB_PLAN\n * g: constraint=recorded\n */").get("g", {})
      .get("constraint") == "recorded")
RP = "/*\n * VP_RANGE_PLAN\n * fmt (argument 1): values={1, 2}; callers=t.c:9\n */\n"
check("a doc-comment VP_RANGE_PLAN is read", EV.range_plan(RP).get(1, {}).get("name") == "fmt", EV.range_plan(RP))

print("\n[a bound cited at the callee's returns]")
tree = tempfile.mkdtemp(prefix="vp_plan_doc_comment_")
open(os.path.join(tree, "t.c"), "w").write("""#include <stdbool.h>
static bool f(int x)
{
  if (x > 2)
    return true;   /* odd */
  return (true);
}
static int g(int x)
{
  if (x)
    return 7;
  return x;
}
""")


class T:
    def source_tree(self):
        return tree


t = T()
ok, why, recs = EV.check_return_cites(t, [("t.c", "5"), ("t.c", "6")], "f", "vp_r <= 1")
check("every return cited, each a literal within the bound", ok and "each a literal within vp_r <= 1" in why, why)
ok, why, _ = EV.check_return_cites(t, [("t.c", "5")], "f", "vp_r <= 1")
check("a return left out is refused", not ok and "also returns at t.c:6" in why, why)
ok, why, _ = EV.check_return_cites(t, [("t.c", "4"), ("t.c", "5"), ("t.c", "6")], "f", "vp_r <= 1")
check("a cited line that is not a return is refused", not ok and "t.c:4 is not a return of f" in why, why)
ok, why, _ = EV.check_return_cites(t, [("t.c", "5"), ("t.c", "6")], "f", "vp_r == 0")
check("a literal the bound excludes is refused", not ok and "returns 1 at t.c:5" in why, why)
ok, why, _ = EV.check_return_cites(t, [("t.c", "11"), ("t.c", "12")], "g", "vp_r <= 7")
check("a return of a variable is recorded as cited", ok and "each a literal" not in why and "cited: every return of g" in why, why)

print("\n[the leaf check]")
DRAFT = """static unsigned char vprr__f(void)
{
    unsigned char vp_r;
    klee_make_symbolic(&vp_r, 1, "f_ret");
    return vp_r;
}
"""
AGENT = DOC.replace("t.c:4, t.c:6", "t.c:5, t.c:6") + DRAFT.replace('"f_ret");', '"f_ret");\n    klee_assume(vp_r <= 1);')
fl, recs, okset = HC.leaf_bound_check(t, DRAFT, AGENT, HC.stub_plan(AGENT))
check("the leaf's assume is admitted on the cited returns", not fl and okset == {"klee_assume(vp_r <= 1)"}
      and recs and recs[0]["ok"], (fl, recs, okset))
BAD = AGENT.replace("bound=vp_r <= 1", "bound=vp_r <= 0").replace("klee_assume(vp_r <= 1)", "klee_assume(vp_r <= 0)")
fl, recs, okset = HC.leaf_bound_check(t, DRAFT, BAD, HC.stub_plan(BAD))
check("and refused where a return lies outside it", fl and "returns 1 at t.c:5" in fl[0] and not okset, fl)
OTHER = AGENT.replace("t.c:5, t.c:6", "t.c:2, t.c:3")
fl, recs, okset = HC.leaf_bound_check(t, DRAFT, OTHER, HC.stub_plan(OTHER))
check("lines that are not returns keep the naming rule's reason", fl and "does not name vp_r" in fl[0], fl)

shutil.rmtree(tree, ignore_errors=True)
print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
