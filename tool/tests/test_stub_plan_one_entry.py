#!/usr/bin/env python3
"""A callee's VP_STUB_PLAN lines are one entry.

An agent may give each leaf's cited bound on one plan line and its influences, constraint, writes and
how on a second line for the same callee. Within one text the lines of a callee add up, in either order, so
the leaf check sees the cited bound; a later text's entry still replaces an earlier text's; an uncited leaf
bound stays refused.

Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import harness_check as HC                                              # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

d = tempfile.mkdtemp(prefix="vp_stub_plan_one_entry_")
tree = os.path.join(d, "prog"); os.makedirs(os.path.join(tree, "lib"))
open(os.path.join(tree, "lib", "reader.c"), "w").write("\n" * 9 + "my_bool read_raw(void *br, unsigned *val, unsigned bits)\n"
                                                                  "{\n    return 1;\n}\n")
tgt = types.SimpleNamespace(source_tree=lambda: tree)
draft = ("int vprr__read_raw(void *vp_stub_br, unsigned int *vp_stub_val, unsigned int vp_stub_bits) { return 1; }\n"
         "void vp_harness_setup(void){}\nint vp_harness_call(void){return 0;}\n")
BODY = ("{ unsigned int vp_stub_ret; klee_make_symbolic(&vp_stub_ret, sizeof vp_stub_ret, \"r\"); "
        "klee_assume(vp_stub_ret <= 1); return (int)vp_stub_ret; }")
stub = draft.replace("{ return 1; }", BODY)
CITED = " * read_raw: constraint=source lib/reader.c:10; bound=my_bool <= 1\n"
REST = " * read_raw: influences=vulnerability; preserves=symbolic; constraint=definition; how=a symbolic my_bool in [0,1]\n"

def run(lines):
    agent = "/* VP_STUB_PLAN\n" + lines + " */\n" + stub
    plan = HC.stub_plan(agent)
    fl, rec, ok = HC.leaf_bound_check(tgt, draft, agent, plan)
    out = HC.locked_check(draft, agent, "F", allowed_assume=HC.evidence_allows({}, ok))
    return plan, fl, rec, ok, out

print("[the cited bound on one line, the rest of the entry on a second]")
plan, fl, rec, ok, out = run(CITED + REST)
e = plan.get("read_raw", {})
check("the entry keeps the cited bound", e.get("bound") == "my_bool <= 1", str(e))
check("it keeps the second line's fields", e.get("influences") == "vulnerability" and e.get("preserves") == "symbolic", str(e))
check("a field both lines give keeps both values", e.get("constraint") == "source lib/reader.c:10, definition", str(e))
check("the leaf bound is admitted on its citation", bool(ok) and not fl and rec and rec[0]["ok"], f"{fl} {rec}")
check("the domain lock accepts the assume", not any("DOMAIN" in x for x in out), str(out))

print("\n[the same lines in the other order]")
plan, fl, rec, ok, out = run(REST + CITED)
check("the leaf bound is admitted", bool(ok) and not fl, f"{fl} {rec}")
check("the domain lock accepts the assume", not any("DOMAIN" in x for x in out), str(out))

print("\n[one line per callee reads as before]")
plan, fl, rec, ok, out = run(CITED)
check("a single line is the entry", plan.get("read_raw") == {"constraint": "source lib/reader.c:10", "bound": "my_bool <= 1"},
      str(plan))
check("a line repeated word for word adds nothing", HC.stub_plan("/* VP_STUB_PLAN\n" + CITED + CITED + " */").get("read_raw")
      == {"constraint": "source lib/reader.c:10", "bound": "my_bool <= 1"})

print("\n[no cited bound on either line: still refused]")
plan, fl, rec, ok, out = run(REST + " * read_raw: writes=*val fixed at 0\n")
check("the leaf check names the accepted form", any("constraint=source" in x for x in fl) and not ok, str(fl))
check("the domain lock refuses the assume", any("DOMAIN" in x for x in out), str(out))

print("\n[a citation that neither names the bound's output nor is a return: still refused]")
plan, fl, rec, ok, out = run(" * read_raw: constraint=source lib/reader.c:11\n * read_raw: bound=my_bool <= 1\n")
check("the citation is checked on the merged entry", not ok and any("citation does not hold" in x for x in fl), f"{fl} {rec}")
plan, fl, rec, ok, out = run(" * read_raw: constraint=source lib/reader.c:12\n * read_raw: bound=my_bool <= 1\n")
check("the callee's every return cited is admitted", bool(ok) and not fl, f"{fl} {rec}")

print("\n[a later text's entry replaces an earlier text's]")
a = "/* VP_STUB_PLAN\n * f: constraint=definition {0,1}; how=one\n */\n"
b = "/* VP_STUB_PLAN\n * f: constraint=recorded [0,0]\n */\n"
check("the closure's entry stands alone", HC.stub_plan(a, b).get("f") == {"constraint": "recorded [0,0]"}, str(HC.stub_plan(a, b)))

if fails:
    print(f"\n{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("\nALL TESTS PASSED")
