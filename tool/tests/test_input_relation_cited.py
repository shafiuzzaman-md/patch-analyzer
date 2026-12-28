#!/usr/bin/env python3
"""A relation between two input locations is admitted on cited program source.

Checked: the VP_RANGE_PLAN line `<fieldA>, <fieldB> (input bytes K-L, P-Q): assume=...; source=...` is read; it is
accepted with no violation away from the reported access where the expression reads bytes of both locations and
constants only, every cited line resolves and names one of the fields, and each field is named on a cited line;
its record carries the citation; the domain lock lets its klee_assume through and no other; the plans of the
other forms read the same; the agent's instructions and the refusal name the form. Ends with ALL TESTS PASSED.
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import evidence as EV                                                        # noqa: E402
import harness_check as hc                                                   # noqa: E402
import signals as SIG                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


root = tempfile.mkdtemp(prefix="vp_test_input_relation_cited_", dir=os.environ.get("TMPDIR"))
os.makedirs(os.path.join(root, "src"))
open(os.path.join(root, "src", "tok.c"), "w").write(
    "int next(struct tok *t, const char *s, int n)\n{\n"               # 1-2
    "    t->start = n;\n"                                              # 3 names start
    "    t->end = t->start + scan(s);\n"                               # 4 names both
    "    need += prec;\n"                                              # 5 names prec
    "    return fmt(buf, need, prec);\n}\n")                           # 6


class T:
    function = "parse"
    source_file = "src/tok.c"
    cflags = []

    def source_tree(self):
        return root


EXPR = "vp_in[0] <= vp_in[4]"


def plan(expr=EXPR, src="tok.c:4", rng="0-3, 4-7", names="t->start, t->end"):
    return f"/* VP_RANGE_PLAN\n * {names} (input bytes {rng}): assume={expr}; source={src}\n */\n"


print("[the line]")
rp = EV.relation_plan(plan())
check("the line is read", len(rp) == 1 and rp[0]["names"] == ("t->start", "t->end") and rp[0]["bytes"] == ((0, 3), (4, 7))
      and rp[0]["assume"] == EXPR and rp[0]["source"] == [("tok.c", "4")], rp)
check("single bytes are read", EV.relation_plan(plan(rng="2, 9"))[0]["bytes"] == ((2, 2), (9, 9)))
check("it is no plan over a parameter", EV.check_range_plan(T(), "parse", plan()) == ([], [], {}))
check("nor a bound on one input location", EV.state_plan(plan()) == [] and EV.check_state_plan(T(), plan(), 8, True) == ([], [], []))
ONE = "/* VP_RANGE_PLAN\n * t->start (input bytes 0-3): assume=vp_in[0] <= 9; source=tok.c:3\n * fmt (argument 3): values={'e'}; callers=tok.c:6\n */\n"
check("the earlier plans are no relation", EV.relation_plan(ONE) == [] and EV.check_relation_plan(T(), ONE, 8) == ([], [], [])
      and len(EV.state_plan(ONE)) == 1 and list(EV.range_plan(ONE)) == [3])

print("[the checks]")
f_, recs, ok = EV.check_relation_plan(T(), plan(), 8)
check("accepted on a cited line naming both fields", not f_ and ok == [EXPR], f_)
check("its record carries the fields, the bytes and the citation", recs and recs[0]["name"] == "t->start, t->end"
      and recs[0]["input_bytes"] == [[0, 3], [4, 7]] and recs[0]["ok"] and recs[0]["cited_only"] == ["src/tok.c:4"], recs)
f_, recs, ok = EV.check_relation_plan(T(), plan("(vp_in[0] | vp_in[1] << 8) + 20 <= (unsigned)vp_in[8]", "tok.c:5, tok.c:6",
                                                "0-1, 8", "need, prec"), 9)
check("each field named on one of two cited lines", not f_ and len(ok) == 1 and recs[0]["cited_only"] == ["src/tok.c:5", "src/tok.c:6"], f_)
f_, recs, ok = EV.check_relation_plan(T(), plan(src="tok.c:3, tok.c:4"), 8)
check("a line naming one field beside a line naming both", not f_ and ok == [EXPR], f_)
for name, text, n, want in (
        ("a byte outside both ranges", plan("vp_in[0] <= vp_in[8]"), 9, "outside the stated bytes"),
        ("a byte past the input", plan(), 4, "outside the stated bytes"),
        ("bytes of one location only", plan("vp_in[0] <= vp_in[1]"), 8, "reads bytes of both"),
        ("no input byte", plan("3 <= 4"), 8, "reads bytes of both"),
        ("overlapping ranges", plan(rng="0-4, 4-7"), 8, "two separate byte ranges"),
        ("a reversed range", plan(rng="3-0, 4-7"), 8, "two separate byte ranges"),
        ("another location of the harness", plan("vp_in[0] <= vp_in[4] + vp_r1"), 8, "reads vp_r1"),
        ("a call", plan("vp_in[0] <= strlen(vp_in[4])"), 8, "reads strlen"),
        ("a cited line naming neither field", plan(src="tok.c:4, tok.c:5"), 8, "names neither start nor end"),
        ("a field no cited line names", plan(src="tok.c:3"), 8, "no cited line names end"),
        ("a cited line that does not resolve", plan(src="tok.c:40"), 8, "does not resolve"),
        ("no citation", plan(src="the tokenizer"), 8, "no file:line is cited")):
    f_, recs, ok = EV.check_relation_plan(T(), text, n)
    check(f"refused: {name}", f_ and all(m.startswith("EVIDENCE: ") for m in f_) and any(want in m for m in f_)
          and not ok and not recs[0]["ok"], f_)
check("a harness with no such line has nothing to check", EV.check_relation_plan(T(), "int x;\n", 8) == ([], [], []))

print("[the domain lock]")
draft = "void vp_harness_setup(void) { unsigned char *vp_in = vp_input(); vp_len = vp_in[0]; }\n"
agent = plan() + draft.replace("vp_len = vp_in[0]; }", "vp_len = vp_in[0];\n    klee_assume(vp_in[0]\n        <= vp_in[4]); }")
allow = hc.evidence_allows({}, set(), [] + EV.check_relation_plan(T(), agent, 8)[2])
lock = hc.locked_check(draft, agent, "F", allowed_assume=allow)
check("the accepted relation's klee_assume passes", not [m for m in lock if m.startswith("DOMAIN")], lock)
lock = hc.locked_check(draft, agent, "F", allowed_assume=hc.evidence_allows({}, set()))
check("and is refused without the plan", any(m.startswith("DOMAIN") for m in lock), lock)
check("the refusal names the form", any("relation between two input locations" in m for m in lock if m.startswith("DOMAIN")), lock)
check("another expression over the same bytes is refused", not allow("klee_assume(vp_in[0] < vp_in[4])"))
check("the earlier forms are unchanged", hc.evidence_allows({1: ("set", {101})}, set())("klee_assume(vp_a1 == 'e')")
      and hc.evidence_allows({}, set(), ["vp_in[0] <= 35"])("klee_assume(vp_in[0] <= 35)")
      and not hc.evidence_allows({}, set())("klee_assume(vp_a1 == 'e')"))

print("[the agent's instructions]")
FORM = "<fieldA>, <fieldB> (input bytes K-L, P-Q): assume="
for f in ("contract_synthesis/loop.py", "contract_synthesis/synthesize.py", "agent/phase1_tools.py"):
    check(f"{f} states the form", FORM in open(os.path.join(SRC, f)).read())
check("the signal for a violation at another access states it", FORM in SIG.text("VIOLATION_AT_OTHER_ACCESS"))

shutil.rmtree(root, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
