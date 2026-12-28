#!/usr/bin/env python3
"""H_p is H extended by the candidate, never H rebuilt without H's agent-authored parts (a harness
materialized from the draft again would lose the agent's stub that opens the branch only the candidate's
change uses, F would return before the candidate's check on every path, and "effects agree" would be vacuous).
  - extend.carry_agent_parts applies the agent's edit of C_vul's draft (harness_<t>_agent.diff) to C's harness;
  - own_harness.delta_reach names the lines of f the candidate's change touches that this run did not reach,
    which leaves the candidate undecided (CANDIDATE_DELTA_NOT_REACHED) instead of passing it.
Ends with ALL TESTS PASSED."""
import difflib, os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


try:
    import extend
    carry = extend.carry_agent_parts
except (ImportError, AttributeError) as e:
    carry = None
    check("extend.carry_agent_parts exists (C's harness keeps the agent's edits of H)", False, e)
import own_harness                                                              # noqa: E402
reach = getattr(own_harness, "delta_reach", None)
check("own_harness.delta_reach exists (the candidate's Delta lines are checked)", reach is not None)

d = tempfile.mkdtemp(prefix="vp_test_stub_carry_", dir=os.environ.get("TMPDIR"))
T = types.SimpleNamespace(name="toy", vulnerable="vul.c", function="F", source_file="toy/vul.c",
                          path=lambda n: os.path.join(d, n))
DRAFT = ("#include \"vp_harness.h\"\nint F(int *p);\n\nvoid vp_harness_setup(void)\n{\n"
         "    unsigned char *vp_obj = (unsigned char *)vp_sink_object();\n    (void)vp_obj;\n}\n")
AGENT = DRAFT.replace("int F(int *p);\n", "int F(int *p);\n\n/* the agent: opens the branch the PoC never reached */\n"
                      "int is_objstm(void) { int s; klee_make_symbolic(&s, sizeof s, \"vp_name_is\"); return s; }\n")
C_TEXT = DRAFT.replace("    (void)vp_obj;\n", "    (void)vp_obj;\n    /* contract C_p: 1 free captured value */\n"
                       "    static unsigned char vp_imp[4];\n    vp_make_symbolic(vp_imp, sizeof vp_imp, \"vp_impact\");\n")
if carry is not None:
    extend.L.WORK = d
    open(os.path.join(d, "harness_toy_agent.diff"), "w").write("".join(difflib.unified_diff(
        DRAFT.splitlines(True), AGENT.splitlines(True), "harness_draft.c", "harness_agent.c")))
    keep = os.path.join(d, "harness_toy_impact_gpt.c")
    open(keep, "w").write(C_TEXT)
    n, why = carry(T, {"harness": {"name": "harness_toy_agent.c"}}, keep)
    out = open(keep).read()
    check("the agent's stub is carried into C's harness", n == 1 and why is None and "vp_name_is" in out, (n, why))
    check("and C's own additions stay", "vp_impact" in out)
    open(keep, "w").write(C_TEXT)
    n2, why2 = carry(T, {"harness": {"name": "harness_toy_draft.c"}}, keep)
    check("a draft C_vul harness has nothing to carry", n2 == 0 and why2 is None and open(keep).read() == C_TEXT)
    open(keep, "w").write("unrelated text\n")
    n3, why3 = carry(T, {"harness": {"name": "harness_toy_agent.c"}}, keep)
    check("an edit that does not apply is named, never dropped silently", n3 == 0 and why3, (n3, why3))

# the Delta lines: the candidate adds a check after line 4 of F, reached only through the agent's branch
VUL = "int F(int *p) {\n  if (!is_objstm())\n    return -1;\n  int n = p[0];\n  return n;\n}\n"
CND = VUL.replace("  int n = p[0];\n", "  int n = p[0];\n  if (n < 0) return -2;\n")
open(os.path.join(d, "vul.c"), "w").write(VUL)
open(os.path.join(d, "cand.c"), "w").write(CND)


def istats(kdir, covered, code):
    os.makedirs(kdir, exist_ok=True)
    rows = "".join(f"{i} {l} {1 if l in covered else 0} 0\n" for i, l in enumerate(sorted(code)))
    open(os.path.join(kdir, "run.istats"), "w").write(
        "version: 1\ncreator: klee\npositions: instr line\nevent: Icov : CoveredInstructions\n"
        "events: Icov Forks\nfl=vul.c\nfn=F_vul\n" + rows)


if reach is not None:
    k1, k2 = os.path.join(d, "k_stubless"), os.path.join(d, "k_carried")
    istats(k1, covered={1, 2, 3}, code={1, 2, 3, 4, 5})          # F returns at line 3 on every path
    istats(k2, covered={1, 2, 3, 4, 5}, code={1, 2, 3, 4, 5})
    r1 = reach(T, T.path("cand.c"), k1, {}, "cand")
    r2 = reach(T, T.path("cand.c"), k2, {}, "cand")
    check("without the agent's stub the candidate's change is not reached: named, so not admitted",
          r1 is not None and r1["missing"], r1)
    check("with it carried the change is reached", r2 is not None and r2["lines"] and not r2["missing"], r2)
    r3 = reach(T, T.path("cand.c"), k1, {"loop": {"coverage": {"impacted_missing": {"cand": [4, 5]}}}}, "cand")
    check("a line the contract's own harness did not reach either is not required",
          r3 is not None and not r3["missing"], r3)
    check("an unchanged candidate has nothing to check", reach(T, T.path("vul.c"), k1, {}, "noop") is None)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
