#!/usr/bin/env python3
"""A leaf the agent writes under the redirect name that returns the recorded result inside the
recording is a replay leaf (vp_rr_ret(1) under the guard `vp_k < vp_rr_count[1]` and, past the recording, a
value a switch on a klee_make_symbolic byte selects). The stub rule reads only the returns past the recording, a
return a symbolic variable selects is the symbolic choice (its values need the plan's evidence), and the refusal
carries the PoC-path rule. Host only. Ends with ALL TESTS PASSED."""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


DRAFT = "int vp_harness_call(void) { return 0; }\n"
PLAN = "/* VP_STUB_PLAN\n * g: influences=vulnerability; preserves=recorded; constraint=recorded; writes=none\n */\n"
GUARD = ("    unsigned vp_k = vp_rr_seq[1];\n"
         "    if (vp_k < vp_rr_count[1]) {\n        return (const void *)(unsigned long)vp_rr_ret(1);\n    }\n"
         "    vp_rr_seq[1] = vp_k + 1;\n")
SWITCH = ("    { unsigned char vp_choice = 0;\n      klee_make_symbolic(&vp_choice, sizeof vp_choice, \"c\");\n"
          "      switch (vp_choice & 3u) {\n      case 1: return (const void *)tab_a;\n"
          "      case 2: return (const void *)tab_b;\n      default: return 0;\n      } }\n")
leaf = lambda body: DRAFT + PLAN + "const void *vprr__g(const void *vp_f, unsigned vp_op)\n{\n" + body + "}\n"
stub = lambda body: DRAFT + PLAN + "const void *g(const void *vp_f, unsigned vp_op)\n{\n" + body + "}\n"
inf = lambda nm: {"class": "vulnerability", "evidence": ["line 595: a branch"], "out_params": []}


def run(text):
    recs = []
    f = HC.stub_plan_check(None, DRAFT, text, inf, record=recs)
    return f, recs


body = "{\n" + GUARD + SWITCH + "}"
check("replay_spans finds the guarded recorded block", len(HC.replay_spans(body)) == 1, HC.replay_spans(body))
check("no replay span without the vp_rr_ret return",
      HC.replay_spans("{ if (k < vp_rr_count[1]) { return 0; } }") == [])
check("selected_spans finds the switch on the symbolic byte", len(HC.selected_spans(body, {"vp_choice"})) == 1)
check("selected_spans follows a chained else",
      len(HC.selected_spans("{ if (s) return 1; else return 2; }", {"s"})) == 2)
check("selected_spans ignores a condition with no symbolic variable", HC.selected_spans(body, {"other"}) == [])

f, _ = run(leaf(GUARD + SWITCH))
check("the shape: the replay leaf with a symbolic choice past the recording is not a fixed value",
      not any("returns a fixed value" in x for x in f), f)
check("its chosen values go to the evidence check (no task here, so the constraint is asked for)",
      any("constrains its outputs" in x for x in f), f)

f, _ = run(leaf(GUARD + "    return 0;\n"))
check("a replay leaf with a constant past the recording is still refused",
      any("returns a fixed value" in x for x in f), f)
check("the refusal carries the PoC-path rule", any("On the PoC's own path a recorded call returns" in x for x in f), f)

f, _ = run(leaf(GUARD + "    { int v; klee_make_symbolic(&v, sizeof v, \"v\"); return (const void *)(long)v; }\n"))
check("a replay leaf with a symbolic return past the recording passes the rule",
      not any("returns a fixed value" in x for x in f), f)

f, _ = run(leaf("    return 0;\n"))
check("a leaf with no replay guard and a constant is refused as before",
      any("returns a fixed value" in x for x in f), f)

f, _ = run(stub("    if (vp_k < vp_rr_count[1]) { return (const void *)(unsigned long)vp_rr_ret(1); }\n    return 0;\n"))
check("a stub under the callee's own name gets no replay reading (the constant is refused)",
      any("returns a fixed value" in x for x in f), f)
check("and no PoC-path note, since it is not a leaf",
      not any("On the PoC's own path" in x for x in f), f)

f, _ = run(stub(SWITCH))
check("a plain stub whose value a symbolic switch selects is not a fixed value",
      not any("returns a fixed value" in x for x in f), f)

f, _ = run(stub("    switch (vp_op) { case 1: return (const void *)tab_a; default: return 0; }\n"))
check("a switch on an argument is still forced or fixed", any("forces its outputs" in x or "fixed value" in x for x in f), f)

print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
