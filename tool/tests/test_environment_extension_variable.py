#!/usr/bin/env python3
"""test_environment_extension_variable.py -- the phase 2 agent may extend the environment with a symbolic variable for a value the change
reads, and that variable belongs to the harness rather than to the contract's domain.

A harness synthesis agent extends the contract environment (symbolic variables, stubs
and assumptions) when needed, guided by static and symbolic analyses and validated concretely, and
the variables a patch reads can be symbolic as part of the harness, not of the
contract. So this is a second mechanism beside the reach widening, which grows the DOMAIN and switches the
counter's measure through REACH_WIDENED. A patch variable is projected out of every count, so the domain stays the
vulnerability contract's and an input of it is divergent where some value of these makes the candidate differ.

1. the plan parses: an argument and a region byte, a bound, the line the change reads it at, notes in parentheses
   dropped, and a line that does not parse reported rather than silently skipped.
2. the admission refuses a location the marking does not hold, a
   width that is not the marking's, a bound that is not a positive integer, a duplicate, a reads= outside F, and
   more entries than the limit.
3. the records the emitter gets take the width and the PoC value from the marking and the bound from the agent.
4. the emitted harness carries the block in its setup, through extend.patch_var_block, so it is the shape.
5. the prompt offers the rule only where the marking holds something, and PROMPT still formats.
6. the flag is its own: PATCH_VARS_SYMBOLIC, never REACH_WIDENED, and run.py's widened() still keys off the reach
   widening alone, so the domain and the counter are unchanged.
7. the validator's context key for these records is optional, so a context built by hand without it still validates.
8. run.py hands the held records over beside the text it already renders.
Ends with ALL TESTS PASSED.
"""
import inspect, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "differential_analysis"))
import own_edit as OE, extend, materialize                                     # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

HELD = [{"region": 1, "off": 8, "width": 4, "captured": 46, "by": "a", "kind": "held", "why": "w",
         "rule": "value", "line": 218},
        {"index": 4, "width": 8, "captured": 7, "by": "b", "kind": "held", "why": "w", "rule": "value", "line": 231}]
CAND = "int f(int a)\n{\n    int n = a;\n    if (n > 3) return 1;\n    return 0;\n}\n"

print("[1. the plan parses]")
good = ("/* harness.c */\n/* VP_PATCH_VAR_PLAN\n"
        "   argument 4 (len, the count the change compares): bound=64; reads=cand.c:4\n"
        "   region 1 offset 8 width 4: bound=4096;\n     reads=cand.c:5\n*/")
e, b = OE.patch_var_plan(good)
check("both entries parse", len(e) == 2 and not b, (e, b))
check("the argument entry carries its index, bound and line",
      e[0].get("index") == 4 and e[0]["bound"] == 64 and e[0]["reads"] == "cand.c:4", e[0])
check("the region entry carries region, offset, width, bound and line",
      (e[1].get("region"), e[1].get("off"), e[1].get("width"), e[1]["bound"], e[1]["reads"])
      == (1, 8, 4, 4096, "cand.c:5"), e[1])
check("a parenthesised note is dropped", "(" not in str(e[0].get("bound")), e[0])
check("no plan, no entries", OE.patch_var_plan("/* harness.c */") == ([], []))
e3, b3 = OE.patch_var_plan("/* VP_PATCH_VAR_PLAN\n   argument 4: bound=64\n*/")
check("an entry without reads= is reported, not skipped", not e3 and b3, (e3, b3))

print("[2. the admission]")
check("a sound plan is admitted", OE.patch_var_problems(e, b, HELD, CAND, "f") == [],
      OE.patch_var_problems(e, b, HELD, CAND, "f"))
def refusals(text):
    ee, bb = OE.patch_var_plan(text)
    return OE.patch_var_problems(ee, bb, HELD, CAND, "f")
r = refusals("/* VP_PATCH_VAR_PLAN\n   argument 9: bound=64; reads=cand.c:4\n*/")
check("a location the marking does not hold is refused",
      any("not one of the locations the contract holds" in x for x in r), r)
r = refusals("/* VP_PATCH_VAR_PLAN\n   region 1 offset 8 width 2: bound=4096; reads=cand.c:4\n*/")
check("a width that is not the marking's is refused", any("bytes in the marking" in x for x in r), r)
r = refusals("/* VP_PATCH_VAR_PLAN\n   argument 4: bound=0; reads=cand.c:4\n*/")
check("a bound that is not positive is refused, which the removed agent never checked",
      any("positive integer bound" in x for x in r), r)
r = refusals("/* VP_PATCH_VAR_PLAN\n   argument 4: bound=5; reads=cand.c:4\n   argument 4: bound=6; "
             "reads=cand.c:5\n*/")
check("a duplicate location is refused", any("named twice" in x for x in r), r)
r = refusals("/* VP_PATCH_VAR_PLAN\n   argument 4: bound=5; reads=cand.c:900\n*/")
check("a reads= outside F is refused", any("is not a line of f" in x for x in r), r)
many = "/* VP_PATCH_VAR_PLAN\n" + "".join("   argument 4: bound=%d; reads=cand.c:4\n" % (i + 1) for i in range(8)) + "*/"
check("more entries than the limit is refused", any("at most" in x for x in refusals(many)), refusals(many))
check("with no held records at all, nothing may be named",
      any("not one of the locations" in x for x in OE.patch_var_problems(e, b, [], CAND, "f")),
      OE.patch_var_problems(e, b, [], CAND, "f"))

print("[3. the records the emitter gets]")
items = OE.patch_var_items(e, HELD)
check("the width and the PoC value come from the marking",
      [(i.get("width"), i.get("captured")) for i in items] == [(8, 7), (4, 46)], items)
check("the bound comes from the agent", [i["bound"] for i in items] == [64, 4096], items)
check("and its reason cites the line the agent gave",
      all("cited at cand.c:" in i["bound_why"] for i in items), items)

print("[4. the emitted harness]")
CV = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                        "pointer_bytes": 8, "crash": {"line": 1},
                        "args": [{"index": 4, "kind": "int", "value": 7}],
                        "regions": [{"id": 1, "size": 16, "role": "path", "base_addr": 8192,
                                     "bytes_inline": "00" * 16},
                                    {"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
H = ("#include \"vp_harness.h\"\nstatic void *vp_a4;\nvoid vp_harness_setup(void)\n{\n"
     "    unsigned char *vp_obj = (unsigned char *)vp_sink_object();\n"
     "    vp_a4 = (void *)(uintptr_t)7ULL;\n}\n\nint vp_harness_call(void)\n{\n    return 0;\n}\n")
out, wrote = OE.with_patch_vars(H, e, HELD, CV)
check("the block is placed inside the setup",
      out.index("vp_harness_setup") < out.index("vp_make_symbolic") < out.index("vp_harness_call"), out[:200])
check("it is the delta-object shape: a vp_intro_ delta object, xored, with no conditional compilation",
      "vp_make_symbolic(vp_pv, sizeof vp_pv," in out and "^= vp_pv[" in out
      and "#ifdef" not in out and "klee_make_symbolic" not in out, out)
check("each variable's assume carries its bound and its captured value",
      "<= 64ULL" in out and "== 7ULL" in out and "<= 4096ULL" in out and "== 46ULL" in out, out)
check("what was written is reported back", len(wrote) == 2, wrote)
check("no entries, no change", OE.with_patch_vars(H, [], HELD, CV) == (H, []))

print("[5. the prompt]")
check("the rule has a hole in PROMPT", "{pvar_rule}" in OE.PROMPT)
check("and the rule text names the plan and forbids writing the code",
      "VP_PATCH_VAR_PLAN" in OE.PVAR_RULE and "the tool writes it" in OE.PVAR_RULE)
check("it says these objects are not the domain's",
      "not to the vulnerability contract's domain" in OE.PVAR_RULE, OE.PVAR_RULE[:300])
esrc = inspect.getsource(OE.edit)
check("it is offered only where the marking holds something", 'if held else ""' in esrc,
      [l.strip() for l in esrc.splitlines() if "pvar_rule" in l])

print("[6. the flag is its own, and the domain is unchanged]")
osrc = inspect.getsource(OE)
check("the flag is PATCH_VARS_SYMBOLIC", "PATCH_VARS_SYMBOLIC" in osrc)
i = osrc.index('flags.append("PATCH_VARS_SYMBOLIC")')
seg = osrc[max(0, i - 700):i]
check("and the code says why it is not REACH_WIDENED",
      "projected out of every count" in seg and "widened()" in seg, seg[-400:])
rsrc = open(os.path.join(os.path.dirname(L.CONTRACT_SYNTHESIS), "differential_analysis", "run.py")).read()
j = rsrc.index("def widened(")
check("run.py's widened() still keys off the reach widening alone",
      "REACH_WIDENED" in rsrc[j:j + 400] and "PATCH_VARS_SYMBOLIC" not in rsrc[j:j + 400], rsrc[j:j + 400])

print("[7. the context key is optional]")
old_ctx = {"cand": "c", "N": 2, "d_alone": "", "allowed": [], "recs": {}, "extent_free": False, "reach_on": False,
           "cand_text": CAND, "vcarve": None, "pcarve": None, "poc": b"", "cand_c": "/x", "ppoc": {}}
check("a context without the new key gives no held records", OE._ctx_held(old_ctx) == [], OE._ctx_held(old_ctx))
check("and one with it gives them", OE._ctx_held({"held_records": HELD}) == HELD)
check("held_records reads the contract the same way held_text does",
      OE.held_records({"impact_extension": {"impact": {"determined": HELD}}}) == HELD)

print("[8. run.py hands the records over]")
check("run.py passes held_recs beside held", "held_recs=own_edit.held_records(contract)" in rsrc,
      [l.strip() for l in rsrc.splitlines() if "held_recs" in l])
check("and edit accepts it", "held_recs=()" in inspect.signature(OE.edit).__str__().replace(" ", "")
      or "held_recs" in inspect.signature(OE.edit).parameters, inspect.signature(OE.edit))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
