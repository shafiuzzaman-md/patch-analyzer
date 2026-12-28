#!/usr/bin/env python3
"""test_change_variable_symbolic_object.py -- a variable a candidate's change reads is a symbolic object of the judging harness, not an input
of the contract's domain.

The contract is synthesized from the vulnerable version alone, and the impacted variables are
part of the harness rather than the contract. The counting projects onto the objects a count is a count of,
so a patch variable under its own prefix is existentially quantified out: an input of the domain is divergent where
SOME value of those variables makes the candidate differ, and the domain stays the vulnerability contract's.

1. the prefix is projected out of a count, beside the record objects and the havoc stubs' values.
2. patch_var_block: an integer argument is rebuilt into its slot, never memcpy'd over the pointer; a captured byte
   goes into its region, with the target region named vp_obj; a bound becomes a klee_assume; a record with no
   location is dropped; nothing is emitted where nothing was written.
3. with_patch_vars places the block at the end of vp_harness_setup, inside its body, and leaves the rest alone.
4. The block is one symbolic object holding every variable's delta, xored into its location and named for
   replaygen's rule (a vp_impact or vp_intro_* object is filled with zero on a concrete replay and means the
   captured state), so one harness text serves the native run and the symbolic one. A per-variable
   klee_make_symbolic would end a native run, and no build gives the harness a VP_UNDER_KLEE macro to guard
   one. test_patch_variable_delta.py pins both the shape and the reason.
Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "differential_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
import extend, materialize, ktest                                             # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. the count projects it out]")
# count.py needs z3, which lives in the counting interpreter ($VP_PYTHON): re-exec there once, as the
# counting tests do, so this section runs rather than being skipped
try:
    import z3 as _z3                                                          # noqa: F401
    _have_z3 = True
except Exception:
    _have_z3 = False
if not _have_z3:
    vpy = os.environ.get("VP_PYTHON") or "/opt/counting/bin/python"
    if os.path.exists(vpy) and os.environ.get("VP_OS62_REEXEC") != "1":
        os.environ["VP_OS62_REEXEC"] = "1"
        os.execv(vpy, [vpy, os.path.abspath(__file__)])
    print("  z3 is not importable and no counting interpreter was found: section 1 cannot run")
    sys.exit(1)
import count as CNT                                                           # noqa: E402
arrays = {"vp_input": 8, "vp_sink": 8, ktest.PATCH_VAR_PREFIX + "0": 4, ktest.HAVOC_PREFIX + "x": 8, "vp_rec": 12}
got = CNT.input_arrays(arrays)
check("a patch variable is not an input of the domain", ktest.PATCH_VAR_PREFIX + "0" not in got, sorted(got))
check("the input and the sink still are", {"vp_input", "vp_sink"} <= got, sorted(got))
check("the havoc values and the records are still out",
      ktest.HAVOC_PREFIX + "x" not in got and "vp_rec" not in got, sorted(got))
check("the prefix is its own, not the havoc one", ktest.PATCH_VAR_PREFIX != ktest.HAVOC_PREFIX)

print("[2. patch_var_block]")
CV = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 4,
                        "pointer_bytes": 8, "crash": {"line": 1},
                        "args": [{"index": 1, "kind": "int", "value": 300}],
                        "regions": [{"id": 4, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16},
                                    {"id": 2, "size": 16, "role": "path", "base_addr": 8192,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
blk, wrote = extend.patch_var_block(CV, [
    {"index": 1, "width": 2, "captured": 300, "bound": 16, "bound_why": "the extent of the object it indexes"},
    {"region": 2, "off": 8, "width": 4, "captured": 7},
    {"region": 4, "off": 0, "width": 1},
    {"width": 4},                                      # no location: dropped
])
check("three variables were written, the one with no location dropped", len(wrote) == 3, wrote)
# One object holding the deltas, named for replaygen's captured-state rule. A per-variable
# klee_make_symbolic would end a native run, and an #ifdef VP_UNDER_KLEE would never be true, since no build
# gives the harness that macro. test_patch_variable_delta.py pins the reason.
check("one symbolic object under the prefix, made with vp_make_symbolic",
      blk.count("vp_make_symbolic(vp_pv, sizeof vp_pv,") == 1 and ktest.PATCH_VAR_PREFIX in blk, blk)
check("no klee_make_symbolic and no conditional compilation",
      "klee_make_symbolic" not in blk and "#ifdef" not in blk, blk)
check("an integer argument is xored into its value and the slot rebuilt",
      "vp_a1 = (void *)(uintptr_t)((uint64_t)(uintptr_t)vp_a1 ^ vp_d);" in blk and "memcpy(&vp_a1" not in blk, blk)
check("the bound became a klee_assume with its reason and the captured value",
      "<= 16ULL) | ((vp_v & 65535ULL) == 300ULL)" in blk
      and "the extent of the object it indexes" in blk, blk)
check("a region byte is xored by name, so zero is the captured state",
      "((unsigned char *)vp_r2)[8] ^= vp_pv[2];" in blk, blk)
check("the target region is named vp_obj", "((unsigned char *)vp_obj)[0] ^=" in blk, blk)
check("a variable with no bound gets no assume and says so",
      blk.count("klee_assume(") == 1 and "unbounded, recorded as an assumption" in blk, blk)
blk0, wrote0 = extend.patch_var_block(CV, [])
check("no variables, no block", blk0 == "" and wrote0 == [], (blk0, wrote0))
blk1, wrote1 = extend.patch_var_block(CV, [{"width": 2}])
check("only unplaceable variables, no block", blk1 == "" and wrote1 == [], (blk1, wrote1))

print("[3. with_patch_vars]")
H = ("#include \"vp_harness.h\"\n"
     "static void *vp_a1;\n"
     "void vp_harness_setup(void)\n"
     "{\n"
     "    unsigned char *vp_obj = (unsigned char *)vp_sink_object();\n"
     "    if (1) { vp_a1 = (void *)(uintptr_t)300ULL; }\n"
     "}\n"
     "\n"
     "int vp_harness_call(void)\n"
     "{\n"
     "    return 0;\n"
     "}\n")
out = extend.with_patch_vars(H, blk)
i_set, i_blk, i_call = out.index("vp_harness_setup"), out.index("/* the variables this candidate's change reads"), out.index("vp_harness_call")
check("the block is inside the setup, before the call", i_set < i_blk < i_call, (i_set, i_blk, i_call))
check("the setup's own body is untouched", "vp_a1 = (void *)(uintptr_t)300ULL;" in out)
check("the braces still balance", out.count("{") == H.count("{") + blk.count("{"),
      (out.count("{"), H.count("{"), blk.count("{")))
check("no block, no change", extend.with_patch_vars(H, "") == H)
try:
    extend.with_patch_vars("void nothing(void) { }\n", blk)
    check("a harness with no setup is refused", False)
except RuntimeError as e:
    check("a harness with no setup is refused", "vp_harness_setup" in str(e))
print("[4. the gate]")
check("it is off unless asked for", not extend.patch_vars_on({}))
check("and on with VP_PATCH_VARS=1", extend.patch_vars_on({"VP_PATCH_VARS": "1"}))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
