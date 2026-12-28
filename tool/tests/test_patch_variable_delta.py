#!/usr/bin/env python3
"""test_patch_variable_delta.py -- a patch variable is a symbolic delta named for the replay's captured-state rule, not a value
guarded by a macro the harness never receives.

An unguarded klee_make_symbolic ends a native run: the runtime fills only vp_input and vp_sink, allows the names in
CARRIERS, and refuses anything else with vp_end(K_REFUSE). A guard on "#ifdef VP_UNDER_KLEE" does not help, because
engine.py passes -DVP_UNDER_KLEE to three runtime files only and never to the harness, so such a guard is false in
every build.

replaygen fills an object called vp_impact or vp_intro_* with ZERO on a
concrete replay and says so citing extend.py: that is "the captured state, so the PoC line still reproduces".
So the object is a symbolic DELTA xored into the location, as own_edit.reach_code already does: zero leaves the
location at the value the candidate's own PoC run gave it, one text serves both runs, and no macro is involved.

1. the emitted block uses vp_make_symbolic with a vp_intro_ name, and contains no #ifdef and no klee_make_symbolic.
2. it is a delta xored in, never a value written over the location, so zero is the captured state.
3. own_harness._IMPACT_OBJ matches the declaration, so impact_bytes counts it and impact_zeros extends the PoC line.
4. every bounded variable's assume carries the captured value as an alternative, so the PoC stays in the domain.
5. an unbounded variable gets no assume and is recorded with bound None, for the caller to state as an assumption.
6. the prefix is a vp_intro_ name and a count still projects it out.
7. no build passes VP_UNDER_KLEE to the harness translation unit.
Ends with ALL TESTS PASSED.
"""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "differential_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
import extend, materialize, ktest, own_harness                                 # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

CV = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 4,
                        "pointer_bytes": 8, "crash": {"line": 1},
                        "args": [{"index": 1, "kind": "int", "value": 300}],
                        "regions": [{"id": 4, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16},
                                    {"id": 2, "size": 16, "role": "path", "base_addr": 8192,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
ITEMS = [{"index": 1, "width": 2, "captured": 300, "bound": 16, "bound_why": "the extent of the object it indexes"},
         {"region": 2, "off": 8, "width": 4, "captured": 7},
         {"region": 4, "off": 0, "width": 1, "captured": 46, "bound": 46},
         {"width": 4}]                                  # no location: dropped
blk, wrote = extend.patch_var_block(CV, ITEMS)

print("[1. one symbolic object, named for the replay's rule, no macro]")
check("it is made symbolic with vp_make_symbolic", "vp_make_symbolic(vp_pv, sizeof vp_pv," in blk, blk)
check("under a vp_intro_ name", '"%s"' % ktest.PATCH_VAR_PREFIX in blk and ktest.PATCH_VAR_PREFIX.startswith("vp_intro_"),
      (ktest.PATCH_VAR_PREFIX, blk[:400]))
check("no klee_make_symbolic, which the native runtime refuses", "klee_make_symbolic" not in blk, blk)
check("and no conditional compilation at all", "#ifdef" not in blk and "#endif" not in blk, blk)
check("one object for every variable, sized by their widths", "static unsigned char vp_pv[7];" in blk, blk)

print("[2. a delta xored in, so zero is the captured state]")
check("a region byte is xored, not written", "^= vp_pv[2];" in blk and "^= vp_pv[6];" in blk, blk)
check("no memcpy writes a value over a region", not re.search(r"memcpy\(\(unsigned char \*\)vp_(r2|obj) \+", blk), blk)
check("an argument is xored into its value and the slot rebuilt",
      "vp_a1 = (void *)(uintptr_t)((uint64_t)(uintptr_t)vp_a1 ^ vp_d);" in blk, blk)
check("no PoC value is memcpy'd into the object (the earlier shape is gone)",
      "vp_pv_i" not in blk and "its PoC value" not in blk, blk)
check("the target region is named vp_obj, another region vp_r2",
      "(unsigned char *)vp_obj)[0]" in blk and "(unsigned char *)vp_r2)[8]" in blk, blk)

print("[3. the replay counts it, so the PoC line is extended]")
m = own_harness._IMPACT_OBJ.search(blk)
check("own_harness._IMPACT_OBJ matches the declaration", m is not None, blk[:500])
check("and reads its width, so impact_zeros extends the PoC line by it", m and int(m.group(2)) == 7,
      m.groups() if m else None)
check("the name it matched is the prefix", m and m.group(3) == ktest.PATCH_VAR_PREFIX, m.group(3) if m else None)
rg = open(os.path.join(L.CONTRACT_SYNTHESIS, "replaygen.py")).read()
check("replaygen still fills a vp_intro_ object with zero, which is what makes this work",
      'strncmp(name, "vp_intro_", 9)' in rg and "? 0 : 0xAA" in rg,
      rg[rg.find("vp_intro_") - 200:rg.find("vp_intro_") + 200] if "vp_intro_" in rg else "absent")

print("[4. the PoC stays in the domain]")
check("the bounded argument's assume carries its captured value",
      "((vp_v & 65535ULL) <= 16ULL) | ((vp_v & 65535ULL) == 300ULL)" in blk, blk)
check("and the bounded region byte's too",
      "((vp_v & 255ULL) <= 46ULL) | ((vp_v & 255ULL) == 46ULL)" in blk, blk)
check("each assume names its reason",
      "the extent of the object it indexes" in blk and "the analysis's bound" in blk, blk)

print("[5. an unbounded variable is recorded, not silently free]")
check("it gets no assume", blk.count("klee_assume(") == 2, blk)
check("it says so in the text", "unbounded, recorded as an assumption" in blk, blk)
check("and its record carries bound None",
      [w["bound"] for w in wrote] == [16, None, 46], wrote)
check("three placed, the one with no location dropped", len(wrote) == 3, wrote)
check("each record carries its captured value and its offset in the object",
      [(w["captured"], w["at"]) for w in wrote] == [(300, 0), (7, 2), (46, 6)], wrote)
check("nothing emitted where nothing is placed", extend.patch_var_block(CV, [])[0] == ""
      and extend.patch_var_block(CV, [{"width": 2}])[0] == "")

print("[6. a count still projects it out]")
try:
    import z3                                                                  # noqa: F401
    import count as CNT
    arrays = {"vp_input": 8, "vp_sink": 8, ktest.PATCH_VAR_PREFIX: 7, ktest.HAVOC_PREFIX + "x": 8}
    got = CNT.input_arrays(arrays)
    check("the patch-variable object is not an input of the domain", ktest.PATCH_VAR_PREFIX not in got, sorted(got))
    check("the input and the sink still are", {"vp_input", "vp_sink"} <= got, sorted(got))
except ImportError:
    cs = open(os.path.join(L.PATCH_IMPACT_ANALYSIS, "count.py")).read()
    check("input_arrays still projects the prefix out (z3 absent, read from source)",
          "startswith(ktest.PATCH_VAR_PREFIX)" in cs, cs[cs.find("def input_arrays"):][:400])

print("[7. why the old guard was dead code]")
eg = open(os.path.join(L.COMMON, "engine.py")).read()
check("the KLEE build hands the harness exactly the defines in d",
      "instrument_harness(target, work, harness_c, [x[2:] for x in d])" in eg
      and "d = [f\"-D{x}\" for x in defines]" in eg,
      eg[eg.find("instrument_harness(target, work, harness_c") - 200:][:400])
# the macro IS passed on the same lines, but to the runtime's own files (vp_undolog.c, vp_probes.c, vp_havoc.c),
# never into d, which is the only thing the harness is compiled with
dlines = [l for l in eg.splitlines() if re.match(r"\s*d\s*\+?=", l)]
check("d is built and extended without it, so the harness never receives it",
      dlines and not any("VP_UNDER_KLEE" in l for l in dlines), dlines)
check("and the macro only ever reaches the runtime's own translation units",
      all("clang-14" in l or "sh(" in l or l.strip().startswith(("#", "/*", "*"))
          for l in eg.splitlines() if "-DVP_UNDER_KLEE" in l),
      [l.strip()[:110] for l in eg.splitlines() if "-DVP_UNDER_KLEE" in l])
ct = open(os.path.join(L.CONTRACT_SYNTHESIS, "contract.py")).read()
j = ct.index("engine.instrument_harness(target, work, harness_c,")
check("the native build does not define it for the harness either",
      "VP_UNDER_KLEE" not in ct[j:j + 300], ct[j:j + 300])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
