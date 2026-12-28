#!/usr/bin/env python3
"""test_contract_input_not_resymbolized.py -- a candidate's contract never makes an input location of C_vul symbolic again.

For example, C_vul's domain holds buf_size (argument 2) under the agent's cited relation buf_size >= prec; a
second delta on buf_size in the impact tail, after that assume, would admit a pair the relation
excludes. Checked:
  1. domain_arguments: the arguments among C_vul's leaves;
  2. candidate_reads with them: no impact argument and no held record for one, its pointer still base + k, joined
     to it (joint_length); without them, no change;
  3. hold_unpaired and impact_tail: the pointer stays, the tail assumes k + length <= size and assigns no input
     location of C_vul;
  4. hold_dependent: an argument a klee_assume of C_vul's setup reads is held under ASSUMED_RULE and offered to no
     reach plan; a length the setup built state from does not move its pointer;
  5. the rule's version.
Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import extend                                                                     # noqa: E402
import materialize                                                                # noqa: E402
import own_edit                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[domain_arguments]")
LEAVES = {"parts": [{"kind": "arg", "index": 2, "byte": b} for b in range(8)]
          + [{"kind": "arg", "index": 4, "byte": b} for b in range(4)] + [{"kind": "region", "region": 0, "off": 3}]}
check("the arguments among C_vul's leaves, with their bytes",
      extend.domain_arguments(LEAVES) == {2: list(range(8)), 4: [0, 1, 2, 3]}, extend.domain_arguments(LEAVES))
check("none where the leaves are region bytes, or absent",
      extend.domain_arguments({"parts": [{"kind": "region", "region": 0, "off": 0}]}) == {}
      and extend.domain_arguments(None) == {})

print("[hold_unpaired, impact_tail]")
OFF = {"arg": 1, "to_region": 0, "to_off": 0, "extent": 121, "width": 1, "kind": "offset", "by": "patched",
       "rule": extend.RULE_POINTER}
JL = dict(OFF, joint_length={"arg": 2, "size": 121})
p, held = extend.hold_unpaired([], [dict(JL)])
check("a pointer joined to a length C_vul varies stays base + k", len(p) == 1 and not held, (p, held))
p, held = extend.hold_unpaired([], [dict(OFF)])
check("without it the pointer is held", not p and len(held) == 1, (p, held))


class C:
    target_region = 0


tail = "\n".join(materialize.impact_tail(C(), {"impact": {"values": [], "arguments": [], "pointers": [dict(JL)]}}))
check("the tail assumes k + length <= size over C_vul's own argument",
      "klee_assume((uint64_t)((char *)vp_a1 - (char *)vp_obj) + (uint64_t)(uintptr_t)vp_a2 <= 121ULL); "
      "/* vp_domain_rule: pointer and length */" in tail, tail)
check("and assigns no input location of C_vul", not re.search(r"\bvp_a2\s*=(?!=)", tail), tail)
check("one symbolic byte, the offset", "static unsigned char vp_imp[1];" in tail, tail)
rec = extend.introduced_variables(type("K", (), {"arg": lambda self, i: None, "regions": {}})(), [], [], [dict(JL)])
check("the record states the pointer's assume", rec and "k + length <= 121" in rec[0].get("assume", ""), rec)

print("[hold_dependent]")


def harness(setup_extra):
    return ("static void *vp_a0;\nstatic void *vp_a1;\nstatic void *vp_a2;\n"
            "void vp_harness_setup(void)\n{\n    unsigned char *vp_obj = 0;\n"
            "    { uint64_t vp_v = 0; memcpy(&vp_v, vp_in + 0, 8); vp_a2 = (void *)(uintptr_t)vp_v; }\n"
            "    vp_a1 = (void *)((char *)vp_obj + 0);\n" + setup_extra + "}\n\n"
            "int vp_harness_call(void)\n{\n    vp_pair_bound(vp_a1, (unsigned long long)(uintptr_t)vp_a2);\n"
            "    return f((char *)vp_a1, (unsigned long)(uintptr_t)vp_a2);\n}\n")


ARG = {"index": 2, "width": 8, "captured": 26, "by": "patched", "rule": extend.RULE_VALUE, "kind": "bounded",
       "bound": 121}
rel = harness("    klee_assume((long long)(unsigned long)(uintptr_t)vp_a2 >= (long long)(int)(uintptr_t)vp_a4);\n")
v, a, p, held = extend.hold_dependent([], [dict(ARG)], [dict(JL)], rel, 0)
check("an argument a klee_assume of the setup reads is held", not a and len(held) == 1 and held[0]["index"] == 2, held)
check("under ASSUMED_RULE, with the assume", held and held[0]["why"] == extend.ASSUMED_RULE
      and held[0]["kind"] == extend.DEPENDENT and "klee_assume" in held[0]["read"], held)
check("which no reach plan is offered",
      own_edit.held_records({"impact_extension": {"impact": {"determined": held}}}) == [])
check("the pointer keeps its joint: the length is only bounded", p and p[0].get("joint_length"), p)
check("an assume before the setup assigns it is not about its value",
      len(extend.hold_dependent([], [dict(ARG, index=5)], [], harness(
          "    klee_assume(vp_a5 == 0);\n    vp_a5 = (void *)(uintptr_t)3;\n"), 0)[1]) == 1)
fill = harness("    { unsigned long L = (unsigned long)(uintptr_t)vp_a2; memcpy(vp_obj, &L, 8); }\n")
v, a, p, held = extend.hold_dependent([], [], [dict(JL)], fill, 0)
check("a length the setup built state from no longer moves its pointer", p and "joint_length" not in p[0], p)
p, held = extend.hold_unpaired([], p)
check("so the pointer is held", not p and held and held[0]["why"] == extend.POINTER_HELD, held)
pa = harness("    klee_assume((char *)vp_a1 >= (char *)vp_obj);\n")
v, a, p, held = extend.hold_dependent([], [], [dict(JL)], pa, 0)
check("a pointer argument the setup assumes on is held", not p and held and held[0]["index"] == 1
      and held[0]["why"] == extend.ASSUMED_RULE, held)

print("[the rule's version]")
vv = re.search(r"^HELD_RULE_VERSION = (\d+)", open(os.path.join(SRC, "verify.py")).read(), re.M)
check("verify.py and extend.py agree on it, 4", vv and int(vv.group(1)) == extend.HELD_RULE_VERSION == 4,
      (vv and vv.group(1), extend.HELD_RULE_VERSION))

if not shutil.which("clang-14"):
    print("  skip: clang-14 not found")
    print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
    sys.exit(1 if fails else 0)

print("[candidate_reads]")
MARKS = "void vp_mark_true(void);\nvoid vp_mark_false(void);\n"
d = tempfile.mkdtemp(prefix="vp_contract_input_not_resymbolized_")


def ll_of(text, name):
    c = os.path.join(d, name + ".c")
    with open(c, "w") as fh:
        fh.write(text)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", c, "-o", c[:-2] + ".ll"], check=True)
    return open(c[:-2] + ".ll").read()


VUL = MARKS + """int k(const char *data, unsigned long length) {
    const char *end = data + length;
    const char *p = data;
    while (p < end && *p != '?')
        p++;
    return p < end ? p[1] : 0;
}
"""
CND = VUL.replace("    return p < end ? p[1] : 0;", "    if (p + 1 >= data + length) {\n        vp_mark_true();\n"
                  "        return -1;\n    }\n    vp_mark_false();\n    return p[1];")
v4, c4 = ll_of(VUL, "vul"), ll_of(CND, "cnd")
carve = materialize.Carve({"format": "carve/v1", "target": "t", "function": "k", "target_region": 0,
                           "pointer_bytes": 8, "crash": {"line": 7, "object_size": 8},
                           "args": [{"index": 0, "name": "data", "kind": "ptr", "to_region": 0, "to_off": 0},
                                    {"index": 1, "name": "length", "kind": "int", "value": 6}],
                           "regions": [{"id": 0, "size": 8, "role": "target", "bytes_inline": b"ab?cdefg".hex()}]},
                          "/nonexistent")
plan = {"n": 1, "decide_region": 0, "decide_off": 0, "decide_len": 1, "reason": "toy"}
ch = {"cand": {"ll": c4, "introduced": []}}
vals, kept, args, ptrs, orig = extend.candidate_reads(carve, plan, v4, ch, "k", 0, deep=True)
check("without C_vul's arguments, as before: the length is an impact argument joined to its pointer",
      [a["index"] for a in args] == [1] and args[0].get("joint") == {"pointer_arg": 0, "size": 8}
      and not any("joint_length" in p for p in ptrs), (args, ptrs))
vals, kept, args, ptrs, orig = extend.candidate_reads(carve, plan, v4, ch, "k", 0, deep=True,
                                                      domain_args=extend.domain_arguments(
                                                          {"parts": [{"kind": "arg", "index": 1, "byte": b}
                                                                     for b in range(8)]}))
check("a length C_vul varies is no impact argument", not args, args)
check("and has no held record", not any(k.get("index") == 1 for k in kept), kept)
check("it is still among the origins", any(o.get("kind") == "argument" and o.get("index") == 1 for o in orig), orig)
check("its pointer is base + k joined to it: k + length <= 8",
      [(p.get("arg"), p.get("kind"), p.get("joint_length")) for p in ptrs] == [(0, "offset", {"arg": 1, "size": 8})],
      ptrs)
p, held = extend.hold_unpaired(args, ptrs)
check("hold_unpaired leaves the pointer", p == ptrs and not held, held)
sig = {"ret": "int", "params": [["const char *", "data"], ["unsigned long", "length"]], "tags": []}
h = materialize.emit_harness(carve, dict(plan, impact={"values": vals, "arguments": args, "pointers": ptrs}), "", sig)
_plain, tl = materialize.split_impact_tail(h)
check("the harness's tail joins the two and assigns the pointer only",
      "(uint64_t)((char *)vp_a0 - (char *)vp_obj) + (uint64_t)(uintptr_t)vp_a1 <= 8ULL" in tl
      and not re.search(r"\bvp_a1\s*=(?!=)", tl) and re.search(r"\bvp_a0\s*=(?!=)", tl), tl)
shutil.rmtree(d, ignore_errors=True)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
