"""test_compared_pointer_held.py -- a pointer the change compares keeps its captured value, unless its length moves with it.

A compared pointer is region base + k only as the pointer argument of a length argument the change reads (k + length <= size); any other is
recorded as held, with no "rule" key, so no reach plan is offered it. Needs clang-14. Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import materialize, extend                                                        # noqa: E402
import own_edit                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


OFF = {"to_region": 1, "to_off": 0, "extent": 7, "width": 1, "kind": "offset", "by": "patched",
       "rule": extend.RULE_POINTER}
LEN = {"index": 1, "width": 8, "captured": 4, "by": "patched", "rule": extend.RULE_VALUE, "kind": "bounded",
       "bound": 7, "length_of": 0, "object_size": 7}

print("[hold_unpaired]")
p, held = extend.hold_unpaired([dict(LEN, joint={"pointer_arg": 0, "size": 7})], [dict(OFF, arg=0)])
check("a pointer argument joined to its length stays base + k", len(p) == 1 and not held, (p, held))
p, held = extend.hold_unpaired([dict(LEN)], [dict(OFF, arg=0)])
check("without the joint it is held at its captured offset",
      not p and held and held[0]["index"] == 0 and held[0]["captured"] == 0 and held[0]["kind"] == "held", held)
p, held = extend.hold_unpaired([], [dict(OFF, region=0, off=8, to_off=776, rule=extend.RULE_SLICE, line=421)])
check("a pointer word is held, at its region and offset, with the line the slice served",
      not p and held and (held[0]["region"], held[0]["off"], held[0]["width"], held[0]["captured"]) == (0, 8, 8, 776)
      and held[0].get("slice_line") == 421, held)
check("the record carries no \"rule\" key and names why", held and "rule" not in held[0]
      and held[0]["why"] == extend.POINTER_HELD, held)
check("so no reach plan is offered it",
      own_edit.held_records({"impact_extension": {"impact": {"determined": held}}}) == [])
null = dict(OFF, arg=2, kind="nullable", extent=1, rule=extend.RULE_NULL)
p, held = extend.hold_unpaired([], [dict(null)])
check("a pointer the change tests against null is not this rule's", p == [null] and not held, (p, held))

print("[the rule's version]")
v = re.search(r"^HELD_RULE_VERSION = (\d+)", open(os.path.join(SRC, "verify.py")).read(), re.M)
check("verify.py and extend.py agree on it, 4", v and int(v.group(1)) == extend.HELD_RULE_VERSION == 4,
      (v and v.group(1), extend.HELD_RULE_VERSION))

if not shutil.which("clang-14"):
    print("  skip: clang-14 not found")
    print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
    sys.exit(1 if fails else 0)


def ll_of(text, d, name):
    c = os.path.join(d, name + ".c")
    with open(c, "w") as fh:
        fh.write(text)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", c, "-o", c[:-2] + ".ll"], check=True)
    return open(c[:-2] + ".ll").read()


MARKS = "void vp_mark_true(void);\nvoid vp_mark_false(void);\n"
d = tempfile.mkdtemp(prefix="vp_compared_pointer_held_")

print("[an end pointer the change compares a scan pointer against]")
VUL2 = MARKS + """int g(const char *buf, const char *end, int *out) {
    const char *p = buf;
    while (*p == ' ')
        p++;
    *out = (int)(p - buf);
    return 0;
}
"""
CND2 = VUL2.replace("""    while (*p == ' ')
        p++;""", """    while (p < end && *p == ' ')
        p++;
    if (p >= end) {
        vp_mark_true();
        return -1;
    }
    vp_mark_false();""")
v2, c2 = ll_of(VUL2, d, "vul2"), ll_of(CND2, d, "cnd2")
carve2 = materialize.Carve({"format": "carve/v1", "target": "t", "function": "g", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 4, "object_size": 4},
                            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                                     {"index": 1, "name": "end", "kind": "ptr", "to_region": 0, "to_off": 4},
                                     {"index": 2, "name": "out", "kind": "ptr", "to_region": 1, "to_off": 0}],
                            "regions": [{"id": 0, "size": 4, "role": "target", "bytes_inline": b"  x ".hex()},
                                        {"id": 1, "size": 4, "role": "arg", "bytes_inline": "00000000"}]},
                           "/nonexistent")
plan2 = {"n": 2, "decide_region": 0, "decide_off": 0, "decide_len": 2, "reason": "toy"}
vals, kept, args, ptrs, _o = extend.candidate_reads(carve2, plan2, v2, {"cand": {"ll": c2, "introduced": []}},
                                                    "g", 0, deep=False)
check("end, alone, is no pointer offset", not ptrs, ptrs)
check("it is held at its captured offset 4 in region 0",
      [(k.get("index"), k.get("captured"), k.get("to_region"), k["kind"]) for k in kept
       if k.get("why") == extend.POINTER_HELD] == [(1, 4, 0, "held")], kept)
sig2 = {"ret": "int", "params": [["const char *", "buf"], ["const char *", "end"], ["int *", "out"]], "tags": []}
h2 = materialize.emit_harness(carve2, dict(plan2, impact={"values": vals, "arguments": args, "pointers": ptrs}),
                              "", sig2)
check("and the harness leaves it where the capture put it", "vp_k" not in h2 and "pointer offset" not in h2,
      [ln for ln in h2.splitlines() if "vp_k" in ln])

print("[a pointer and its length, both read by the change]")
VUL4 = MARKS + """int k(const char *data, unsigned long length) {
    const char *end = data + length;
    const char *p = data;
    while (p < end && *p != '?')
        p++;
    return p < end ? p[1] : 0;
}
"""
CND4 = VUL4.replace("    return p < end ? p[1] : 0;", "    if (p + 1 >= data + length) {\n        vp_mark_true();\n"
                    "        return -1;\n    }\n    vp_mark_false();\n    return p[1];")
v4, c4 = ll_of(VUL4, d, "vul4"), ll_of(CND4, d, "cnd4")
carve4 = materialize.Carve({"format": "carve/v1", "target": "t", "function": "k", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 7, "object_size": 8},
                            "args": [{"index": 0, "name": "data", "kind": "ptr", "to_region": 0, "to_off": 0},
                                     {"index": 1, "name": "length", "kind": "int", "value": 6}],
                            "regions": [{"id": 0, "size": 8, "role": "target", "bytes_inline": b"ab?cdefg".hex()}]},
                           "/nonexistent")
plan4 = {"n": 1, "decide_region": 0, "decide_off": 0, "decide_len": 1, "reason": "toy"}
vals, kept, args, ptrs, _o = extend.candidate_reads(carve4, plan4, v4, {"cand": {"ll": c4, "introduced": []}},
                                                    "k", 0, deep=True)
check("data stays base + k, joined to its length: k + length <= 8",
      [(p.get("arg"), p.get("kind")) for p in ptrs] == [(0, "offset")]
      and args and args[0].get("joint") == {"pointer_arg": 0, "size": 8}, (args, ptrs))
check("and is not held", not any(k.get("why") == extend.POINTER_HELD for k in kept), kept)
p, held = extend.hold_unpaired(args, ptrs)
check("hold_unpaired leaves the pair as it is", p == ptrs and not held, held)
p, held = extend.hold_unpaired([a for a in args if a["index"] != 1], ptrs)
check("with its length held since, data keeps its captured value", not p and held and held[0]["index"] == 0, held)
shutil.rmtree(d, ignore_errors=True)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
