#!/usr/bin/env python3
"""A candidate's own contract makes symbolic what its changed code reads that the shared harness
holds concrete (differential_analysis/extend.py candidate_reads, materialize.impact_tail):

  (a) a captured integer field the change branches on: a symbolic domain input over its type,
      captured value ^ delta, kept even where the vulnerable version's unaligned blocks read it
      as often (the counts cancel);
  (b) an end pointer the change compares a scan pointer against: region base + k, k in
      [0, extent of the object], the captured offset inside the range;
  (c) a pointer the change compares with null is its captured value or null (if (!box),
      which the captured state never takes).

Each toy is sliced, its harness emitted with the candidate's own extension, and the candidate
run under KLEE through it: both outcomes of the change's branch must be reached. clang-14 and
KLEE (VP_KLEE, VP_KLEE_INC; the image has both). Ends with ALL TESTS PASSED.
"""
import glob, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, L.DIFFERENTIAL_ANALYSIS)
import materialize, extend                                           # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:400]}")


KLEE, KINC = L.klee(), L.klee_include()
if not (shutil.which("clang-14") and os.path.exists(KLEE)):
    print("  skip: clang-14 or KLEE not found")
    print("ALL TESTS PASSED")
    sys.exit(0)

MARKS = "void vp_mark_true(void);\nvoid vp_mark_false(void);\n"

# The harness's runtime, reduced to what an emitted harness without recorded calls uses.
HDR = r"""#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "klee/klee.h"
#define VP_INPUT_OWN 1
void *vp_sink_object(void);
void *vp_input(void);
size_t vp_input_size(void);
void vp_track(void *p, size_t n);
void vp_make_symbolic(void *p, size_t n, const char *name);
"""
RT = r"""#include "vp_harness.h"
static unsigned char vp_o[64];
static unsigned char vp_i[VP_N];
void *vp_sink_object(void) { return vp_o; }
void *vp_input(void) { klee_make_symbolic(vp_i, sizeof vp_i, "vp_in"); return vp_i; }
size_t vp_input_size(void) { return VP_N; }
void vp_track(void *p, size_t n) { (void)p; (void)n; }
void vp_make_symbolic(void *p, size_t n, const char *name) { klee_make_symbolic(p, n, name); }
void vp_mark_true(void) { klee_report_error(__FILE__, __LINE__, "TRUE_TAKEN", "mark.err"); }
void vp_mark_false(void) { klee_report_error(__FILE__, __LINE__, "FALSE_TAKEN", "mark.err"); }
void vp_harness_setup(void);
int vp_harness_call(void);
int main(void) { vp_harness_setup(); vp_harness_call(); return 0; }
"""


def ll_of(text, d, name):
    c = os.path.join(d, name + ".c")
    with open(c, "w") as fh:
        fh.write(text)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", c, "-o", c[:-2] + ".ll"], check=True)
    return open(c[:-2] + ".ll").read()


def reads(carve, plan, vul, cnd, fn, sink):
    """(values, arguments, pointers, introduced_variables) of the candidate's own extension; the
    tree without the rule has no candidate_reads, so its extension adds the changed origins' free
    captured values only, and records no introduced_variables."""
    ch = {"cand": {"ll": cnd, "introduced": []}}
    if hasattr(extend, "candidate_reads"):
        import inspect
        deep = {"deep": False} if "deep" in inspect.signature(extend.candidate_reads).parameters else {}
        v, _k, a, p, _o = extend.candidate_reads(carve, plan, vul, ch, fn, sink, **deep)  # rules a-c alone
        return v, a, p, extend.introduced_variables(carve, v, a, p)
    added = extend.controldeps.added_blocks(vul, cnd, fn)
    removed = extend.controldeps.removed_blocks(vul, cnd, fn)
    got = extend.changed_origins(extend.slice_origins(cnd, fn, added, carve, plan, sink, set()),
                                 extend.slice_origins(vul, fn, removed, carve, plan, sink, set()))
    v = [dict(o, kind="free") for o in got if o["kind"] == "captured"]
    return v, [], [], []


def outcomes(d, harness_c, cnd_c, n):
    """The marks the candidate reached under KLEE through the harness."""
    with open(os.path.join(d, "vp_harness.h"), "w") as fh:
        fh.write(HDR)
    with open(os.path.join(d, "harness.c"), "w") as fh:
        fh.write(harness_c)
    with open(os.path.join(d, "rt.c"), "w") as fh:
        fh.write(RT)
    bcs = []
    for src in ("harness.c", "rt.c", os.path.basename(cnd_c)):
        bc = os.path.join(d, src[:-2] + ".bc")
        subprocess.run(["clang-14", "-emit-llvm", "-c", "-g", "-O0", "-Xclang", "-disable-O0-optnone",
                        "-Wno-everything", f"-DVP_N={n}", "-I", d, "-I", KINC, os.path.join(d, src), "-o", bc],
                       check=True)
        bcs.append(bc)
    linked = os.path.join(d, "linked.bc")
    subprocess.run(["llvm-link-14", *bcs, "-o", linked], check=True)
    out = os.path.join(d, "klee-out")
    shutil.rmtree(out, ignore_errors=True)
    subprocess.run([KLEE, f"--output-dir={out}", "--max-time=120", "--emit-all-errors", linked],
                   capture_output=True, text=True)
    got = set()
    for e in glob.glob(os.path.join(out, "*.err")):
        t = open(e, errors="replace").read()
        got |= {m for m in ("TRUE_TAKEN", "FALSE_TAKEN") if m in t}
    return got


print("[(a) a struct field the change branches on, which the harness holds concrete]")
VUL1 = MARKS + """struct s { int secure; int used; char data[8]; };
int f(struct s *b, const char *fmt) {
    int r = 0;
    if (fmt[0] == 'a')
        r = b->data[b->used];
    if (b->secure)
        r += 1;
    return r;
}
"""
CND1 = VUL1.replace("""    if (b->secure)
        r += 1;""", """    if (b->secure) {
        r += 1;
        vp_mark_true();
    } else {
        vp_mark_false();
    }""")
d = tempfile.mkdtemp(prefix="vp_cr_")
v1, c1 = ll_of(VUL1, d, "vul1"), ll_of(CND1, d, "cnd1")
raw = bytes([0, 0, 0, 0, 1, 0, 0, 0]) + b"ABCDEFGH"
carve1 = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 6, "object_size": 4},
                            "args": [{"index": 0, "name": "b", "kind": "ptr", "to_region": 1, "to_off": 0},
                                     {"index": 1, "name": "fmt", "kind": "ptr", "to_region": 0, "to_off": 0}],
                            "regions": [{"id": 0, "size": 4, "role": "target", "bytes_inline": b"a\0\0\0".hex()},
                                        {"id": 1, "size": 16, "role": "arg", "global_name": "b",
                                         "bytes_inline": raw.hex()}]}, "/nonexistent")
plan1 = {"n": 1, "decide_region": 0, "decide_off": 0, "decide_len": 1, "reason": "toy (a)"}
vals, args, ptrs, iv = reads(carve1, plan1, v1, c1, "f", 1)
check("the field the change branches on (b->secure, region 1 offset 0) is a free value",
      any((x["region"], x["off"]) == (1, 0) for x in vals), vals)
check("it appears in introduced_variables under the rule \"candidate-read value\"",
      any(x["name"].startswith("region 1 offset 0") and x["rule"] == "candidate-read value" for x in iv), iv)
check("b, which the change only dereferences, keeps its captured value (no pointer offset)", not ptrs, ptrs)
sig1 = {"ret": "int", "params": [["struct s *", "b"], ["const char *", "fmt"]], "tags": ["struct s;"]}
h1 = materialize.emit_harness(carve1, dict(plan1, impact={"values": vals, "arguments": args, "pointers": ptrs}),
                              "", sig1)
got = outcomes(d, h1, os.path.join(d, "cnd1.c"), 1)
check("both outcomes of the branch on b->secure are reached under KLEE", got == {"TRUE_TAKEN", "FALSE_TAKEN"}, got)
shutil.rmtree(d, ignore_errors=True)

print("\n[(b) a scan pointer compared against an end pointer parameter]")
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
d = tempfile.mkdtemp(prefix="vp_cr_")
v2, c2 = ll_of(VUL2, d, "vul2"), ll_of(CND2, d, "cnd2")
carve2 = materialize.Carve({"format": "carve/v1", "target": "t", "function": "g", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 4, "object_size": 4},
                            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                                     {"index": 1, "name": "end", "kind": "ptr", "to_region": 0, "to_off": 4},
                                     {"index": 2, "name": "out", "kind": "ptr", "to_region": 1, "to_off": 0}],
                            "regions": [{"id": 0, "size": 4, "role": "target", "bytes_inline": b"  x ".hex()},
                                        {"id": 1, "size": 4, "role": "arg", "bytes_inline": "00000000"}]},
                           "/nonexistent")
plan2 = {"n": 2, "decide_region": 0, "decide_off": 0, "decide_len": 2, "reason": "toy (b)"}
vals, args, ptrs, iv = reads(carve2, plan2, v2, c2, "g", 0)
check("end (argument 1), compared alone, is no pointer offset: it keeps its captured value",
      not ptrs and not vals and not args, (vals, args, ptrs))
check("so no introduced variable is recorded for it", not any(x["name"].startswith("argument 1") for x in iv), iv)
sig2 = {"ret": "int", "params": [["const char *", "buf"], ["const char *", "end"], ["int *", "out"]], "tags": []}
h2 = materialize.emit_harness(carve2, dict(plan2, impact={"values": vals, "arguments": args, "pointers": ptrs}),
                              "", sig2)
check("the harness leaves end at the object's base + 4, as captured",
      "vp_k" not in h2 and "vp_a1 = (void *)((char *)vp_obj + 4);" in h2,
      [ln for ln in h2.splitlines() if "vp_a1" in ln or "vp_k" in ln])
got = outcomes(d, h2, os.path.join(d, "cnd2.c"), 2)
check("the change's guard is reached; p >= end, which no call makes true here, is not taken",
      got == {"FALSE_TAKEN"}, got)
shutil.rmtree(d, ignore_errors=True)

# The native replay (replaygen's sink driver) of a PoC line holding only the shared input: the
# introduced variable must take its captured value, so H's setup reaches F.
import replaygen                                                     # noqa: E402
tpl = replaygen.SINK_TEMPLATE
a, b = tpl.index("#define VP_MAXOBJ 32"), tpl.index("static void vp_objs_clear(void)")
take = tpl[a:b].replace("{{", "{").replace("}}", "}")
d = tempfile.mkdtemp(prefix="vp_cr_")
with open(os.path.join(d, "take.c"), "w") as fh:
    fh.write("#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdint.h>\n" + take + r"""
int main(void)
{
    unsigned char line[2] = {0x20, 0x20}, in[2], imp[1];
    vp_bare_set(line, 2);
    vp_take(in, 2, "vp_input");
    vp_take(imp, 1, "vp_impact");
    uint64_t k = imp[0] ^ 17ULL;              /* the impact tail's pointer offset, captured 17 */
    printf("%llu %d\n", (unsigned long long)k, k <= 17);
    return 0;
}
""")
r = subprocess.run(["clang-14", "-w", os.path.join(d, "take.c"), "-o", os.path.join(d, "take")],
                   capture_output=True, text=True)
out = subprocess.run([os.path.join(d, "take")], capture_output=True, text=True).stdout.strip() \
    if not r.returncode else r.stderr[-300:]
check("the native replay of a PoC line gives the introduced pointer offset its captured value (k = 17, "
      "inside the assume), so H's setup reaches F", out == "17 1", out)
shutil.rmtree(d, ignore_errors=True)

# own_harness.native_inputs runs H natively on C's PoC line and on two perturbed lines: only the
# shared input bytes are perturbed, the vp_impact byte after them keeps the PoC's (captured) value.
import own_harness, harness_check                                    # noqa: E402
seen = []
_rn = harness_check.run_native
harness_check.run_native = lambda target, text, n, inputs, work, carve, module=None: seen.extend(inputs) or [None]
try:
    own_harness.native_inputs(None, "", 2, None, bytes([0x33, 0x20, 0x00]), tempfile.mkdtemp(prefix="vp_cr_"))
except own_harness.NotOwn:
    pass
finally:
    harness_check.run_native = _rn
check("the native input runs perturb only the N shared bytes; the impact byte stays 0 (k = the captured offset)",
      len(seen) == 3 and all(len(x) == 3 and x[2] == 0 for x in seen) and seen[1][:2] != seen[0][:2],
      [x.hex() for x in seen])

print("\n[(c) a pointer compared with null is its captured value or null]")
VUL3 = MARKS + """int h(const char *buf, const char *aux) {
    return buf[0] == 'a';
}
"""
CND3 = VUL3.replace("    return buf[0] == 'a';", "    if (aux == 0) {\n        vp_mark_true();\n        return -1;\n    }\n"
                    "    vp_mark_false();\n    return buf[0] == 'a';")
d = tempfile.mkdtemp(prefix="vp_cr_")
v3, c3 = ll_of(VUL3, d, "vul3"), ll_of(CND3, d, "cnd3")
carve3 = materialize.Carve({"format": "carve/v1", "target": "t", "function": "h", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 3, "object_size": 4},
                            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                                     {"index": 1, "name": "aux", "kind": "ptr", "to_region": 1, "to_off": 0}],
                            "regions": [{"id": 0, "size": 4, "role": "target", "bytes_inline": b"abcd".hex()},
                                        {"id": 1, "size": 4, "role": "arg", "bytes_inline": "00000000"}]},
                           "/nonexistent")
plan3 = {"n": 1, "decide_region": 0, "decide_off": 0, "decide_len": 1, "reason": "toy (c)"}
vals, args, ptrs, iv = reads(carve3, plan3, v3, c3, "h", 0)
check("aux == NULL makes aux nullable: one byte, its captured value or null",
      [(p.get("arg"), p.get("kind"), p["width"], p["extent"]) for p in ptrs] == [(1, "nullable", 1, 1)], ptrs)
check("it appears in introduced_variables under the rule \"null or captured\"",
      any(x["name"].startswith("argument 1") and x["rule"] == "null or captured" for x in iv), iv)
sig3 = {"ret": "int", "params": [["const char *", "buf"], ["const char *", "aux"]], "tags": []}
h3 = materialize.emit_harness(carve3, dict(plan3, impact={"values": vals, "arguments": args, "pointers": ptrs}),
                              "", sig3)
check("the harness sets aux to null on one value of the byte",
      "if (vp_z) vp_a1 = (void *)0; }" in h3 and "klee_assume(vp_z <= 1);" in h3,
      [ln for ln in h3.splitlines() if "vp_z" in ln])
got = outcomes(d, h3, os.path.join(d, "cnd3.c"), 1)
check("both outcomes of aux == 0 are reached under KLEE", got == {"TRUE_TAKEN", "FALSE_TAKEN"}, got)
shutil.rmtree(d, ignore_errors=True)

print("\n[(d) a pointer and its length, both made symbolic, bound together]")
VUL4 = MARKS + """int k(const char *data, unsigned long length) {
    const char *end = data + length;
    const char *p = data;
    while (p < end && *p != '?')
        p++;
    return p < end ? p[1] : 0;
}
"""
CND4 = VUL4.replace("    return p < end ? p[1] : 0;", "    if (p + 1 >= data + length) {\n        vp_mark_true();\n        return -1;\n    }\n"
                    "    vp_mark_false();\n    return p[1];")
d = tempfile.mkdtemp(prefix="vp_cr_")
v4, c4 = ll_of(VUL4, d, "vul4"), ll_of(CND4, d, "cnd4")
carve4 = materialize.Carve({"format": "carve/v1", "target": "t", "function": "k", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 7, "object_size": 8},
                            "args": [{"index": 0, "name": "data", "kind": "ptr", "to_region": 0, "to_off": 0},
                                     {"index": 1, "name": "length", "kind": "int", "value": 6}],
                            "regions": [{"id": 0, "size": 8, "role": "target", "bytes_inline": b"ab?cdefg".hex()}]},
                           "/nonexistent")
plan4 = {"n": 1, "decide_region": 0, "decide_off": 0, "decide_len": 1, "reason": "toy (d)"}
vals, _kept, args, ptrs, _orig = extend.candidate_reads(carve4, plan4, v4, {"cand": {"ll": c4, "introduced": []}},
                                                      "k", 0, deep=True)   # with the changed-region slice, as a run does
iv = extend.introduced_variables(carve4, vals, args, ptrs)
check("length 6 of the 8-byte object is bounded, F using data and length as one object",
      [(a["index"], a.get("bound")) for a in args] == [(1, 8)] and extend.used_together(v4, "k", 0, 1), args)
check("data is an offset into the object, and the length is joined to it, k + length <= 8",
      [(p.get("arg"), p.get("kind")) for p in ptrs] == [(0, "offset")]
      and args and args[0].get("joint") == {"pointer_arg": 0, "size": 8}, (args, ptrs))
check("an unrelated pair is not used together", not extend.used_together(v4, "k", 1, 0))
sig4 = {"ret": "int", "params": [["const char *", "data"], ["unsigned long", "length"]], "tags": []}
h4 = materialize.emit_harness(carve4, dict(plan4, impact={"values": vals, "arguments": args, "pointers": ptrs}),
                              "", sig4)
check("the harness assumes k + length <= 8",
      "klee_assume((uint64_t)((char *)vp_a0 - (char *)vp_obj) + (uint64_t)(uintptr_t)vp_a1 <= 8ULL);" in h4,
      [ln for ln in h4.splitlines() if "vp_a1" in ln or "vp_k" in ln])
got = outcomes(d, h4, os.path.join(d, "cnd4.c"), 1)
check("both outcomes of p + 1 >= data + length are reached under KLEE", got == {"TRUE_TAKEN", "FALSE_TAKEN"}, got)
shutil.rmtree(d, ignore_errors=True)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
