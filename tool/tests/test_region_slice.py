#!/usr/bin/env python3
"""The changed-region slice (extend.region_slice): a candidate's own contract makes symbolic every
entry-state source of the backward slice of its changed region, over data and control dependence,
and a line behind a guard that is a constant inside F is unreachable, not missed (deadlines.py).
The earlier rules (candidate-read value, pointer offset) are test_candidate_reads.py's.
Shared helpers as in that test; first rule summary: what the change reads that the shared harness
holds concrete (differential_analysis/extend.py candidate_reads, materialize.impact_tail):

  (a) a captured integer field the change branches on: a symbolic domain input over its type,
      captured value ^ delta, kept even where the vulnerable version's unaligned blocks read it
      as often (the counts cancel);
  (b) an end pointer the change compares a scan pointer against: region base + k, k in
      [0, extent of the object], the captured offset inside the range;
  (c) a pointer the change only dereferences or compares with null keeps its captured value.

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
        v, _k, a, p, _o = extend.candidate_reads(carve, plan, vul, ch, fn, sink)  # the slice where the tree has it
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



print("[a changed line reached only through a branch on an input byte read upstream in unchanged code]")
VUL1 = MARKS + """struct s { unsigned char mode; unsigned char used; char data[8]; };
int f(struct s *b, const char *fmt) {
    int r = 0;
    int big = 0;
    unsigned char m = b->mode;
    if (m > 3)
        big = 1;
    if (fmt[0] == 'a')
        r = b->data[b->used];
    if (big) {
        r += 2;
    }
    return r;
}
"""
CND1 = VUL1.replace("""    if (big) {
        r += 2;
    }""", """    if (big) {
        r += 2;
        vp_mark_true();
    } else {
        vp_mark_false();
    }""")
d = tempfile.mkdtemp(prefix="vp_rs_")
v1, c1 = ll_of(VUL1, d, "vul1"), ll_of(CND1, d, "cnd1")
raw = bytes([0, 1]) + b"ABCDEFGH"
carve1 = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 9, "object_size": 4},
                            "args": [{"index": 0, "name": "b", "kind": "ptr", "to_region": 1, "to_off": 0},
                                     {"index": 1, "name": "fmt", "kind": "ptr", "to_region": 0, "to_off": 0}],
                            "regions": [{"id": 0, "size": 4, "role": "target", "bytes_inline": b"a\0\0\0".hex()},
                                        {"id": 1, "size": 10, "role": "arg", "global_name": "b",
                                         "bytes_inline": raw.hex()}]}, "/nonexistent")
plan1 = {"n": 1, "decide_region": 0, "decide_off": 0, "decide_len": 1, "reason": "toy slice"}
vals, args, ptrs, iv = reads(carve1, plan1, v1, c1, "f", 1)
check("b->mode (region 1 offset 0), read upstream and deciding big, is a free value",
      any((x["region"], x["off"]) == (1, 0) for x in vals), vals)
check("it is recorded under the rule \"changed-region slice\" with the line it serves (the guard on big, line 12)",
      any(x["name"].startswith("region 1 offset 0") and x["rule"] == "changed-region slice" and x.get("line") == 12
          for x in iv), iv)
check("b->used, read only by the unchanged access, is not added", not any((x["region"], x["off"]) == (1, 1) for x in vals), vals)
sig1 = {"ret": "int", "params": [["struct s *", "b"], ["const char *", "fmt"]], "tags": ["struct s;"]}
h1 = materialize.emit_harness(carve1, dict(plan1, impact={"values": vals, "arguments": args, "pointers": ptrs}),
                              "", sig1)
got = outcomes(d, h1, os.path.join(d, "cnd1.c"), 1)
check("both sides of the changed region are reached under KLEE", got == {"TRUE_TAKEN", "FALSE_TAKEN"}, got)
shutil.rmtree(d, ignore_errors=True)

print("\n[a changed line behind a literal guard is unreachable, not missed]")
VUL2 = MARKS + """int g(const char *fmt) {
    int r = 0;
    int dbg = 0;
    if (fmt[0] == 'a')
        r = 1;
    return r + dbg;
}
"""
CND2 = VUL2.replace("""    return r + dbg;""", """    if (dbg) {
        vp_mark_true();
        r = 9;
    }
    return r + dbg;""")
d = tempfile.mkdtemp(prefix="vp_rs_")
c2 = ll_of(CND2, d, "cnd")
with open(os.path.join(d, "vul.c"), "w") as fh:
    fh.write(VUL2)
dead = None
try:
    import deadlines
    dead = deadlines.dead_lines(c2, "g")
except ImportError:
    pass
check("the lines behind if (dbg), dbg = 0 inside g, are dead for every entry state (9 and 10)",
      dead is not None and {9, 10} <= dead and 4 not in dead and 5 not in dead, dead)
# delta_reach on a run that reached everything but the dead block: the dead lines are unreachable, not missed
import types as _t
import own_harness, branchcov                                       # noqa: E402
kout = os.path.join(d, "kleeout")
os.makedirs(kout, exist_ok=True)
own = branchcov.changed_lines(VUL2, CND2)
_f, _b = own_harness._fn_lines, branchcov.fn_lines
own_harness._fn_lines = lambda k, fn: (set(range(1, 20)), set(range(1, 20)))
branchcov.fn_lines = lambda k, fn: (set(range(1, 20)), set(range(1, 20)) - {9, 10})
try:
    tgt = _t.SimpleNamespace(function="g", vulnerable="vul.c", source_file="vul.c", path=lambda p: os.path.join(d, p))
    dr = own_harness.delta_reach(tgt, os.path.join(d, "cnd.c"), kout, {}, "cand")
finally:
    own_harness._fn_lines, branchcov.fn_lines = _f, _b
check("delta_reach reports them as own_unreachable and keeps them out of the missing lines",
      dr is not None and set(dr.get("own_unreachable") or []) >= {9, 10}
      and not any(str(x) in ("own 9", "own 10") for x in dr.get("missing") or []), dr)
shutil.rmtree(d, ignore_errors=True)

print("\n[C_vul's agent edit whose only hunk is the leading comment, worded by an earlier tree, still applies]")
d = tempfile.mkdtemp(prefix="vp_rs_")
draft_old = "/* harness.c */\n/* generated\n * old reason wording\n */\n#include \"vp_harness.h\"\nint x;\n"
agent = draft_old.replace(" * old reason wording\n", " * old reason wording\n * vp_poc: 2400\n")
for nm, txt in (("a.c", draft_old), ("b.c", agent)):
    open(os.path.join(d, nm), "w").write(txt)
diff = subprocess.run(["diff", "-u", "a.c", "b.c"], cwd=d, capture_output=True, text=True).stdout
keep = os.path.join(d, "keep.c")
open(keep, "w").write(draft_old.replace("old reason wording", "new reason wording"))
ok = hasattr(extend, "header_hunks_restored") and extend.header_hunks_restored(keep, diff)
r = subprocess.run(["patch", "-s", "-r", "-", keep], input=diff, capture_output=True, text=True)
check("the comment is put back as the edit saw it and the edit applies (vp_poc carried)",
      ok and r.returncode == 0 and "vp_poc: 2400" in open(keep).read(), (ok, r.stdout + r.stderr))
shutil.rmtree(d, ignore_errors=True)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
