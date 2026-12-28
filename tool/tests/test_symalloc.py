#!/usr/bin/env python3
"""The symbolic-allocation-size model (runtime vp_undolog.c / vp_probes.c, common/allocmodel.py).

A request of symbolic size n succeeds with extent n on a backing of B bytes (vp__sym_cap); KLEE never
sees the size, so no "concretized symbolic size" kill and no "huge malloc, returning 0". An access
past n is that block's out-of-bounds (vpobj), one inside n but past B is not explored (vpcap). The
real allocator's rule (VP_ALLOC_NULL / VP_ALLOC_MAX / VP_ALLOC_EXIT) decides NULL, an abort (vpabort)
or the program's exit (vpoom). The target's extent may be symbolic too (vp_sink_extent, the target
allocated at a site during F: vp_target_malloc): M is checked against it, past the backing is vpcap.
Case "copy" is a symbolic length allocated, then memcpy'd from a 24-byte object.

Under KLEE (the image). Skipped without klee. Ends with ALL TESTS PASSED."""
import glob, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
RT = os.path.join(SRC, "runtime")
KLEE = shutil.which("klee") or "/opt/klee_build/bin/klee"
KINC = "/opt/klee_src/include"
fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + ("" if ok else f"   {detail}"))
    if not ok:
        fails.append(f"{name}: {detail}")


DRV = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "klee/klee.h"
void vp_sink_configure(size_t, size_t); void *vp_sink_object(void); void vp_base(const void *);
void vp_bound_check_w(int, const void *, uint64_t); void vp_bound_check_range(int, const void *, uint64_t);
void vp_probe_running(int); int vp_probe_viol(int); void vp_probe_clear_viol(void);
void *vp_malloc(size_t); void *vp_calloc(size_t, size_t); void *vp_realloc(void *, size_t);
void vp_free(void *); void vp_sink_extent(size_t); void *vp_target_malloc(size_t, int);
static void mark(const char *what) { klee_report_error(__FILE__, __LINE__, what, "mark.err"); }
/* a load or store as the instrumented module does it: the check, then the access */
static void put(unsigned char *p, uint64_t k) { vp_base(p); vp_bound_check_w(0, p + k, 1); p[k] = 1; }
int main(void) {
    vp_sink_configure(64, 8);
    unsigned char *o = vp_sink_object();
    uint32_t u;
    klee_make_symbolic(&u, sizeof u, "n");
    size_t n = u;
    vp_probe_clear_viol();
    vp_probe_running(0);
#if CASE == 1          /* inside the extent: the last byte */
    unsigned char *p = vp_malloc(n);
    if (!p) mark("null");
    if (n) put(p, n - 1);
#elif CASE == 2        /* one past the extent */
    unsigned char *p = vp_malloc(n);
    if (!p) mark("null");
    put(p, n);
#elif CASE == 3        /* calloc of n 16-byte items */
    unsigned char *p = vp_calloc(((size_t)u << 32) | u, 16);   /* the product may overflow */
    if (!p) mark("null");
#elif CASE == 4        /* realloc of a concrete block to n */
    unsigned char *q = vp_malloc(8);
    unsigned char *p = vp_realloc(q, n);
    if (!p) mark("null");
    if (n) put(p, n - 1);
#elif CASE == 5        /* arvo29769's shape: copy n bytes from offset 5 of the 24-byte target */
    unsigned char *p = vp_malloc(n);
    if (!p) mark("null");
    vp_base(o); vp_bound_check_range(0, o + 5, n);
    vp_base(p); vp_bound_check_range(0, p, n);
    if (vp_probe_viol(0)) mark("violation");
#elif CASE == 6        /* the target's extent n (symbolic, at most 2^16): an access at o + n */
    klee_assume(u < 65536);
    vp_sink_extent(n);
    vp_base(o); vp_bound_check_w(0, o + n, 1);
    if (vp_probe_viol(0)) mark("violation");
#elif CASE == 7        /* the target's last byte o + n - 1 */
    klee_assume(u < 65536 && u > 0);
    vp_sink_extent(n);
    vp_base(o); vp_bound_check_w(0, o + n - 1, 1);
    if (vp_probe_viol(0)) mark("violation");
#elif CASE == 8        /* the target allocated during F at a site: its first call is the object */
    klee_assume(u < 65536);
    unsigned char *p = vp_target_malloc(n, 0);
    if (p != o) mark("not the object");
    vp_base(p); vp_bound_check_w(0, p + n, 1);
    if (vp_probe_viol(0)) mark("violation");
#elif CASE == 9        /* recentmatiomcos's shape: a non-target request of ~32 GiB that succeeds,
                          then a loop that reads a fixed 64-byte target past its end */
    klee_assume(u >= 0xfffffff0u);
    size_t nd = n * 8;
    unsigned char *dims = vp_malloc(nd);
    if (!dims) mark("null");
    for (unsigned d = 0; d < 40; d++) {
        vp_base(dims); vp_bound_check_w(0, dims + 8 * d, 8); dims[8 * d] = 1;
        vp_base(o); vp_bound_check_w(0, o + 8 + 4 * d, 4);
    }
#endif
    vp_probe_running(-1);
    return 0;
}
"""


def build(d, case, defines):
    cc = ["clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", "-DVP_SINK_OBJECT=1",
          f"-I{KINC}", f"-I{RT}"] + [f"-D{x}" for x in defines]
    b = os.path.join(d, f"c{case}_" + str(abs(hash(tuple(defines))) % 10**8))
    os.makedirs(b, exist_ok=True)
    open(os.path.join(b, "drv.c"), "w").write(DRV)
    for src, out in ((os.path.join(RT, "vp_probes.c"), "prb.bc"), (os.path.join(RT, "vp_undolog.c"), "undo.bc"),
                     (os.path.join(b, "drv.c"), "drv.bc")):
        r = subprocess.run(cc + [f"-DCASE={case}", src, "-o", os.path.join(b, out)],
                           capture_output=True, text=True)
        if r.returncode:
            return None, r.stderr[-600:]
    r = subprocess.run(["llvm-link-14", *(os.path.join(b, x) for x in ("drv.bc", "prb.bc", "undo.bc")),
                        "-o", os.path.join(b, "all.bc")], capture_output=True, text=True)
    return (os.path.join(b, "all.bc"), "") if not r.returncode else (None, r.stderr[-600:])


def run(bc, tag):
    out = bc[:-len("all.bc")] + "out_" + tag
    shutil.rmtree(out, ignore_errors=True)
    r = subprocess.run([KLEE, f"--output-dir={out}", "--max-time=120s", "--emit-all-errors",
                        "--simplify-sym-indices", bc], capture_output=True, text=True, timeout=400)
    if os.environ.get("VP_TEST_DEBUG"):
        print(r.stderr[-2000:])
    kinds = {}
    for e in glob.glob(os.path.join(out, "*.err")):
        k = e.split(".")[-2]
        text = open(e, errors="replace").read()
        if k == "mark":
            k = "mark:" + text.split("\n")[0].replace("Error: ", "")
        kinds[k] = kinds.get(k, 0) + 1
    log = r.stderr + "".join(open(os.path.join(out, f), errors="replace").read()
                             for f in ("messages.txt", "warnings.txt") if os.path.exists(os.path.join(out, f)))
    return kinds, log, out


def case(n, defines=(), tag="t"):
    bc, err = build(D, n, list(defines))
    if bc is None:
        check(f"case {n} builds", False, err)
        return {}, "", None
    return run(bc, tag)


print("[the allocation model under KLEE]")
if not (os.path.exists(KLEE) and os.path.isdir(KINC) and shutil.which("clang-14")):
    print("  skip: klee or clang-14 not found")
else:
    D = tempfile.mkdtemp(prefix="vp_symalloc_")
    base = ["VP_ALLOC_NULL=0", "VP_ALLOC_MAX=(1ULL<<40)", "VP_ALLOC_EXIT=0ULL"]

    k, log, _ = case(1, base)
    check("a request of symbolic size is never concretized (no model.err)", "model" not in k, k)
    check("no 'huge malloc, returning 0' (the rule, not KLEE, decides NULL)", "huge malloc" not in log, log[-300:])
    check("with allocator_may_return_null=0 and n below ASan's maximum there is no NULL path",
          "mark:null" not in k, k)
    check("the last byte inside n is fine where n <= B, and past B (n > B) the path is vpcap",
          k.get("vpcap", 0) >= 1 and "vpobj" not in k and "vpm" not in k, k)
    check("the model leaves its marker for the run's reasons", "symbolic size was modelled" in log, log[-300:])

    k, log, _ = case(2, base)
    check("one past n is the block's own out-of-bounds (vpobj), never M's", k.get("vpobj", 0) >= 1
          and "vpm" not in k and "model" not in k, k)

    k, log, _ = case(1, ["VP_ALLOC_NULL=1", "VP_ALLOC_MAX=(1ULL<<20)", "VP_ALLOC_EXIT=0ULL"], "null")
    check("allocator_may_return_null=1: a NULL path above the maximum", k.get("mark:null", 0) >= 1, k)
    k, log, _ = case(1, ["VP_ALLOC_NULL=0", "VP_ALLOC_MAX=(1ULL<<20)", "VP_ALLOC_EXIT=0ULL"], "abort")
    check("allocator_may_return_null=0: above the maximum the real allocator aborts (vpabort), no NULL",
          k.get("vpabort", 0) >= 1 and "mark:null" not in k, k)
    k, log, _ = case(1, ["VP_ALLOC_NULL=0", "VP_ALLOC_MAX=(1ULL<<40)", "VP_ALLOC_EXIT=(1ULL<<20)"], "oom")
    check("at libFuzzer's malloc limit the program exits (vpoom), no NULL",
          k.get("vpoom", 0) >= 1 and "mark:null" not in k, k)

    k, log, _ = case(3, ["VP_ALLOC_NULL=1", "VP_ALLOC_MAX=(1ULL<<40)", "VP_ALLOC_EXIT=0ULL"], "calloc")
    check("calloc: no concretization, a NULL path only where the product overflows (may_return_null=1)",
          "model" not in k and k.get("mark:null", 0) >= 1, k)
    k, log, _ = case(4, base, "realloc")
    check("realloc to a symbolic size: no concretization; past B is vpcap", "model" not in k
          and k.get("vpcap", 0) >= 1 and "vpobj" not in k, k)

    k, log, _ = case(5, base, "copy")
    check("The copy past the 24-byte target fails M (vpm or a recorded violation)",
          k.get("vpm", 0) + k.get("mark:violation", 0) >= 1 and "model" not in k, k)

    k, log, _ = case(6, base, "ext_at")
    check("the target's symbolic extent: an access at o + n fails M", k.get("vpm", 0)
          + k.get("mark:violation", 0) >= 1 and "vpcap" not in k, k)
    k, log, _ = case(7, base, "ext_in")
    vc = [open(e).read() for e in glob.glob(os.path.join(_ or "", "*.vpcap.err"))] if _ else []
    check("the target's last byte o + n - 1: M holds; past the 64-byte backing it is vpcap (the target's)",
          k.get("vpcap", 0) >= 1 and "vpm" not in k and "mark:violation" not in k, k)
    k, log, _ = case(8, base, "site")
    check("the target allocated at a site: its first call returns the engine's object",
          "mark:not the object" not in k, k)
    check("... and M is checked against that call's n", k.get("vpm", 0) + k.get("mark:violation", 0) >= 1, k)

    k, log, _ = case(9, ["VP_ALLOC_NULL=0", "VP_ALLOC_MAX=(1ULL<<40)", f"VP_ALLOC_EXIT={64000 << 20}ULL"], "mcos")
    check("recentmatiomcos's shape: the 32 GiB non-target request succeeds (no NULL, no exit, no model)",
          not any(x in k for x in ("mark:null", "vpoom", "vpabort", "model")), k)
    check("... and the read past the fixed 64-byte target fails M", k.get("vpm", 0) >= 1, k)

    print("\n[an escalation raises B in the linked module]")
    sys.path.insert(0, os.path.join(SRC, "common"))
    os.environ.setdefault("VP_TARGET", "strntol")
    os.environ.setdefault("VP_HARNESS", "reference")
    try:
        import engine
        bc, err = build(D, 1, base)
        os.environ["VP_SYM_CAP_RUN"] = str(1 << 20)
        big = engine.with_caps(bc, engine.run_caps())
        os.environ.pop("VP_SYM_CAP_RUN")
        check("with_caps writes a module with vp__sym_cap raised", big != bc and os.path.exists(big), big)
        dis = subprocess.run(["llvm-dis-14", big, "-o", "-"], capture_output=True, text=True).stdout
        check("... to the escalated value", f"@vp__sym_cap = dso_local global i64 {1 << 20}" in dis
              or f"@vp__sym_cap = global i64 {1 << 20}" in dis)
        k1, _l, out1 = run(bc, "b0")
        import kleefacts
        f = kleefacts.facts(out1, _l, sym_caps={"block": 65536, "target": "VP_S"})
        check("vpcap is loss: the run is not complete", not f["exploration_completed"] and f["path_loss"], f)
        check("the reason names the cap", any("backing capacity of a symbolic-size block (B = 65536"
                                                in r for r in f["reasons"]), f["reasons"])
        check("cap_lost counts the block's paths", f["cap_lost"]["block"] >= 1, f["cap_lost"])
        check("cap_escalation asks for B = VP_SYM_CAP_MAX on an undecided run",
              (engine.cap_escalation(f, "EXPLORATION_PARTIAL", judge=True) or {}).get("block") == 16 << 20)
        check("... not on a run with a verdict", engine.cap_escalation(f, None, judge=True) is None)
    except Exception as e:
        check("escalation checks ran", False, f"{type(e).__name__}: {e}")
    print("\n[the target's allocation site bound in the module, per version]")
    try:
        import probes, allocmodel
        VUL = "#include <stdlib.h>\nchar *g(int n) {\n  char *p;\n  p = calloc(n, 2);\n  return p;\n}\n"
        CND = VUL.replace("  char *p;\n", "  char *p;\n  if (n < 0) return 0;\n")
        lls = {}
        for nm, txt in (("vul", VUL), ("cnd", CND)):
            open(os.path.join(D, nm + ".c"), "w").write(txt)
            subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", os.path.join(D, nm + ".c"),
                            "-o", os.path.join(D, nm + ".ll")], check=True)
            lls[nm] = probes.interpose_allocator(open(os.path.join(D, nm + ".ll")).read())[0]
        site = {"function": "g", "line": 4, "seq": 0}
        ll, k = probes.bind_target_alloc(lls["vul"], site)
        check("the vulnerable module's call at the site becomes vp_target_calloc(.., i32 0)",
              k == 1 and "@vp_target_calloc(i64" in ll and ", i32 0)" in ll, ll[-600:])
        r = subprocess.run(["llvm-as-14", "-", "-o", "/dev/null"], input=ll, capture_output=True, text=True)
        check("... and the module still assembles", r.returncode == 0, r.stderr[-300:])
        check("the candidate with a line added above: the vulnerable line binds nothing",
              probes.bind_target_alloc(lls["cnd"], site)[1] == 0)
        mapped = allocmodel.map_site(site, VUL, CND)
        ll2, k2 = probes.bind_target_alloc(lls["cnd"], mapped)
        check("... the site mapped through its source binds its own call", mapped["line"] == 5 and k2 == 1)
    except Exception as e:
        check("site binding checks ran", False, f"{type(e).__name__}: {e}")
    shutil.rmtree(D, ignore_errors=True)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
