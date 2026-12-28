#!/usr/bin/env python3
"""The frontier: a callee F calls that the PoC run never reached ends the path at the call.

The capture records the results of F's calls up to the fault; a call past it (for example
one reached only by an input short enough not to overflow) has no record,
so its stub's zero "succeeds" without writing F's `s`, and every input that avoids the crash
faults on the null `s` instead (no clean input: DOMAIN_ALL_CRASHING). Where the carve's plan
turns the frontier on (carve_plan.json), F's calls to such callees report vp_frontier and:

  the frontier callees are the wrapped callees of the carve with no record (stubs.frontier_callees)
  F's direct calls to them, plain or through a bitcast, go to a definition of the module's own
  (stubs.redirect_frontier), the same index naming the same callee in every module
  the composed callee records a path that stops there as a return (spec); in the differential
  run both versions stopping at the same callee agree on the return, one stopping and the
  other returning do not (KLEE, end to end)
  the composed callee is unchanged where the frontier is off

clang-14 for the IR and the wrapper, KLEE for the run (the image; skipped without them).
Ends with ALL TESTS PASSED.
"""
import glob, json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import stubs, wrapper, targetspec, ktest  # noqa: E402

RT = os.path.join(SRC, "runtime")
KLEE = shutil.which("klee") or "/opt/klee_build/bin/klee"
fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


print("[the frontier callees]")
carve = {"calls": {"ids": {"ext_open": 0, "ext_close": 1, "lex": 2, "free": 3, "ntohs": 4},
                   "records": {"lex": [{"seq": 0, "ret": "01000000"}], "ext_close": []}}}
check("wrapped, never called on the PoC run, not the engine's", stubs.frontier_callees(carve)
      == ["ext_close", "ext_open"], stubs.frontier_callees(carve))
check("no carve, no frontier", stubs.frontier_callees({}) == [])

print("[when the derivation turns it on]")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import synthesize, materialize  # noqa: E402


class _T:
    frontier = False


cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                        "pointer_bytes": 8, "crash": {"line": 1}, "args": [], "calls": carve["calls"],
                        "regions": [{"id": 0, "base_addr": "4096", "size": 4, "bytes_inline": "00000000"}]}, "/x")
cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
cp.target = _T()
check("a value that returns cleanly somewhere: not turned on",
      not cp.frontier_on(cv, {(0, 1): (0, 2, 5, 3)}, "/x") and not cp.target.frontier)
check("no value faults past the PoC run's calls: not turned on",
      not cp.frontier_on(cv, {(0, 1): (0, 0, 0, 0)}, "/x") and not cp.target.frontier)
check("no clean value, values that fault elsewhere, and callees the PoC run never reached: on",
      cp.frontier_on(cv, {(0, 1): (0, 0, 0, 4)}, "/x") and cp.target.frontier)
check("once on, not again", not cp.frontier_on(cv, {(0, 1): (0, 0, 0, 4)}, "/x"))
cv.d["calls"] = {"ids": {"lex": 0}, "records": {"lex": [{"seq": 0}]}}
cp.target = _T()
check("every wrapped callee was reached: not turned on", not cp.frontier_on(cv, {(0, 1): (0, 0, 0, 4)}, "/x"))

VUL = r"""
int ext_open(int **s);
int ext_close(int *s);
int helper(int v) { return v + 1; }
int f_vul(int *p)
{
    int *s = 0;
    int c = ext_open(&s);
    if (c >= 0) return *s + helper(*p);
    return c;
}
"""
CND = r"""
int ext_open(int **s);
int f_patched(int *p)
{
    int *s = 0;
    if (*p > 10) return -1;
    int c = ext_open(&s);
    if (c >= 0) return *s;
    return c;
}
"""
HARNESS = r"""
#include "klee/klee.h"
int f(int *p);
void vp_track(const void *p, unsigned long n);
static int x;
void vp_module_globals_vul(void) {}
void vp_module_globals_patched(void) {}
void vp_harness_setup(void) { klee_make_symbolic(&x, sizeof x, "vp_input"); vp_track(&x, sizeof x); }
int vp_harness_call(void) { return f(&x); }
"""

cc_ok = shutil.which("clang-14") and os.path.exists(os.path.join(L.klee_include(), "klee", "klee.h"))
d = tempfile.mkdtemp(prefix="vp_frontier_")
try:
    if not cc_ok:
        print("  skip: clang-14 or the KLEE headers not found")
    else:
        lls = {}
        for nm, text in (("vul", VUL), ("cnd", CND)):
            open(os.path.join(d, nm + ".c"), "w").write(text)
            subprocess.run(["clang-14", "-O0", "-g0", "-S", "-emit-llvm", os.path.join(d, nm + ".c"),
                            "-o", os.path.join(d, nm + ".ll")], check=True)
            lls[nm] = open(os.path.join(d, nm + ".ll")).read()
        names = stubs.frontier_callees(carve)
        rv = stubs.redirect_frontier(lls["vul"], "f_vul", names)
        rc = stubs.redirect_frontier(lls["cnd"], "f_patched", names)
        print("[the redirect]")
        check("F's call goes to the module's own definition, which reports the callee's index",
              "@vpfr__ext_open(" in rv and "define internal i32 @vpfr__ext_open(" in rv
              and "call void @vp_frontier(i32 1)" in rv, rv[-600:])
        check("a callee F does not call is not redirected; the same index in the candidate",
              "vpfr__ext_close" not in rv and "call void @vp_frontier(i32 1)" in rc)
        check("only F's calls: no other function's", "@helper(" in rv)
        for nm, text in (("vul", rv), ("cnd", rc)):
            open(os.path.join(d, nm + "_fr.ll"), "w").write(text)
            r = subprocess.run(["clang-14", "-c", "-emit-llvm", os.path.join(d, nm + "_fr.ll"),
                                "-o", os.path.join(d, nm + ".bc")], capture_output=True, text=True)
            check("the redirected module is valid IR (%s)" % nm, r.returncode == 0, r.stderr[-300:])
        bitcast = ("declare i32 @ext_open(...)\ndefine i32 @g() {\n  %1 = call i32 bitcast "
                   "(i32 (...)* @ext_open to i32 (i8*)*)(i8* null)\n  ret i32 %1\n}\n")
        check("a call through a bitcast is redirected too",
              "bitcast (i32 (...)* @vpfr__ext_open to" in stubs.redirect_frontier(bitcast, "g", names)
              and "define internal i32 @vpfr__ext_open(...)" in stubs.redirect_frontier(bitcast, "g", names))

        print("[the composed callee]")
        os.makedirs(os.path.join(d, "t"))
        json.dump({"name": "fr", "function": "f", "ret": "int", "sink_arg": 0, "dir": "t",
                   "params": [["int *", "p"]], "headers": []}, open(os.path.join(d, "fr.json"), "w"))
        t = targetspec.load_targets(d, root=d)["fr"]
        os.environ.pop("VP_SINK_OBJECT", None)
        off = wrapper.generate(t, "diff")
        check("off: the composed callee has no frontier", "vp_frontier" not in off and "{frontier" not in off)
        t.frontier = True
        for mode in ("spec", "diff"):
            for sink in ("", "1"):
                os.environ.pop("VP_SINK_OBJECT", None)
                if sink:
                    os.environ["VP_SINK_OBJECT"] = sink
                src = os.path.join(d, "w_%s%s.c" % (mode, sink))
                open(src, "w").write(wrapper.generate(t, mode))
                r = subprocess.run(["clang-14", "-fsyntax-only", "-DVP_N=4", "-DVP_RZ=8", "-DVP_COV_BYTES=16", "-w",
                                    f"-I{RT}", f"-I{L.klee_include()}", src], capture_output=True, text=True)
                check("on: it compiles (%s%s)" % (mode, " object-gated" if sink else ""), r.returncode == 0,
                      r.stderr[-400:])
        os.environ.pop("VP_SINK_OBJECT", None)

        print("[the paths under KLEE]")
        if not os.path.exists(KLEE):
            print("  skip: klee not found")
        else:
            open(os.path.join(d, "h.c"), "w").write(HARNESS)
            kc = ["clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", "-DVP_N=4", "-DVP_RZ=8",
                  "-DVP_COV_BYTES=16", "-w", f"-I{RT}", f"-I{L.klee_include()}"]
            for nm, f in (("prb", os.path.join(RT, "vp_probes.c")), ("undo", os.path.join(RT, "vp_undolog.c")),
                          ("h", os.path.join(d, "h.c"))):
                subprocess.run(kc + [f, "-o", os.path.join(d, nm + ".bc")], check=True)

            def run(mode):
                subprocess.run(kc + [os.path.join(d, "w_%s.c" % mode), "-o", os.path.join(d, "w.bc")], check=True)
                mods = ["w.bc", "vul.bc", "h.bc", "prb.bc", "undo.bc"] + (["cnd.bc"] if mode == "diff" else [])
                subprocess.run(["llvm-link-14"] + [os.path.join(d, m) for m in mods]
                               + ["-o", os.path.join(d, "all.bc")], check=True)
                out = os.path.join(d, "k_" + mode)
                subprocess.run([KLEE, f"--output-dir={out}", "--max-time=120s", "--emit-all-errors",
                                os.path.join(d, "all.bc")], capture_output=True, text=True, timeout=300)
                recs = []
                for k in sorted(glob.glob(os.path.join(out, "*.ktest"))):
                    objs = ktest.read(k)
                    x = int.from_bytes(dict(objs)["vp_input"][:4], "little", signed=True)
                    recs.append((x, ktest.record(objs)))
                return recs, glob.glob(os.path.join(out, "*.err"))

            recs, errs = run("spec")
            check("spec: every path stops at the call with a record, none faults on the null s",
                  recs and not errs and all(r is not None and not r["viol_v"] for _x, r in recs), (recs, errs))
            warned = open(os.path.join(d, "k_spec", "warnings.txt"), errors="replace").read().count("vp_frontier_stop")
            check("spec: each path that stops there warns vp_frontier_stop", warned == len(recs), (warned, len(recs)))
            recs, errs = run("diff")
            small = [r for x, r in recs if x <= 10]
            large = [r for x, r in recs if x > 10]
            check("diff: both stop at the same callee: the return agrees",
                  small and all(r and r["ret_eq"] == 1 for r in small), recs)
            check("diff: the candidate returns where the vulnerable version stops: it does not",
                  large and all(r and r["ret_eq"] == 0 for r in large) and not errs, (recs, errs))
finally:
    pass                                        # the work stays (nothing is deleted)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
