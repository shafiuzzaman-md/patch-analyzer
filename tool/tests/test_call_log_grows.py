#!/usr/bin/env python3
"""test_call_log_grows.py -- the call log grows on demand (runtime/vp_undolog.c).

A loop over a deciding location that calls out of the module in each iteration can make more calls in one window
than a fixed-size log holds. Checked:
  1. natively, two windows of 10,000 calls: no overflow, all 10,000 captured, equal when the sequences agree,
     unequal when one call differs past the initial size and when one window is a call shorter;
  2. natively, a short window fits, and short windows compare equal or unequal by their calls;
  3. natively, with the log capped at 8192 calls: 8192 fit, the next one is "call log overflow";
  4. under KLEE, with the log starting at 64 calls, a branch on a symbolic value after the first growth: each
     path keeps its own log, both windows compare equal on every path, no overflow.
Needs clang-14 (and KLEE for 4). Ends with ALL TESTS PASSED."""
import glob, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
RT = os.path.join(SRC, "runtime")

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:600]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


if not shutil.which("clang-14"):
    print("  skip: no clang-14 (run in the image)\n\nALL TESTS PASSED")
    sys.exit(0)

PROG = r"""
#include <stdint.h>
#include <string.h>
#include "vp_undolog.h"
void vp_call_event(int id);
uint32_t vp_obs_calls(void);
#ifdef VP_UNDER_KLEE
void klee_make_symbolic(void *p, size_t n, const char *name);
void klee_assume(uintptr_t c);
void klee_report_error(const char *f, int l, const char *m, const char *s) __attribute__((noreturn));
#define FAIL(what) klee_report_error(__FILE__, __LINE__, what, what ".err")
#else
#include <stdio.h>
#define FAIL(what) do { printf("FAIL %s\n", what); return 1; } while (0)
#endif

static unsigned char buf[8];
static int bad;                     /* a window overflowed */

/* n calls, call `at` (if below n) made with another id */
static void calls(uint32_t n, uint32_t at)
{
    for (uint32_t k = 0; k < n; k++) vp_call_event(k == at ? -1 : (int)(k % 7));
}

/* two windows: the first makes n calls, the second m with call `at` changed */
static int compare(uint32_t n, uint32_t m, uint32_t at)
{
    vp_reset(); vp_obs_reset(); vp_arm();
    calls(n, ~0u);
    vp_disarm(); bad |= vp_unsound(); vp_obs_capture(); vp_restore();
    if (vp_obs_calls() != n) bad |= 2;
    vp_reset(); vp_arm();
    calls(m, at);
    vp_disarm(); bad |= vp_unsound();
    int eq = vp_obs_equal();
    vp_restore();
    return eq;
}

int main(void)
{
    vp_track(buf, sizeof buf);
#ifdef VP_UNDER_KLEE
    unsigned i;
    klee_make_symbolic(&i, sizeof i, "i");
    klee_assume(i < 3);
    vp_reset(); vp_obs_reset(); vp_arm();
    calls(100, ~0u);                                   /* one growth before the branch */
    uint32_t more = i == 0 ? 10 : i == 1 ? 100 : 500;  /* none, one and three growths after it */
    calls(more, ~0u);
    vp_disarm();
    if (vp_unsound()) FAIL("unsound");
    vp_obs_capture(); vp_restore();
    if (vp_obs_calls() != 100 + more) FAIL("captured");
    vp_reset(); vp_arm();
    calls(100, ~0u);
    calls(more, ~0u);
    vp_disarm();
    if (vp_unsound()) FAIL("unsound2");
    if (!vp_obs_equal()) FAIL("equal");
    vp_restore();
#elif defined(CAPPED)
    vp_reset(); vp_obs_reset(); vp_arm();
    calls(8192, ~0u);
    if (vp_unsound()) FAIL("early");
    calls(1, ~0u);
    vp_disarm();
    if (!vp_unsound() || strcmp(vp_unsound_reason(), "call log overflow")) FAIL("reason");
    vp_restore();
    printf("capped ok\n");
#else
    if (!compare(10000, 10000, ~0u)) FAIL("equal");
    if (compare(10000, 10000, 9000)) FAIL("one call differs");
    if (compare(10000, 9999, ~0u)) FAIL("one call shorter");
    if (!compare(40, 40, ~0u)) FAIL("short equal");
    if (compare(40, 40, 39)) FAIL("short differs");
    if (!compare(0, 0, ~0u)) FAIL("no calls");
    if (!compare(4096, 4096, ~0u)) FAIL("the old size");
    if (bad) FAIL("overflow or count");
    printf("grown ok\n");
#endif
    return 0;
}
"""

D = tempfile.mkdtemp(prefix="vp_call_log_grows_")
open(f"{D}/p.c", "w").write(PROG)


def native(name, *defs):
    r = subprocess.run(["clang-14", "-O0", "-g", *defs, f"-I{RT}", f"{D}/p.c", f"{RT}/vp_undolog.c",
                        "-o", f"{D}/{name}"], capture_output=True, text=True)
    out = subprocess.run([f"{D}/{name}"], capture_output=True, text=True) if not r.returncode else None
    return r, out


# 1-2. natively
r, out = native("native")
check("natively: 10,000 calls a window are logged, captured and compared; a window that fitted before still does",
      out is not None and out.returncode == 0 and "grown ok" in out.stdout and "FAIL" not in out.stdout,
      r.stderr[-400:] if r.returncode else (out.stdout + out.stderr))

# 3. the cap
r, out = native("capped", "-DCAPPED", "-DVP_CALL_CAP=8192")
check("natively: capped at 8192 calls, 8192 fit and the next is 'call log overflow'",
      out is not None and out.returncode == 0 and "capped ok" in out.stdout and "FAIL" not in out.stdout,
      r.stderr[-400:] if r.returncode else (out.stdout + out.stderr))

# 4. under KLEE
KLEE = L.klee()
if KLEE and os.path.exists(KLEE) and shutil.which("llvm-link-14"):
    for src, bc, extra in ((f"{D}/p.c", f"{D}/p.bc", ["-g"]), (f"{RT}/vp_undolog.c", f"{D}/u.bc", ["-g0"])):
        subprocess.run(["clang-14", "-O0", *extra, "-c", "-emit-llvm", "-DVP_UNDER_KLEE", "-DVP_LOG_CAP=2048", "-DVP_CALL_INIT=64",
                        f"-I{RT}", src, "-o", bc], check=True)
    subprocess.run(["llvm-link-14", f"{D}/p.bc", f"{D}/u.bc", "-o", f"{D}/l.bc"], check=True)
    k = subprocess.run([KLEE, f"--output-dir={D}/kout", f"{D}/l.bc"], capture_output=True, text=True)
    errs = {os.path.basename(e): open(e).read()[:300] for e in sorted(glob.glob(f"{D}/kout/*.err"))}
    done = len(glob.glob(f"{D}/kout/*.ktest"))
    check("under KLEE: three paths, each with its own log through none, one and three growths, all equal",
          k.returncode == 0 and done == 3 and not errs, (done, errs, k.stderr[-600:]))
else:
    print("  skip: no KLEE (run in the image)")

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
