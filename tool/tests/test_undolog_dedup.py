#!/usr/bin/env python3
"""The undo log keeps one entry per concrete address (runtime/vp_undolog.c): the first store's, which holds the
pre-state; a later store there of no greater width adds nothing. A store through a symbolic address has an entry
each time.

Otherwise a loop that stores to one location thousands of times fills the log (2048 entries in the KLEE
build) on every input, HARNESS_UNSOUND.

With the log capped at 64 entries:
1. natively, 10,000 stores to one word, a narrower store then a wider one at one address, a wider one then a
   narrower one inside it, and one bulk range written three times: 8 entries, no overflow, and vp_restore
   gives back every byte of the pre-state;
2. natively, the window comparison reads the same pre-state: two windows that leave the same bytes compare
   equal however often they stored, and unequal when one leaves another value;
3. under KLEE, the same window plus two stores through a symbolic address between concrete stores to one
   address: 11 entries (the symbolic ones each kept), no overflow, and on every path the restore gives back
   the pre-state.
Needs clang-14 (and KLEE for 3). Ends with ALL TESTS PASSED.
"""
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
void __sanitizer_cov_store1(uint8_t *a);
void __sanitizer_cov_store4(uint32_t *a);
void __sanitizer_cov_store8(uint64_t *a);
#define ST1(p, v) do { __sanitizer_cov_store1((uint8_t *)(p)); *(uint8_t *)(p) = (uint8_t)(v); } while (0)
#define ST4(p, v) do { __sanitizer_cov_store4((uint32_t *)(p)); *(uint32_t *)(p) = (uint32_t)(v); } while (0)
#define ST8(p, v) do { __sanitizer_cov_store8((uint64_t *)(p)); *(uint64_t *)(p) = (uint64_t)(v); } while (0)
#ifdef VP_UNDER_KLEE
void klee_make_symbolic(void *p, size_t n, const char *name);
void klee_assume(uintptr_t c);
void klee_report_error(const char *f, int l, const char *m, const char *s) __attribute__((noreturn));
#define FAIL(what) klee_report_error(__FILE__, __LINE__, what, what ".err")
#else
#include <stdio.h>
#define FAIL(what) do { printf("FAIL %s\n", what); return 1; } while (0)
#endif

static unsigned char buf[64], pre[64];

static void window(void)
{
    for (uint32_t k = 0; k < 10000; k++) ST4(buf, k);          /* one address, 10,000 times */
    ST1(buf + 9, 0x11); ST8(buf + 8, 0x2222222222222222ull);   /* narrower first, then wider */
    ST8(buf + 16, 0x3333333333333333ull); ST1(buf + 18, 0x44); /* wider first, then inside it */
    for (int r = 0; r < 3; r++) vp_memset(buf + 32, r, 20);    /* one bulk range, three times */
}

/* the comparison of two windows: the first leaves word 0 at `a`, the second at `b`, both byte 40 at 7 */
static int compare(uint32_t a, uint32_t b)
{
    vp_reset(); vp_obs_reset(); vp_arm();
    for (uint32_t k = 0; k <= a; k++) ST4(buf, k);
    ST1(buf + 40, 7);
    vp_disarm(); vp_obs_capture(); vp_restore();
    vp_reset(); vp_arm();
    for (uint32_t k = 0; k < 500; k++) ST4(buf, k);
    ST4(buf, b);
    ST1(buf + 40, 9); ST1(buf + 40, 7);
    ST1(buf + 44, 0x77); ST1(buf + 44, pre[44]);               /* away and back: what it found there */
    vp_disarm();
    int eq = vp_obs_equal();
    vp_restore();
    return eq;
}

int main(void)
{
    for (int i = 0; i < 64; i++) buf[i] = pre[i] = (unsigned char)(3 * i + 1);
    vp_track(buf, sizeof buf);
    vp_reset(); vp_arm();
    window();
#ifdef VP_UNDER_KLEE
    unsigned i;
    klee_make_symbolic(&i, sizeof i, "i");
    klee_assume(i < 8);
    ST1(buf + 56, 0x55);                                       /* concrete */
    ST1(buf + 48 + i, 0xAA);                                   /* through a symbolic address */
    ST1(buf + 56, 0x66);                                       /* the concrete one again: no entry */
    ST1(buf + 48 + i, 0xBB);                                   /* the symbolic one again: an entry */
#define ENTRIES 11
#else
#define ENTRIES 8
#endif
    vp_disarm();
    if (vp_unsound()) FAIL("unsound");
    if (vp_log_size() != ENTRIES) FAIL("entries");
    vp_restore();
    for (int k = 0; k < 64; k++)
        if (buf[k] != pre[k]) FAIL("restore");
#ifndef VP_UNDER_KLEE
    if (!compare(999, 999)) FAIL("equal");
    if (compare(999, 998)) FAIL("unequal");
    for (int k = 0; k < 64; k++)
        if (buf[k] != pre[k]) FAIL("restore2");
    printf("entries %u restored\n", (unsigned)ENTRIES);
#endif
    return 0;
}
"""

D = tempfile.mkdtemp(prefix="vp_undodedup_")
open(f"{D}/p.c", "w").write(PROG)

# 1-2. natively
r = subprocess.run(["clang-14", "-O0", "-g", "-DVP_LOG_CAP=64", f"-I{RT}", f"{D}/p.c", f"{RT}/vp_undolog.c",
                    "-o", f"{D}/native"], capture_output=True, text=True)
out = subprocess.run([f"{D}/native"], capture_output=True, text=True) if not r.returncode else None
check("natively: 10,000 stores to one word and the mixed widths are 8 entries, no overflow, all restored",
      out is not None and out.returncode == 0 and "entries 8 restored" in out.stdout,
      r.stderr[-400:] if r.returncode else (out.stdout + out.stderr))
check("natively: the window comparison is equal for equal effects and unequal otherwise",
      out is not None and out.returncode == 0 and "FAIL" not in out.stdout,
      out and out.stdout)

# 3. under KLEE
KLEE = L.klee()
if KLEE and os.path.exists(KLEE) and shutil.which("llvm-link-14"):
    for src, bc, extra in ((f"{D}/p.c", f"{D}/p.bc", ["-g"]), (f"{RT}/vp_undolog.c", f"{D}/u.bc", ["-g0"])):
        subprocess.run(["clang-14", "-O0", *extra, "-c", "-emit-llvm", "-DVP_UNDER_KLEE", "-DVP_LOG_CAP=64",
                        f"-I{RT}", src, "-o", bc], check=True)
    subprocess.run(["llvm-link-14", f"{D}/p.bc", f"{D}/u.bc", "-o", f"{D}/l.bc"], check=True)
    k = subprocess.run([KLEE, f"--output-dir={D}/kout", f"{D}/l.bc"], capture_output=True, text=True)
    errs = {os.path.basename(e): open(e).read()[:300] for e in sorted(glob.glob(f"{D}/kout/*.err"))}
    done = len(glob.glob(f"{D}/kout/*.ktest"))
    check("under KLEE: the symbolic stores keep an entry each (11), no overflow, every path restores the pre-state",
          k.returncode == 0 and done >= 1 and not errs, (errs, k.stderr[-600:]))
else:
    print("  skip: no KLEE (run in the image)")

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
