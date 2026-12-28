#!/usr/bin/env python3
"""The entry of F the capture carves is the one live at the fault (a recursive F can fault in
its outer frame after its inner calls returned, where the last entry is an inner frame).

The probe (capture.instrument) prints VPCK n on each entry and VPCX n p when entry n returns (p
live after it); capture.live_entry takes the frame live at the sanitizer's summary. A
non-recursive F keeps the last entry; declean removes the probe again.

clang (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture                                                   # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


STUBS = r"""
int __asan_address_is_poisoned(void const volatile *p) { return 1; }
int __sanitizer_get_ownership(const void *p) { return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { return 0; }
"""
REC = """#include <stdio.h>
void f(int d)
{
  if (d > 0) { f(d - 1); f(d - 1); }
  if (d == 2) fprintf(stderr, "SUMMARY: AddressSanitizer: the outer frame\\n");
}
int main(void) { f(2); return 0; }
"""
FLAT = """#include <stdio.h>
void f(int d)
{
  if (d == 3) fprintf(stderr, "SUMMARY: AddressSanitizer: the third call\\n");
}
int main(void) { f(1); f(2); f(3); return 0; }
"""


def run(src, raw=False):
    probed = capture.instrument(src, "f", [("int", "d")], [], rules=[])[0]
    d = tempfile.mkdtemp(prefix="vp_live_")
    c = os.path.join(d, "p.c")
    open(c, "w").write(probed + STUBS)
    r = subprocess.run([_CC, "-O0", "-w", c, "-o", c[:-2]], capture_output=True, text=True)
    if r.returncode:
        return None, probed, r.stderr[:600]
    if raw:   # bytes as written, as the host greps the log: a bare carriage return ends no line
        return subprocess.run([c[:-2]], capture_output=True).stderr.decode("latin-1"), probed, ""
    return subprocess.run([c[:-2]], capture_output=True, text=True).stderr, probed, ""


_CC = shutil.which("clang-14") or shutil.which("clang")
if not _CC:
    print("    (skipped: no clang)")
else:
    out, probed, err = run(REC)
    check("the recursive probe builds", out is not None, err)
    if out is not None:
        check("the entries and returns are printed", "VPCX" in out and out.count("VPCK") == 7, out[:300])
        check("the frame live at the fault is the outer entry (1), not the last (7)",
              capture.live_entry(out) == 1, out[:400])
        check("declean restores the recursive source", capture.declean(probed).rstrip() == REC.rstrip())
    out, probed, err = run(FLAT)
    check("the non-recursive probe builds", out is not None, err)
    if out is not None:
        check("a non-recursive F keeps the last entry (3)", capture.live_entry(out) == 3, out[:300])
    check("no entry: 0", capture.live_entry("SUMMARY: AddressSanitizer: x\n") == 0)

    # carriage-return progress without a newline must not hide the entry markers that follow it
    GLUE = """#include <stdio.h>
#include <unistd.h>
void f(int d)
{
  if (d == 3) { fprintf(stderr, "SUMMARY: AddressSanitizer: the third call\\n"); fflush(stderr); }
}
int main(void) {
  static const char pr[] = "scanning  50 \\r";
  f(1);
  write(2, pr, sizeof pr - 1);
  f(2);
  write(2, pr, sizeof pr - 1);
  f(3);
  return 0;
}
"""
    out, probed, err = run(GLUE, raw=True)
    check("the carriage-return-progress probe builds", out is not None, err)
    if out is not None:
        kept = "\n".join(ln for ln in out.split("\n")
                         if ln.startswith("VPCK ") or ln.startswith("VPCX ")
                         or "SUMMARY: AddressSanitizer" in ln)
        check("every entry marker survives a line-anchored read after a bare carriage return",
              kept.count("VPCK ") == 3, out[:400])
        check("the faulting entry is the third, not the first glued away",
              capture.live_entry(kept) == 3, kept[:300])

    # the fallback: where the live-entry variable does not build, the probe is built without
    # it and the last entry is carved; the build error names it
    p0 = capture.instrument(REC, "f", [("int", "d")], [], rules=[], live=False)[0]
    check("without the live-entry variable the probe has none", capture.LIVE_DECL not in p0 and capture.LIVE_DECL in probed)
    d = tempfile.mkdtemp(prefix="vp_live_")
    c = os.path.join(d, "p.c")
    open(c, "w").write(p0 + STUBS)
    r = subprocess.run([_CC, "-O0", "-w", c, "-o", c[:-2]], capture_output=True, text=True)
    out0 = subprocess.run([c[:-2]], capture_output=True, text=True).stderr if not r.returncode else ""
    check("and then no VPCX: the last entry (7) is carved", r.returncode == 0 and "VPCX" not in out0
          and capture.live_entry(out0) == 7, r.stderr[:300] + out0[:200])
    bad = p0.replace("vp_carve_finish(); } ", "vp_carve_finish(); } " + capture.LIVE_DECL.replace("vpc_leave", "vpc_leave_missing"), 1)
    open(c, "w").write(bad + STUBS)
    r = subprocess.run([_CC, "-O0", "-w", c, "-o", c[:-2]], capture_output=True, text=True)
    check("a build that fails on the variable is recognised (capture.live_unbuilt)",
          r.returncode != 0 and capture.live_unbuilt(r.stderr), r.stderr[:300])
    check("an unrelated build error is not", not capture.live_unbuilt("x.c:3:1: error: unknown type name 'foo'"))

print()
if fails:
    print("%d CHECK(S) FAILED" % len(fails))
    for f in fails:
        print("  " + f)
    sys.exit(1)
print("ALL TESTS PASSED")
