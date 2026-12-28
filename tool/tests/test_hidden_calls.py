#!/usr/bin/env python3
"""A callee some of whose calls a macro of the program hides
is recorded through a function-like macro of its name, put in by
an #include on a blank line before F (its #undef on one after), so every call F makes, spelled or
expanded, is in the recording in order and no line moves. Without the blank line the callee is
dropped and the replay hands F a stub's zero."""
import os, re, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "contract_synthesis"))
import capture                                                                    # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

SRC = """int get(int x);
#define ADD(x, v) do { (x) += get(v); } while (0)

int M(int t) {
    int a = get(t);
    ADD(a, t * 60);
    return a + get(t + 1);
}

int other(int t) { return get(t); }
"""
STUBS = r"""
#include <stdio.h>
#include <string.h>
static int vp_carve_begin(void) { return 0; }
static void vp_carve_finish(void) { }
static void vpc_leave(int *p) { (void)p; }   /* the live-entry variable's cleanup (F5) */
static void vpc_arg_ptr(int i, const char *n, unsigned long v) { (void)i; (void)n; (void)v; }
static void vpc_arg_int(int i, const char *n, long long v) { (void)i; (void)n; (void)v; }
static void vpc_arg_opaque(int i, const char *n) { (void)i; (void)n; }
static void vpc_arg_float(int i, const char *n, double v) { (void)i; (void)n; (void)v; }
static void vpc_arg_scalar(int i, const char *n, const void *p, unsigned long s, int k) { (void)i; (void)n; (void)p; (void)s; (void)k; }
static void vpc_arg_global(const char *n, unsigned long v) { (void)n; (void)v; }
static void vpc_rule(int a, const char *b, unsigned long c, const struct vpc_hop *d, int e,
                     unsigned long f, unsigned long g, int h, const char *i) { }
static void vpc_rr_pre(int k, const void *p, unsigned long n) { (void)k; (void)p; (void)n; }
static void vpc_rr_post(int i, int k, const void *p, unsigned long n) { (void)i; (void)k; (void)p; (void)n; }
static void vpc_rr_sret(int i, const void *p, unsigned long n) { (void)i; (void)p; (void)n; }
static void vpc_rr_snap(void) { }
static void vpc_rr_diff(int i, unsigned m) { (void)i; (void)m; }
static void vpc_rr(int id, int line, const void *r, unsigned long n) {
    int v = 0; if (r && n >= sizeof v) memcpy(&v, r, sizeof v);
    printf("RR %d %d %d\n", id, line, v);
}
int get(int x) { return x * 10; }
int main(void) { int s = M(2); s += other(1); printf("S %d\n", s); return 0; }
"""

with tempfile.TemporaryDirectory(prefix="vp_hid_") as d:
    src = os.path.join(d, "m.c")
    open(src, "w").write(SRC)
    ll = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", src, "-o", "-"],
                        capture_output=True, text=True).stdout
    sites = capture.call_sites(ll, "M")
    check("the IR names three calls of get, the source spells two", sites["get"]["calls"] == 3,
          str(sites))
    probed, a, b = capture.instrument(SRC, "M", [("int", "t")], [], calls=sites)
    body = probed.split(capture.PROBE_MARK)[0]
    bl = body.split("\n")
    check("no line moves: the includes stand on the blank lines",
          "ADD(a, t * 60);" in bl[5] and bl[2] == '#include "vpc_rr_M.h"'
          and bl[8] == '#include "vpc_rr_M_end.h"' and bl[9] == SRC.split("\n")[9], body)
    check("the hidden callee is recorded", "get" in capture.instrument.ids,
          str(capture.instrument.ids))
    hdrs = capture.instrument.headers
    check("a header defines the macro, another undefines it",
          any("#define get(...)" in t for t in hdrs.values())
          and any("#undef get" in t for t in hdrs.values()), str(hdrs))
    for hn, ht in hdrs.items():
        open(os.path.join(d, hn), "w").write(ht)
    open(os.path.join(d, "p.c"), "w").write(body + STUBS)
    r = subprocess.run(["clang-14", "-O0", "-w", os.path.join(d, "p.c"), "-o", os.path.join(d, "p")],
                       capture_output=True, text=True)
    check("the probed file builds", r.returncode == 0, r.stderr[:600])
    out = subprocess.run([os.path.join(d, "p")], capture_output=True, text=True).stdout if r.returncode == 0 else ""
    recs = [tuple(map(int, m.groups())) for m in re.finditer(r"^RR (\d+) (\d+) (-?\d+)$", out, re.M)]
    gid = capture.instrument.ids.get("get")
    check("F's three calls are recorded in order with their lines and values, the macro's included",
          recs == [(gid, 5, 20), (gid, 6, 1200), (gid, 7, 30)], str(recs) + out)
    check("the run computes what the program does", "S 1260" in out, out)
    check("declean gives the source back", capture.declean(probed) .split("\n")[2] == "", "")
    # no blank line before F: the callee is dropped
    tight = SRC.replace("\n\nint M", "\nint M")
    capture.instrument(tight, "M", [("int", "t")], [], calls=sites)
    check("with no blank line before F the hidden callee is dropped", "get" not in capture.instrument.ids
          and not capture.instrument.headers, str(capture.instrument.ids))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
