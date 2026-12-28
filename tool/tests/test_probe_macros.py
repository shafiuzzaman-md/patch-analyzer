#!/usr/bin/env python3
"""The capture probe (capture.carver_c, appended after the program's last line) reads no system header, so a
program macro cannot rewrite one (binutils' i386-dis.c defines cs, fs and gs, the field names of
signal.h's struct sigcontext). A toy with those
macros builds with the carver under ASan; so does one that includes signal.h and setjmp.h itself (the probe's
asm-labelled declarations sit beside glibc's); and the probe's guard still catches a fault (sigsetjmp, siglongjmp,
signal through the same glibc symbols). Image only (clang). Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import capture                                                            # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


cc = next((c for c in ("clang-14", "clang") if shutil.which(c)), None)
if cc is None:
    print("SKIPPED: no clang (run it in the image)")
    sys.exit(0)
tmp = tempfile.mkdtemp(prefix="vp_test_probe_macros_", dir=os.environ.get("TMPDIR"))
carver = capture.carver_c()
# the splice puts the helpers' declarations on F's header line (capture: HELPERS_DECL, RR_DECL)
HDR = capture.HELPERS_DECL + capture.RR_DECL


def spliced(text):
    return text.replace("int F(", HDR + "int F(", 1)
check("the probe text includes no system header", not re.search(r"^\s*#\s*include\b", carver, re.M),
      re.findall(r"^\s*#\s*include.*$", carver, re.M))

TOY_MACROS = """/* i386-dis.c's segment-register macros */
#include <stdio.h>
#include <string.h>
static int seg_prefix[6];
#define es seg_prefix[0]
#define cs seg_prefix[1]
#define ss seg_prefix[2]
#define ds seg_prefix[3]
#define fs seg_prefix[4]
#define gs seg_prefix[5]
int F(const unsigned char *p, int n) { return n > 0 ? p[0] + cs + fs + gs : es + ss + ds; }
"""
TOY_SIGNAL = """#define _GNU_SOURCE
#include <signal.h>
#include <setjmp.h>
#include <stdio.h>
static sigjmp_buf own_jb;
int F(const unsigned char *p, int n) { if (sigsetjmp(own_jb, 1)) return -1; signal(SIGINT, SIG_IGN); return n ? p[0] : 0; }
"""


def build(name, text, extra=""):
    c = os.path.join(tmp, name + ".c")
    open(c, "w").write(spliced(text) + carver + extra)
    r = subprocess.run([cc, "-fsanitize=address", "-g", "-O0", "-w", "-c", c, "-o", c[:-2] + ".o"],
                       capture_output=True, text=True)
    return r.returncode, (r.stderr or "")[-1500:]


rc, err = build("toy_macros", TOY_MACROS)
check("a program defining cs, fs, gs (and es, ss, ds) builds with the carver appended", rc == 0, err)
rc, err = build("toy_signal", TOY_SIGNAL)
check("a program that includes signal.h and setjmp.h itself builds with the carver appended", rc == 0, err)

# the guard: the probe's own declarations catch a fault and come back, under ASan, linked and run
m = re.search(r"typedef struct \{ long vpc_w\[64\]; \} vpc_sigjmp_buf\[1\];.*?static vpc_sighandler vpc_old_bus;",
              carver, re.S)
check("the guard's declarations are in the probe", m is not None)
if m:
    prog = (TOY_MACROS + m.group(0) + """
int main(void) {
    vpc_old_segv = vpc_signal(VPC_SIGSEGV, vpc_segv);
    vpc_old_bus = vpc_signal(VPC_SIGBUS, vpc_segv);
    int caught = 0;
    vpc_armed = 1;
    if (vpc_sigsetjmp(vpc_jb, 1) == 0) { volatile char *bad = (volatile char *)16; (void)*bad; }
    else caught = 1;
    vpc_armed = 0;
    vpc_signal(VPC_SIGSEGV, vpc_old_segv);
    vpc_signal(VPC_SIGBUS, vpc_old_bus);
    printf("caught=%d\\n", caught);
    return caught ? 0 : 3;
}
""")
    c = os.path.join(tmp, "guard.c")
    open(c, "w").write(prog)
    r = subprocess.run([cc, "-fsanitize=address", "-g", "-O0", "-w", c, "-o", c[:-2]], capture_output=True, text=True)
    check("the guard program links", r.returncode == 0, r.stderr[-1200:])
    if r.returncode == 0:
        env = dict(os.environ, ASAN_OPTIONS="allow_user_segv_handler=1:handle_segv=1")
        r = subprocess.run([c[:-2]], capture_output=True, text=True, env=env, timeout=60)
        check("a fault under the armed guard is caught and the run goes on (exit 0, caught=1)",
              r.returncode == 0 and "caught=1" in r.stdout, (r.returncode, r.stdout, r.stderr[-800:]))
# (a) the probe's own sigjmp_buf against glibc's, from a translation unit that includes the headers
if m:
    glibc_tu = os.path.join(tmp, "glibc_tu.c")
    open(glibc_tu, "w").write("#include <setjmp.h>\n#include <signal.h>\n"
                              "unsigned long g_size(void) { return sizeof(sigjmp_buf); }\n"
                              "unsigned long g_align(void) { return _Alignof(sigjmp_buf); }\n"
                              "int g_segv(void) { return SIGSEGV; }\nint g_bus(void) { return SIGBUS; }\n")
    probe_tu = os.path.join(tmp, "probe_tu.c")
    open(probe_tu, "w").write(m.group(0) + "\nint printf(const char *, ...);\n"
        "unsigned long g_size(void); unsigned long g_align(void); int g_segv(void); int g_bus(void);\n"
        "int main(void) { printf(\"%lu %lu %lu %lu %d %d %d %d\\n\", (unsigned long)sizeof(vpc_sigjmp_buf),"
        " g_size(), (unsigned long)_Alignof(vpc_sigjmp_buf), g_align(), VPC_SIGSEGV, g_segv(), VPC_SIGBUS, g_bus());"
        " return 0; }\n")
    exe = os.path.join(tmp, "layout")
    r = subprocess.run([cc, "-w", glibc_tu, probe_tu, "-o", exe], capture_output=True, text=True)
    out = subprocess.run([exe], capture_output=True, text=True).stdout.split() if r.returncode == 0 else []
    ok = len(out) == 8
    if ok:
        ps, gs, pa, ga, ps1, gs1, pb, gb = map(int, out)
    check("the probe's sigjmp_buf is at least glibc's in size and alignment, SIGSEGV and SIGBUS match",
          ok and ps >= gs and pa >= ga and ps1 == gs1 and pb == gb, (r.stderr[-600:], out))

# (b) the guard really fires: once under plain clang (the guard's own code), once under ASan through the
# probe's pointer check (vpc_addressable) on an unmapped page of the application range
if m:
    plain = os.path.join(tmp, "guard_plain")
    rp = subprocess.run([cc, "-g", "-O0", "-w", os.path.join(tmp, "guard.c"), "-o", plain], capture_output=True, text=True)
    run = subprocess.run([plain], capture_output=True, text=True, timeout=60) if rp.returncode == 0 else None
    check("without ASan a fault under the guard is caught too (sigsetjmp/siglongjmp ran)",
          run is not None and run.returncode == 0 and "caught=1" in run.stdout,
          (rp.stderr[-600:], run and (run.returncode, run.stdout, run.stderr[-400:])))
    scan = os.path.join(tmp, "scan.c")
    open(scan, "w").write(spliced(TOY_MACROS) + carver + """
int printf(const char *, ...);
int main(void) {
    static char live[64];
    vpc_old_segv = vpc_signal(VPC_SIGSEGV, vpc_segv);
    vpc_old_bus = vpc_signal(VPC_SIGBUS, vpc_segv);
    int bad = vpc_addressable(0x600000001000UL);       /* in the app range, never mapped: the read faults */
    int good = vpc_addressable((unsigned long)live);
    vpc_signal(VPC_SIGSEGV, vpc_old_segv);
    vpc_signal(VPC_SIGBUS, vpc_old_bus);
    printf("bad=%d good=%d\\n", bad, good);
    return (bad == 0 && good == 1) ? 0 : 4;
}
""")
    rs = subprocess.run([cc, "-fsanitize=address", "-g", "-O0", "-w", scan, "-o", scan[:-2]], capture_output=True, text=True)
    run = subprocess.run([scan[:-2]], capture_output=True, text=True, timeout=60,
                         env=dict(os.environ, ASAN_OPTIONS="allow_user_segv_handler=1:handle_segv=1")) \
        if rs.returncode == 0 else None
    check("under ASan the probe's pointer check faults on an unmapped page, recovers, rejects it, accepts live memory",
          run is not None and run.returncode == 0 and "bad=0 good=1" in run.stdout,
          (rs.stderr[-900:], run and (run.returncode, run.stdout, run.stderr[-600:])))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
