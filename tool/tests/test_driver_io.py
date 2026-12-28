#!/usr/bin/env python3
"""The native replay drivers read their inputs and write their answers through raw system calls, not through
C library names a module's closure may define as stand-ins.

A closure.h may define fopen, fclose and fgets as stand-ins; the module includes it and the native replay
links the driver with it, so a driver's own `fgets(line, sizeof line, stdin)` would run the closure's fgets,
read nothing and answer nothing.
Checked here: the four generated drivers and from_task's crashing-input driver hold no fgets, fdopen, freopen,
fputs, fopen, strtok or FILE answers; the real sink driver built with a closure that defines fgets, fopen and fclose
answers every input; vp_io_gets keeps fgets's line semantics and the program's standard output stays out of the
answers; the names the drivers still call are refused when the module defines them. Needs clang-14 for the two
builds (skipped without it). Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import replaygen                                                        # noqa: E402
import from_task                                                        # noqa: E402
RT = os.path.join(SRC, "runtime")

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:600]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


T = types.SimpleNamespace(headers=[], ret="int", function="f", decl_params="unsigned char *p", call_args="p",
                          params=[("unsigned char *", "p")], replay_call="f_vul(VPBUF)")
LIBC_IO = ("fgets(", "fdopen(", "freopen(", "fputs(", "fputc(", "fopen(", "fclose(", "strtok(", "FILE *vp_out",
           "fprintf(vp_out", "fprintf(vp_aout", "fflush(vp_out")

print("[the drivers' text: the input, the answers and the descriptors without C library names]")
io = getattr(replaygen, "DRIVER_IO", "")
check("replaygen carries the drivers' own I/O", "vp_io_gets" in io and "vp_io_open" in io and "syscall" in io)
drivers = {"replay": replaygen.generate(T), "sink": replaygen.generate_sink(T),
           "sink (untyped)": replaygen.generate_sink(T, untyped=True), "admission": replaygen.generate_admit(T),
           "crashing input": from_task.DRIVER.format(decl="int f(unsigned char *p);", call="f(buf);",
                                                     vp_io=io) if "{vp_io}" in from_task.DRIVER else from_task.DRIVER}
for nm, txt in drivers.items():
    held = [w for w in LIBC_IO if w in txt]
    check(f"the {nm} driver reads with vp_io_gets and holds none of {len(LIBC_IO)} C library I/O names",
          "vp_io_gets(line, sizeof line)" in txt and not held and txt.count("vp_io_sys(") >= 8, held)
check("from_task's driver takes the I/O in", "{vp_io}" in from_task.DRIVER)

print("\n[the names the drivers still call are refused when the module defines them]")
clash = getattr(replaygen, "driver_clash", lambda d: None)
check("getenv defined by the module is a clash, fgets and strlen are not (the driver no longer calls them)",
      clash({"getenv", "fgets", "strlen", "f_vul"}) == ["getenv"])
check("nothing defined, nothing refused", clash({"f_vul", "fopen"}) == [])
msg = getattr(replaygen, "clash_message", lambda n: "")(["getenv"])
check("the refusal names the definition and says what to do", "getenv" in msg and "driver" in msg and "name of its own" in msg)

if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
    sys.exit(1 if fails else 0)

# The module includes a closure whose stand-ins carry the C library's names
HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
void *vp_sink_object(void);
int f(unsigned char *p);
static unsigned char *obj;
void vp_harness_setup(void) { obj = vp_sink_object(); }
int vp_harness_call(void) { return f(obj); }
int f_vul(unsigned char *p) { printf("F sees %02x\n", p[0]); return p[0]; }
/* closure.h: the stand-ins arvo64315's closure defines, under the C library's own names */
static char vp_fake_file;
FILE *fopen(const char *path, const char *mode) { (void)path; (void)mode; return (FILE *)&vp_fake_file; }
int fclose(FILE *fp) { (void)fp; return 0; }
char *fgets(char *s, int size, FILE *fp) { (void)s; (void)size; (void)fp; return (char *)0; }
"""
d = tempfile.mkdtemp(prefix="vp_driver_io_")
print("\n[the real sink driver, linked with a closure that defines fgets, fopen and fclose]")
open(f"{d}/replay.c", "w").write(drivers["sink"])
open(f"{d}/h.c", "w").write(HARNESS)
b = subprocess.run(["clang-14", "-w", "-O0", "-g", "-no-pie", "-DVP_SINK_OBJECT=1", "-DVP_N=1", "-DVP_S=32",
                    "-DVP_RZ=8", f"-I{RT}", f"-I{L.CONTRACT_SYNTHESIS}", f"{d}/replay.c", f"{d}/h.c",
                    f"{RT}/vp_probes.c", f"{RT}/vp_undolog.c", "-o", f"{d}/r"], capture_output=True, text=True)
check("the sink driver builds with the closure's stand-ins", b.returncode == 0, b.stderr[-600:])
if b.returncode == 0:
    nm = subprocess.run(["nm", f"{d}/r"], capture_output=True, text=True).stdout
    check("the binary defines fgets itself (the closure's), as a task's replay did",
          any(ln.split()[-1] == "fgets" and ln.split()[-2] in "Tt" for ln in nm.splitlines() if len(ln.split()) == 3))
    r = subprocess.run([f"{d}/r"], input="01\n02\n03\n", capture_output=True, text=True, timeout=120)
    recs = [ln.split() for ln in r.stdout.splitlines() if ln.strip()]
    check("the driver answers every input and exits cleanly (earlier: no answer, exit 0)",
          r.returncode == 0 and len(recs) == 3, f"rc={r.returncode} out={r.stdout[-300:]!r} err={r.stderr[-300:]!r}")
    check("the answers are records: no check fired, no fault, no exclusion",
          len(recs) == 3 and all(x[0] == "0" and x[1] == "0" and x[5] == "0" for x in recs), recs)
    check("what the program prints on standard output is not among the answers", "F sees" not in r.stdout, r.stdout[:200])
    r2 = subprocess.run([f"{d}/r"], input="01\n\nzz\n02\n", capture_output=True, text=True, timeout=120)
    lines = [ln.strip() for ln in r2.stdout.splitlines() if ln.strip()]
    check("an empty line and a line that is not hex are skipped in place",
          len(lines) == 4 and lines[1] == "skip" and lines[2] == "skip" and lines[0] != "skip" and lines[3] != "skip", lines)

print("\n[vp_io_gets keeps fgets's line semantics]")
PROG = io + r"""
#include <stdio.h>
/* the closure's fgets again: the driver's reading must not go through it */
char *fgets(char *s, int size, FILE *fp) { (void)s; (void)size; (void)fp; return (char *)0; }
int main(void)
{
    char line[8];
    if (!vp_io_open()) return 99;
    printf("noise on standard output\n");
    while (vp_io_gets(line, sizeof line)) {
        unsigned long n = vp_io_len(line);
        vp_io_u(n); vp_io_c(n && line[n - 1] == '\n' ? 'n' : '-'); vp_io_c('\n'); vp_io_flush();
    }
    vp_io_d(-42); vp_io_c(' '); vp_io_x(0xbeef); vp_io_c(' '); vp_io_x2(7); vp_io_c('\n'); vp_io_flush();
    return 0;
}
"""
open(f"{d}/io.c", "w").write(PROG)
b = subprocess.run(["clang-14", "-w", "-O0", f"{d}/io.c", "-o", f"{d}/io"], capture_output=True, text=True)
check("the I/O helpers build on their own", b.returncode == 0, b.stderr[-400:])
if b.returncode == 0:
    r = subprocess.run([f"{d}/io"], input="abcdefghijkl\nxy\n\nlast", capture_output=True, text=True, timeout=30)
    got = r.stdout.splitlines()
    check("a long line is read in pieces of cap - 1, as fgets reads it; a short line keeps its newline; the last line "
          "needs none", got[:5] == ["7-", "6n", "3n", "1n", "4-"], got)
    check("negative decimal, hex and two-digit hex", got[-1] == "-42 beef 07", got)
    check("the program's own standard output is gone", "noise" not in r.stdout, r.stdout)
shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
