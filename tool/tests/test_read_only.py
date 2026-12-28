#!/usr/bin/env python3
"""Read-only objects keep their PoC bytes: a constant takes the PoC's value even where it
decides the vulnerability (a string literal "" whose NUL the domain made symbolic would read as unterminated in
every version). The carver marks a
region read-only from /proc/self/maps; the carve keeps the flag; the domain plan does not take such an object as the
input. Needs a C compiler (clang-14 or cc). Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import capture                                                                 # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("(a) the carver's read-only test")
t = capture.CARVER
fn = t[t.index("static int vpc_read_only("):]
fn = fn[:fn.index("\n}\n") + 3].replace("%%", "%")
ext = "\n".join(x for x in t.splitlines() if re.match(r"extern \w+ \*?vpc_(open|read|close)\(", x))
prog = ext + "\nstatic const char vpc_hexd[] = \"\";\n" + fn + r"""
extern void *malloc(unsigned long);
extern int printf(const char *, ...);
const char *lit = "";
const int table[4] = {1, 2, 3, 4};
char buf[16];
int main(void) {
    char *h = malloc(16);
    printf("%d %d %d %d\n", vpc_read_only((unsigned long)lit), vpc_read_only((unsigned long)table),
           vpc_read_only((unsigned long)buf), vpc_read_only((unsigned long)h));
    return 0;
}
"""
d = tempfile.mkdtemp(prefix="vp_test_read_only_", dir=os.environ.get("TMPDIR"))
cc = shutil.which("clang-14") or shutil.which("cc")
open(os.path.join(d, "p.c"), "w").write(prog)
r = subprocess.run([cc, "-O0", "-w", os.path.join(d, "p.c"), "-o", os.path.join(d, "p")], capture_output=True, text=True)
out = subprocess.run([os.path.join(d, "p")], capture_output=True, text=True).stdout.split() if not r.returncode else []
check("the helper builds without a system header", not r.returncode, r.stderr[-400:])
check("a string literal is read-only", out[:1] == ["1"], out)
check("so is a const global", out[1:2] == ["1"], out)
check("a writable global is not", out[2:3] == ["0"], out)
check("nor is a heap block", out[3:4] == ["0"], out)
shutil.rmtree(d, ignore_errors=True)

print("(b) the carve keeps the flag")
text = ("VPC BEGIN\nVPC REGION 0 target 6085408 1 -1 0 1 unknown - 1\nVPC BYTES 0 0 00\n"
        "VPC REGION 1 arg 7000000 8 -1 0 8 unknown - 0\nVPC BYTES 1 0 0000000000000000\n"
        "VPC REGION 2 arg 7100000 8 -1 0 8 unknown -\nVPC BYTES 2 0 0000000000000000\nVPC END\n")
regions, _args = capture.parse_carve(text)
ro = {r["id"]: r.get("read_only") for r in (regions.values() if isinstance(regions, dict) else regions)}
check("a region the carver marked read-only is", ro.get(0) is True, ro)
check("one it marked writable is not", ro.get(1) is False, ro)
check("a line without the field (an older carver) is not", ro.get(2) is False, ro)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
