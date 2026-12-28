#!/usr/bin/env python3
"""The reported line a call of the string-to-number family reads past its string on (slice.crash_access).
A call such as strtol(str_val, &endp, 10) that reads past a 1-byte buffer is the access, as a load, a store
or a mem*/str* call is. Checked on a compiled
module: strtol, atoi and strchr each give (bulk:<name>, their string argument, no size), a memcpy keeps its length.
Needs clang-14 (the image). Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), SRC]
import slice as S                                                          # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_strto_", dir=os.environ.get("TMPDIR"))
C = """#include <stdlib.h>
#include <string.h>
long f(const char *s, char *dst, unsigned n)
{
    char *e;
    long v = strtol(s, &e, 10);
    v += atoi(s);
    if (strchr(s, 'x')) v++;
    memcpy(dst, s, n);
    return v;
}
"""
open(os.path.join(d, "m.c"), "w").write(C)
subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", os.path.join(d, "m.c"), "-o", os.path.join(d, "m.ll")], check=True)
ll = open(os.path.join(d, "m.ll")).read()
ssa = S.ssa_form(ll)
params, lines, _t = S._function(ssa, "f")
srcl = S._line_of(lines, {m.group(1): int(m.group(2)) for m in re.finditer(r"^(![0-9]+) = !DILocation\(line: (\d+)", ssa, re.M)})
for ln, name in ((6, "strtol"), (7, "atoi"), (8, "strchr")):
    got = S.crash_access(lines, srcl, ln, False)
    check(f"line {ln}: the {name} call reads its string, no size", got is not None and got[1] == "bulk:" + name
          and got[3] == "", got)
got = S.crash_access(lines, srcl, 9, True)
check("line 9: memcpy writes its destination with its length", got is not None and got[1].startswith("bulk:llvm.memcpy")
      and got[3] != "", got)
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
