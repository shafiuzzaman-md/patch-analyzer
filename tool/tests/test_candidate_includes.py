#!/usr/bin/env python3
"""The program's file with a candidate's F (capture.splice_candidate) gets the #include lines that F needs and the
program's file lacks, and a candidate whose program does not build is not given an impact extension.

For example, a candidate uses INFINITY; its #include <math.h> is not in the candidate's file (F only),
and the target's closure.h supplies it for the tool's own builds, which include closure.h. The image's build of the
candidate's program splices F's body into the program's file, which includes <float.h> but not <math.h>, and
closure.h is not part of that build.

1. A candidate F that uses INFINITY, closure.h including <math.h>: the splice carries <math.h> (not the tool's
   shim.h), placed after the program's last unconditional #include, with a #line directive, so the result compiles
   and every line of F keeps its number. Without the target's files nothing is carried.
2. An include the candidate's file adds to vul.c is carried; one the program has is not added again; a candidate
   whose F names nothing new splices unchanged (the closure's headers are not carried).
3. verify.candidate_no_build: the PoC build's no-build is found; none where it built, or where the vulnerable
   program's own run did not build either.

Needs clang-14 for part 1's compile (the image). Ends with ALL TESTS PASSED.
"""
import json, os, shutil, subprocess, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_cinc_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import capture                                                          # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


PROG = """/* the program */
#include <float.h>
#ifdef USE_EXTRA
#include <errno.h>
#endif
#include <stdlib.h>
#include <stdio.h>

static int other(void) { return 1; }

double F(double x)
{
    if (x > 1e300)
        return DBL_MAX;
    return x + __LINE__;
}

int main(void) { printf("%d %d\\n", (int)F(0.0), (int)F(1e301) == 0); return other() - 1; }
"""
CAND = PROG.replace("        return DBL_MAX;", "        return INFINITY;")
line_of = PROG.splitlines().index("    return x + __LINE__;") + 1

# the tool's copies: vul.c and the candidate's file carry the tool's own header; closure.h the standard ones
TOOLH = '#include "shim.h"\n'
CLOSURE = "/* closure.h */\n#include <math.h>\n#include <stdlib.h>\n"
BASE = TOOLH + PROG + "\n" + CLOSURE
out = capture.splice_candidate(PROG, TOOLH + CAND, "F", base=BASE)
check("1. the splice carries closure.h's <math.h> for F's INFINITY", out is not None and "#include <math.h>" in out, out)
check("   not the tool's own header, nor a header the program has", out is not None and "shim.h" not in out
      and out.count("#include <stdlib.h>") == 1, out)
check("   without the target's files nothing is carried", "#include <math.h>" not in capture.splice_candidate(PROG, CAND, "F"))
check("   placed after the last unconditional include, then #line", out is not None
      and "#include <stdio.h>\n#include <math.h>\n#line 8\n" in out, out)
if shutil.which("clang-14") and out:
    c = os.path.join(TMP, "spliced.c")
    open(c, "w").write(out)
    r = subprocess.run(["clang-14", "-o", os.path.join(TMP, "spliced"), c], capture_output=True, text=True)
    check("   the spliced file compiles (INFINITY declared)", r.returncode == 0, r.stderr[-600:])
    if r.returncode == 0:
        got = subprocess.run([os.path.join(TMP, "spliced")], capture_output=True, text=True).stdout.split()
        check("   F's lines keep their numbers (__LINE__ in F)", got[:1] == [str(line_of)], (got, line_of))
    r0 = subprocess.run(["clang-14", "-fsyntax-only", "-x", "c", "-"], input=capture.splice_candidate(PROG, CAND, "F"),
                        capture_output=True, text=True)
    check("   (the splice as before does not build: the error)",
          r0.returncode != 0 and "INFINITY" in r0.stderr, r0.stderr[-300:])
else:
    print("  (clang-14 absent: the compile checks skipped)")

ADDS = CAND.replace("#include <stdio.h>\n", "#include <stdio.h>\n#include <errno.h>\n#include <wctype.h>\n")
o1 = capture.splice_candidate(PROG, TOOLH + ADDS, "F", base=TOOLH + PROG)
check("2. an include the candidate's file adds to vul.c is carried, one the program has (in a conditional) is not",
      o1 is not None and "#include <wctype.h>" in o1 and o1.count("#include <errno.h>") == 1, o1)
same = PROG.replace("        return DBL_MAX;", "        return DBL_MAX + 0;")
o3 = capture.splice_candidate(PROG, TOOLH + same, "F", base=BASE)
check("   F names nothing new: the splice as before, closure.h's headers not carried",
      o3 == PROG.replace("return DBL_MAX;", "return DBL_MAX + 0;"), o3)

import verify                                                           # noqa: E402
d = os.path.join(TMP, "t")
os.makedirs(os.path.join(d, "own__vul_again"))
t = types.SimpleNamespace(directory=d)
json.dump({"status": "no-build", "reason": "/src/mruby/src/string.c:2553:16: error: use of undeclared identifier "
                                          "'INFINITY'"}, open(os.path.join(d, "patched_poc_patched.json"), "w"))
json.dump({"status": "ok"}, open(os.path.join(d, "patched_poc_gpt.json"), "w"))
check("3. the PoC build's no-build is found", "INFINITY" in verify.candidate_no_build(t, "patched"))
check("   a candidate whose PoC built: none", verify.candidate_no_build(t, "gpt") == "")
check("   no record at all: none", verify.candidate_no_build(t, "gemini") == "")
json.dump({"status": "no-build", "reason": "x"}, open(os.path.join(d, "own__vul_again", "own_capture.json"), "w"))
check("   the vulnerable program's own run did not build either: none (not the candidate's)",
      verify.candidate_no_build(t, "patched") == "")

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
