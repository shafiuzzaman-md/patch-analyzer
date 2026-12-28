#!/usr/bin/env python3
"""The program's file with a candidate's F (capture.splice_candidate) carries the macros the candidate's file
adds before F (a patch that adds a #define to a header of the program would otherwise leave an undefined
reference in the build of the candidate's program, CANDIDATE_NO_BUILD).

1. A macro the candidate's file adds before F and F uses is carried, after the program's last unconditional
   #include and before the #line directive; the result compiles and F's lines keep their numbers.
2. A macro that one uses comes too, in the file's order; one F does not use, one the program's file defines and one
   the target's vulnerable file defines are not carried.
3. A candidate that adds no macro splices unchanged.

Needs clang-14 for the compile (the image). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_spliced_candidate_macros_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import capture                                                          # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


PROG = """/* the program */
#include <string.h>
#include <stdio.h>
#define LIMIT 8

struct obj { int size; const char *name; };

int F(struct obj *o)
{
    if (!strncmp(o->name, "FontName", 8))
        return __LINE__;
    return LIMIT;
}

int main(void) { struct obj o = {8, "FontName"}; printf("%d\\n", F(&o)); return 0; }
"""
TOOLH = '#include "shim.h"\n#define VP_TOOL 1\n'
BASE = TOOLH + PROG
MACROS = ('#line 66 "src-vul/prog.h"\n'
          "#define name_len(s) \\\n    (sizeof(s) - 1)\n"
          "#define name_cmp(obj, s) ((obj)->size != name_len(s) || memcmp((obj)->name, s, name_len(s)))\n"
          "#define unused_one 3\n"
          "#define LIMIT 8\n"
          '#line 4 "src-vul/prog.c"\n')
CAND = TOOLH + PROG.replace("#define LIMIT 8\n", MACROS, 1).replace(
    '    if (!strncmp(o->name, "FontName", 8))', '    if (!name_cmp(o, "FontName") && VP_TOOL)')
line_of = PROG.splitlines().index("        return __LINE__;") + 1

out = capture.splice_candidate(PROG, CAND, "F", base=BASE)
check("1. the macro the candidate's file adds before F is carried", out is not None and "#define name_cmp(obj, s)" in out, out)
check("   after the last unconditional include, before the #line directive", out is not None
      and "#include <stdio.h>\n#define name_len(s) \\\n    (sizeof(s) - 1)\n#define name_cmp(obj, s)" in out
      and "memcmp((obj)->name, s, name_len(s)))\n#line 4\n" in out, out)
check("2. the macro it uses comes too, before it", out is not None and out.find("#define name_len") < out.find("#define name_cmp"))
check("   not one F does not use, one the program defines, or one the vulnerable file defines", out is not None
      and "unused_one" not in out and out.count("#define LIMIT 8") == 1 and "#define VP_TOOL" not in out, out)
check("   without the target's files nothing is carried", "#define name_cmp" not in capture.splice_candidate(PROG, CAND, "F"))
if shutil.which("clang-14") and out:
    c = os.path.join(TMP, "spliced.c")
    open(c, "w").write(out.replace("&& VP_TOOL", ""))
    r = subprocess.run(["clang-14", "-o", os.path.join(TMP, "spliced"), c], capture_output=True, text=True)
    check("   the spliced file compiles", r.returncode == 0, r.stderr[-600:])
    if r.returncode == 0:
        got = subprocess.run([os.path.join(TMP, "spliced")], capture_output=True, text=True).stdout.split()
        check("   F's lines keep their numbers (__LINE__ in F)", got[:1] == [str(line_of)], (got, line_of))
else:
    print("  (clang-14 absent: the compile checks skipped)")

same = PROG.replace("    return LIMIT;", "    return LIMIT + 0;")
o3 = capture.splice_candidate(PROG, TOOLH + same, "F", base=BASE)
check("3. a candidate that adds no macro splices as before", o3 == same, o3)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
