#!/usr/bin/env python3
"""A candidate whose patch adds a helper outside F (a function of its own that the program does not
define): the candidate's own PoC build
(capture.splice_candidate, shared by patched_poc and the own capture) carries the helper, so the program
links, and no line of F moves (the prototype shares F's first line, the definition goes to the end).
The boundary's appended definitions are not the candidate's and stay out. Host clang. ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import boundary, capture                                                # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:800]}")


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)
PROG = """#include <string.h>
struct obj { const char *name; int len; };
static int other(int x)
{
    return x + 1;
}

int
F(struct obj *o, const char *want)
{
    int n = o->len;
    if (n > 8)  /* the line F's work starts on */
        n = 8;
    return other(n) + (memcmp(o->name, want, n) == 0);
}
"""
# the candidate's file: the module (the program's file) with its patch: a helper above F, used by F
CAND = PROG.replace("""int
F(struct obj *o, const char *want)""", """// compares a name with the object's, at most its length
static inline int obj_name_is(struct obj *o, const char *want)
{
    return o->len == (int)strlen(want) && memcmp(o->name, want, o->len) == 0;
}

int
F(struct obj *o, const char *want)""").replace("return other(n) + (memcmp(o->name, want, n) == 0);",
                                              "return other(n) + obj_name_is(o, want);")
CAND += "\n" + boundary.MARK + "\nint appended_by_boundary(int x) { return x; }\n"
MAIN = """struct obj { const char *name; int len; };
int F(struct obj *o, const char *want);
int main(void) { struct obj o = {"abc", 3}; return F(&o, "abc") == 5 ? 0 : 1; }
"""
tmp = tempfile.mkdtemp(prefix="vp_test_splice_added_", dir=os.environ.get("TMPDIR"))
sp = capture.splice_candidate(PROG, CAND, "F")
check("the splice holds the candidate's helper", sp is not None and "obj_name_is(struct obj *o" in sp, sp)
check("not the boundary's appended definitions", sp is not None and "appended_by_boundary" not in sp, sp)
line = lambda t: next(i for i, ln in enumerate(t.split("\n")) if "the line F's work starts on" in ln)
check("no line of F moves", sp is not None and line(sp) == line(PROG), sp)
import from_task                                                       # noqa: E402
try:
    _a, _b, header = from_task.function_by_name((sp or "").split("\n"), "F")
    ret, name, params = from_task.parse_signature(header)
except Exception as e:                                                  # noqa: BLE001
    name, params = None, repr(e)
check("F's definition reads as F's (the capture parses its signature)",
      name == "F" and [n for _t, n in params] == ["o", "want"], (name, params))
for n, t in (("p.c", sp or ""), ("m.c", MAIN)):
    open(os.path.join(tmp, n), "w").write(t)
r = subprocess.run(["clang-14", "-O0", "-w", os.path.join(tmp, "p.c"), os.path.join(tmp, "m.c"), "-o",
                    os.path.join(tmp, "x")], capture_output=True, text=True)
check("the program with the candidate's F links", r.returncode == 0, r.stderr[-500:])
x = subprocess.run([os.path.join(tmp, "x")]) if r.returncode == 0 else None
check("and runs the candidate's F (the helper called)", x is not None and x.returncode == 0)
same = capture.splice_candidate(PROG, PROG.replace("if (n > 8)", "if (n >= 8)"), "F")
check("a candidate adding nothing outside F splices as before", same == PROG.replace("if (n > 8)", "if (n >= 8)"),
      same)
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
