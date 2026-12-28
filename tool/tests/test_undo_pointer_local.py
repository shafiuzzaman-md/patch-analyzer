#!/usr/bin/env python3
"""The engine-object forms the target files carry besides local_rewrite's own array and field forms:
  - a pointer local NAME (`void *vp_sink_local(void); char *fontfname = (char *)vp_sink_local();`
    for the program's `char fontfname[gp_file_name_sizeof];`, uses unchanged),
  - a pointer local ext_local_NAME (`char *const ext_local_fname = (char *)vp_sink_local();`,
    uses ext_local_NAME),
  - a parameter NAME renamed ext_arg_NAME whose value the object holds (`const guint8 **const
    ext_local_key = (const guint8 **)vp_sink_local(); *ext_local_key = ext_arg_key;`, uses (*ext_local_NAME)).
local_rewrite.undo declares each as the program does again (a pointer local from the program's own text, on
the same line), so a version's own PoC build (capture.splice_candidate: the PoC on the candidate, the own
captures, the vulnerable program's second run) links without vp_sink_local. Without the program's text the
pointer forms are left as they were. Host clang. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture, local_rewrite                                           # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:800]}")


def undo(text, program, fn):
    try:
        return local_rewrite.undo(text, program=program, fn=fn)
    except TypeError as e:                      # an undo that takes no program text
        return text, repr(e)


PROG = """#include <string.h>
#define NAME_SIZE 16
static int
F(const char *a, int n)
{
    int code = 0;
    char fontfname[NAME_SIZE];
    if (n >= NAME_SIZE)   /* the line the check is on */
        n = NAME_SIZE - 1;
    memcpy(fontfname, a, n);
    fontfname[n] = '\\0';
    return code + (int)strlen(fontfname);
}
int G(const char *a, int n) { return F(a, n); }
"""
line = lambda t, s: next(i for i, ln in enumerate(t.split("\n")) if s in ln)
CASES = {
    "a pointer local NAME": PROG.replace("static int\nF(", "int\nF(").replace(
        "    char fontfname[NAME_SIZE];", "    void *vp_sink_local(void); char *fontfname = (char *)vp_sink_local();"),
    "a pointer local ext_local_NAME": PROG.replace("static int\nF(", "void *vp_sink_local(void); int\nF(")
        .replace("    char fontfname[NAME_SIZE];", "    char *const ext_local_fontfname = (char *)vp_sink_local();")
        .replace("fontfname, a", "ext_local_fontfname, a").replace("fontfname[n]", "ext_local_fontfname[n]")
        .replace("strlen(fontfname)", "strlen(ext_local_fontfname)"),
}
for what, ver in CASES.items():
    same, names = local_rewrite.undo(ver)
    check(f"{what}: without the program's text the form is left as it was", same == ver and names == [], names)
    back, names = undo(ver, PROG, "F")
    check(f"{what}: with it the local is declared as the program declares it, uses back to its name",
          "    char fontfname[NAME_SIZE];" in back and "vp_sink_local" not in back and "ext_local" not in back
          and names == ["fontfname"], names)
    check(f"{what}: on the same line", "char fontfname[NAME_SIZE];" in back
          and line(back, "char fontfname[NAME_SIZE];") == line(ver, "vp_sink_local()"))
# a parameter whose value the engine's object holds
PPROG = """#include <string.h>
static int
K(int n, const char *key)
{
    int code = 0; int k;
    k = (int)strlen(key);   /* the line the check is on */
    return code + k + n;
}
int G(const char *a, int n) { return K(n, a); }
"""
PVER = PPROG.replace("static int\nK(int n, const char *key)", "void *vp_sink_local(void); int\nK(int n, const char *ext_arg_key)") \
    .replace("int code = 0; int k;", "int code = 0; int k; const char **const ext_local_key = (const char **)vp_sink_local(); "
             "*ext_local_key = ext_arg_key;").replace("strlen(key)", "strlen((*ext_local_key))")
back, names = local_rewrite.undo(PVER)
check("a parameter NAME: the object's local goes, the parameter's uses are NAME again",
      "ext_local" not in back and "ext_arg" not in back and "strlen(key)" in back and names == ["key"], back)
# the splice of each form (a candidate, noop, or the vulnerable program run again)
for what, prog, ver, fn, want in [("a pointer local NAME", PROG, CASES["a pointer local NAME"], "F", 3),
                                  ("a pointer local ext_local_NAME", PROG,
                                   CASES["a pointer local ext_local_NAME"], "F", 3),
                                  ("a parameter NAME", PPROG, PVER, "K", 9)]:
    sp = capture.splice_candidate(prog, ver, fn)
    check(f"{what}: the splice holds no vp_sink_local", sp is not None and "vp_sink_local" not in sp
          and "ext_local" not in sp, sp)
    if shutil.which("clang-14"):
        tmp = tempfile.mkdtemp(prefix="vp_test_undo_pointer_local_", dir=os.environ.get("TMPDIR"))
        open(os.path.join(tmp, "p.c"), "w").write(sp or "")
        open(os.path.join(tmp, "m.c"), "w").write("int G(const char *a, int n);\n"
                                                 f"int main(void) {{ return G(\"abcdef\", 3) == {want} ? 0 : 1; }}\n")
        r = subprocess.run(["clang-14", "-O0", "-w", os.path.join(tmp, "p.c"), os.path.join(tmp, "m.c"), "-o",
                            os.path.join(tmp, "x")], capture_output=True, text=True)
        x = subprocess.run([os.path.join(tmp, "x")]) if r.returncode == 0 else None
        check(f"{what}: the program with that version's function links and runs", x is not None and x.returncode == 0,
              r.stderr[-400:])
        shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
