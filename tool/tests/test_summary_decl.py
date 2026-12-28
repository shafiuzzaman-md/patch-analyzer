"""Beside a recognized summary the candidate-side lock admits the declarations its copied definition needs
(a standard header's #include, an extern prototype of a C library function) and a return type on its own line."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("", "common", "contract_synthesis", "differential_analysis", "patch_impact_analysis"):
    sys.path.insert(0, os.path.join(HERE, "..", d))
import own_edit

FAILS = []
def check(name, cond, detail=""):
    print(("  ok:   " if cond else "  FAIL: ") + name + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)

DRAFT = """#include "vp_harness.h"
static int vp_x;
void vp_harness_setup(void)
{
    vp_x = 1;
}
"""
SUMMARY = """/* VP_STUB_PLAN: dump: influences=vulnerability; preserves=summary; constraint=definition log.c:1-9 */
const char *
dump(const unsigned char *in, unsigned long n)
{
    static char b[8];
    snprintf(b, sizeof b, "%02x", n ? in[0] : 0);
    return b;
}
"""
def edit(extra):
    return DRAFT.replace("void vp_harness_setup(void)", extra + SUMMARY + "void vp_harness_setup(void)")
def c1(agent, summarize=("dump",)):
    fails, adds = own_edit.static_check(DRAFT, agent, set(), {}, False, "/tmp", target=None, summarize=summarize)
    return [f for f in fails if "differs from the draft" in f], adds

check("summary_decl: a standard include", own_edit.summary_decl("#include <stdio.h>"))
check("summary_decl: an extern libc prototype",
      own_edit.summary_decl("extern int snprintf(char *str, size_t size, const char *format, ...);"))
check("summary_decl: not a project header", not own_edit.summary_decl('#include "opensc.h"'))
check("summary_decl: not an unknown header", not own_edit.summary_decl("#include <unistd.h>"))
check("summary_decl: not a program function", not own_edit.summary_decl("extern int sc_select_file(int a);"))
check("summary_decl: not a runtime function", not own_edit.summary_decl("extern void klee_assume(unsigned long c);"))
check("summary_decl: not a definition", not own_edit.summary_decl("extern int printf(const char *f, ...) { return 0; }"))
check("summary_decl: not a variable", not own_edit.summary_decl("extern int vp_x;"))

f, adds = c1(edit("#include <stdio.h>\n"))
check("an include beside a summary passes the lock", not f, str(f))
check("the summary is recognized", {"summary": "dump"} in adds, str(adds))
f, _ = c1(edit("extern int snprintf(char *str, size_t size, const char *format, ...);\n"))
check("an extern libc prototype beside a summary passes the lock", not f, str(f))
f, _ = c1(edit(""))
check("the return type on its own line is part of the summary", not f, str(f))
f, _ = c1(edit("static int vp_y = 3;\n"))
check("another added line is still refused", bool(f), str(f))
f, _ = c1(edit("extern int sc_select_file(int a);\n"))
check("a program function's prototype is still refused", bool(f), str(f))
f, _ = c1(edit("#include <stdio.h>\n").replace("vp_x = 1;", "vp_x = 2;"))
check("an edit of the shared state is still refused", bool(f), str(f))
f, _ = c1(DRAFT.replace("void vp_harness_setup(void)", "#include <stdio.h>\nvoid vp_harness_setup(void)"), summarize=())
check("an include with no summary is still refused", bool(f), str(f))

print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED: {FAILS}")
sys.exit(1 if FAILS else 0)
