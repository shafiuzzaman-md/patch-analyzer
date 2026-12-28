#!/usr/bin/env python3
"""harness_check.calltime_symbolic_check (VP_LOCK_CALLTIME_SYMBOLIC=1): an agent edit placing klee_make_symbolic
outside vp_harness_setup is refused, pointing to the tool's havoc stubs; inside setup it is admitted; the draft's own
such calls (tool text) are not the agent's and pass; off by default. Host only. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


DRAFT = """#include "vp_harness.h"
int F(unsigned char *p, int n);
static unsigned char *h_p;
void vp_harness_setup(void)
{
    h_p = (unsigned char *)vp_sink_object();
    klee_make_symbolic(h_p, 4, "input");
}
int vp_harness_call(void) { return F(h_p, 4); }
"""
STUB = DRAFT.replace("void vp_harness_setup(void)", """int get_code(int k)
{
    int r;
    (void)k;
    klee_make_symbolic(&r, sizeof r, "get_code_ret");
    return r;
}
void vp_harness_setup(void)""")
SETUP = DRAFT.replace('    klee_make_symbolic(h_p, 4, "input");',
                      '    klee_make_symbolic(h_p, 4, "input");\n    static int extra; klee_make_symbolic(&extra, sizeof extra, "extra");')


def calltime(draft, agent):
    return [s for s in HC.locked_check(draft, agent, "F", after_patches=False) if "outside vp_harness_setup" in s]


os.environ.pop("VP_LOCK_CALLTIME_SYMBOLIC", None)
check("off by default: a stub's call-time klee_make_symbolic passes", calltime(DRAFT, STUB) == [])
os.environ["VP_LOCK_CALLTIME_SYMBOLIC"] = "1"
r = calltime(DRAFT, STUB)
check("on: a stub calling klee_make_symbolic outside setup is refused, pointing to the havoc stubs",
      r and r[0].startswith("C2: get_code calls klee_make_symbolic outside vp_harness_setup") and "havoc stub" in r[0], r)
check("on: klee_make_symbolic inside vp_harness_setup is admitted", calltime(DRAFT, SETUP) == [], calltime(DRAFT, SETUP))
check("on: the draft's own call-time klee_make_symbolic (tool text) is not the agent's", calltime(STUB, STUB) == [])
os.environ.pop("VP_LOCK_CALLTIME_SYMBOLIC", None)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
