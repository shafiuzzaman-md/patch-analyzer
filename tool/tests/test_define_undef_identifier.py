#!/usr/bin/env python3
"""A #define or #undef of one of F's identifiers passes C3 where the draft closure holds the same line
(harness_check.locked_check; for example `#undef errno`). A line the draft does not hold is still refused.
Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as hc                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


H = "void vp_harness_setup(void) { }\nvoid vp_harness_call(void) { f(); }\n"
DRAFT = "static int rcfg_errno;\n#undef errno\n#define errno rcfg_errno\n#define fopen(p, m) rcfg_fopen(p, m)\n"
c3 = lambda closure: [m for m in hc.locked_check(H, H, "f", f_idents={"errno", "fopen", "strlen"},
                                                 draft_closure=DRAFT, agent_closure=closure)
                      if "body uses" in m]
print("[closure lines of F's identifiers]")
check("the draft closure unchanged passes", c3(DRAFT) == [], c3(DRAFT))
check("the draft's lines with other spacing pass", c3(DRAFT.replace("#undef errno", "#undef   errno")) == [])
check("a stub added beside the draft's lines passes",
      c3(DRAFT + "static int rcfg_n;\nstatic int rcfg_more(void) { return rcfg_n++; }\n") == [])
r = c3(DRAFT.replace("#define errno rcfg_errno", "#define errno rcfg_other"))
check("another definition of errno is refused", len(r) == 1 and "#defines errno" in r[0], r)
r = c3(DRAFT + "#undef fopen\n")
check("an #undef the draft does not hold is refused", len(r) == 1 and "#undefs fopen" in r[0], r)
r = c3(DRAFT + "#define strlen(s) 0\n")
check("a new #define of an identifier of F is refused", len(r) == 1 and "#defines strlen" in r[0], r)
check("a #define of a name F does not use passes", c3(DRAFT + "#define rcfg_max 4\n") == [])
r = c3("static int rcfg_errno;\n#undef errno\n")
check("the draft's #undef alone passes", r == [], r)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
