#!/usr/bin/env python3
"""A domain byte a replayed call writes through a cast pointer is a byte copied as it is
(harness_check.replay_formula_check; for example `((char *)p)[0] = (char)vp_in0`). A value computed from
the byte is still refused. Ends with ALL TESTS PASSED.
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


HEAD = ('const char vp_rr_names[] = "rcfg_fgets,rcfg_fopen";\n'
        "static unsigned char vp_in0;\n"
        "void vp_harness_setup(void) { unsigned char *vp_in = vp_input(); vp_in0 = vp_in[0]; }\n")


def harness(out_body):
    return (HEAD +
            "unsigned long long vp_rr_ret(int c)\n{\n    unsigned k = vp_rr_seq[c]++;\n    switch (c) {\n"
            "    case 0: switch (k) {\n        case 0: return 0x1ULL;\n        } break;\n"
            "    }\n    return 0;\n}\n"
            "void vp_rr_out(int c, int a, void *p)\n{\n    unsigned k = vp_rr_seq[c];\n    switch (c) {\n"
            "    case 0: switch (k) {\n        case 0: {" + out_body + "}\n        } break;\n    }\n}\n")


draft = harness("((char *)p)[0] = 0x41;")
refused = lambda h: any("computes its result from the domain's bytes" in m for m in hc.replay_formula_check(draft, h))
print("[a domain byte written by a replayed call]")
check("through a cast pointer, as it is, passes", not refused(harness("((char *)p)[0] = (char)vp_in0;")),
      hc.replay_formula_check(draft, harness("((char *)p)[0] = (char)vp_in0;")))
check("through a dereferenced cast pointer passes", not refused(harness("*((char *)p) = vp_in0;")))
check("a value computed from the byte is refused", refused(harness("((char *)p)[0] = (char)(vp_in0 + 1);")))
check("a masked byte is refused", refused(harness("((char *)p)[0] = (char)vp_in0 & 0x7f;")))
check("a branch on the byte is refused", refused(harness("if (vp_in0 > 3) ((char *)p)[0] = 0x42;")))

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
