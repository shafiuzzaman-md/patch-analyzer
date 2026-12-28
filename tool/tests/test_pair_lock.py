#!/usr/bin/env python3
"""The pair bound's definition is shown as locked text and a rewrite of the draft is refused by name.
THE LOCKED TEXT holds the definition of vp_pair_bound (the tool's bound that keeps a length at most what is left of the
object its pointer points into) when the draft has it (loop.locked_text), the C3 message quotes the draft's helper and
says what a no-op or a missing definition drops, lock_hint names it, and an edit that removes more than half of the
draft's structural lines is refused with the counts before any other check. Host only. Ends with ALL TESTS PASSED."""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402
import loop as L                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


PROTO = "int f(void * a_p, int a_n);"
HELPER = ("__attribute__((weak)) unsigned long vp_object_end(const void *p);\n"
          "static void vp_pair_bound(const void *p, unsigned long long n)\n"
          "{\n"
          "    unsigned long e = vp_object_end ? vp_object_end(p) : 0;\n"
          "    if (e && e >= (unsigned long)(uintptr_t)p)\n"
          "        klee_assume(n <= (unsigned long long)(e - (unsigned long)(uintptr_t)p));\n"
          "}\n")
CALL = ("int vp_harness_call(void)\n"
        "{\n"
        "    vp_pair_bound(vp_a0, (unsigned long long)(uintptr_t)vp_a1);   /* vp_domain_rule: length of its pointer */\n"
        "    return (int)(intptr_t)(f((void *)vp_a0, (int)(uintptr_t)vp_a1));\n"
        "}\n")
SETUP = "void vp_harness_setup(void)\n{\n" + "".join(f"    vp_w{i} = (void *)((char *)vp_r0 + {i});\n" for i in range(60)) + \
        "    vp_obj = (unsigned char *)vp_sink_object();\n}\n"
DATA = "static const unsigned char vp_r0_bytes[16] = {\n    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,\n" \
       "    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,\n};\n"
TABLE = "static int vp_rr_ret(int c, int k)\n{\n    switch (c) {\n" + \
        "".join(f"    case {i}: return {i};\n" for i in range(300)) + "    default: return 0;\n    }\n}\n"
DRAFT = "/* harness.c */\n#include \"vp_harness.h\"\n" + PROTO + "\n" + DATA + "static void *vp_a0;\nstatic void *vp_a1;\n" + \
        "".join(f"static void *vp_w{i};\n" for i in range(60)) + TABLE + SETUP + HELPER + CALL

print("[the locked text]")
lt = L.locked_text(DRAFT, "f")
check("the prototype, the call and the vp_obj line are in it", PROTO in lt and CALL.strip() in lt and "vp_sink_object" in lt)
check("the pair bound's definition is in it, with the weak declaration", HELPER.strip() in lt)
check("the helper comes before the call", lt.index("vp_pair_bound(const void") < lt.index("vp_harness_call"))
check("it is introduced as the bound to keep", "keep this definition as it is" in lt)
no_pair = DRAFT.replace(HELPER, "").replace("    vp_pair_bound(vp_a0, (unsigned long long)(uintptr_t)vp_a1);   /* vp_domain_rule: length of its pointer */\n", "")
lt2 = L.locked_text(no_pair, "f")
check("a draft without a pair bound shows none", "vp_pair_bound" not in lt2 and PROTO in lt2)

print("\n[the C3 message]")
NOOP = DRAFT.replace(HELPER, "__attribute__((weak)) void vp_pair_bound(void *p, unsigned long long n) { (void)p; (void)n; }\n")
f1 = HC.locked_check(DRAFT, NOOP, "f")
m1 = [x for x in f1 if "vp_pair_bound" in x]
check("a no-op in place of the helper is refused", len(m1) == 1, f1)
check("the message says to keep the draft's definition verbatim and names the locked text",
      m1 and "keep the draft's definition verbatim" in m1[0] and "THE LOCKED TEXT" in m1[0], m1)
check("the message says what a no-op drops", m1 and "drops the bound" in m1[0] and "what is left of the object" in m1[0], m1)
check("the message quotes the draft's helper", m1 and "klee_assume(n <= (unsigned long long)(e - (unsigned long)(uintptr_t)p))" in m1[0], m1)
check("the message says it differs", m1 and "differs from the draft's" in m1[0], m1)
MISSING = DRAFT.replace(HELPER, "")
f2 = HC.locked_check(DRAFT, MISSING, "f")
m2 = [x for x in f2 if "vp_pair_bound" in x]
check("a missing definition is refused and named as missing", len(m2) == 1 and "is missing" in m2[0], f2)
check("the draft's own text passes the pair bound", not [x for x in HC.locked_check(DRAFT, DRAFT, "f") if "vp_pair_bound" in x])
edit = DRAFT.replace("    vp_w3 = (void *)((char *)vp_r0 + 3);\n", "    vp_w3 = (void *)((char *)vp_r0 + 3);\n    vp_w3 = vp_w3;\n")
check("an ordinary edit keeps the pair bound and is not read as a rewrite", HC.locked_check(DRAFT, edit, "f") == [],
      HC.locked_check(DRAFT, edit, "f"))

print("\n[the rewrite rule]")
removed, total = HC.rewrite_counts(DRAFT, NOOP)
sl = HC.structural_lines(DRAFT)
check("rewrite_counts leaves the data rows and the table's cases out",
      total == len(sl) and not [x for x in sl if x.startswith(("case ", "0x"))] and 300 + 2 > total >= 60, (removed, total))
check("the no-op edit alone removes the helper's lines only", removed <= 8, (removed, total))
REWRITE = "/* harness.c */\n#include \"vp_harness.h\"\n" + PROTO + "\nstatic void *vp_a0;\nstatic void *vp_a1;\n" + \
          "void vp_harness_setup(void)\n{\n    vp_obj = (unsigned char *)vp_sink_object();\n}\n" + HELPER + CALL
f3 = HC.locked_check(DRAFT, REWRITE, "f")
r3 = [x for x in f3 if "edit the draft, do not rewrite it" in x]
rem, tot = HC.rewrite_counts(DRAFT, REWRITE)
check("a harness that keeps a fraction of the draft's structural lines is refused", len(r3) == 1, f3)
check("the refusal states the counts", r3 and f"removes {rem} of the draft's {tot} code lines" in r3[0] and rem * 2 > tot, r3)
check("the rewrite refusal comes first", f3 and f3[0] == r3[0], f3[:1])
DROP = DRAFT.replace(TABLE, "static int vp_rr_ret(int c, int k)\n{\n    switch (c) {\n    default: return 0;\n    }\n}\n")
check("a replay drop that empties a 300-case table is not a rewrite", not [x for x in HC.locked_check(DRAFT, DROP, "f") if "rewrite" in x])
TINY_D = "/* harness.c */\n" + PROTO + "\nstatic void *vp_a0;\nstatic void *vp_a1;\n" + CALL.replace("    vp_pair_bound(vp_a0, (unsigned long long)(uintptr_t)vp_a1);   /* vp_domain_rule: length of its pointer */\n", "")
TINY_A = "/* harness.c */\n" + PROTO + "\n" + CALL.replace("    vp_pair_bound(vp_a0, (unsigned long long)(uintptr_t)vp_a1);   /* vp_domain_rule: length of its pointer */\n", "")
check("a draft under the minimum is not read for a rewrite", HC.rewrite_counts(TINY_D, TINY_A)[1] < HC.REWRITE_MIN
      and not [x for x in HC.locked_check(TINY_D, TINY_A, "f") if "rewrite" in x])

print("\n[the hint and the prompt]")
h = L.lock_hint({"C3": {"failures": m1}})
check("lock_hint names the pair bound", any("vp_pair_bound" in x and "LOCKED TEXT" in x for x in h), h)
check("lock_hint still names the call", any("vp_harness_call" in x for x in L.lock_hint({"C3": {"failures": ["C3: vp_harness_call differs from the draft's (the call of F is locked)"]}})))
src = open(os.path.join(SRC, "contract_synthesis", "loop.py")).read()
check("prompt() builds the locked block from locked_text", "locked=locked_text(draft, target.function)" in src)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
