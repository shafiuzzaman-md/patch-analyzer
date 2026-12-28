#!/usr/bin/env python3
"""test_plumbing_lock.py -- the block that deals input bytes into one of F's arguments is locked text.

A statement such as `vp_v = vp_v % 201ULL;` between the draft's `((unsigned char *)&vp_v)[k] = vp_in[k]`
copies and `vp_a3 = (void *)(uintptr_t)vp_v;` narrows argument 3 to [0, 200] by arithmetic that no other check reads
(DOMAIN reads klee_assume statements). The rule admits a narrowing of a draft input location only as a klee_assume
with its cited VP_RANGE_PLAN line. Checked:
  1. plumbing_blocks reads the integer form and the pointer-offset form, with their statements, opener and closer;
  2. plumbing_check: an identical block passes; a statement inside it is refused with the statement quoted; a changed
     closer and a changed opener are refused; a klee_assume after the block is not the block's matter; a block the
     agent removed is not this check's matter;
  3. locked_check carries the refusal as a DOMAIN item, with and without after_patches;
  4. the prompt names the lock.
Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as hc                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


DRAFT = """/* harness.c */
#include "vp_harness.h"
int f(void *a, int b, int c);
int f(void *a, int b, int c);
void vp_harness_setup(void) {
    unsigned char *vp_in = (unsigned char *)vp_input();
    /* the deciding bytes: symbolic, copied where F reads them */
    vp_a0 = (void *)((char *)vp_r1 + 0);
    { uint64_t vp_v = (uint64_t)(493ULL);
      if (vp_input_size() > 5) ((unsigned char *)&vp_v)[0] = vp_in[5];
      if (vp_input_size() > 6) ((unsigned char *)&vp_v)[1] = vp_in[6];
      vp_a2 = (void *)(uintptr_t)vp_v; }
    { uint64_t vp_v = (uint64_t)(0ULL);
      if (vp_input_size() > 1) ((unsigned char *)&vp_v)[0] = vp_in[1];
      if (vp_input_size() > 2) ((unsigned char *)&vp_v)[1] = vp_in[2];
      vp_a3 = (void *)(uintptr_t)vp_v; }
    { long vp_po = 16L;
      if (vp_input_size() > 3) ((unsigned char *)&vp_po)[0] = vp_in[3];
      klee_assume(vp_po >= 0 && vp_po <= 64);
      vp_a1 = (void *)((char *)vp_r0 + vp_po); }
}
void vp_harness_call(void) { vp_obj = (unsigned char *)vp_sink_object(); f(vp_a0, (int)(uintptr_t)vp_a2, (int)(uintptr_t)vp_a3); }
"""

print("[1. plumbing_blocks]")
b = hc.plumbing_blocks(DRAFT)
check("three blocks, by argument", sorted(b) == [1, 2, 3], sorted(b))
check("the integer form's statements", len(b[3][1]) == 2 and b[3][2] == "vp_a3 = (void *)(uintptr_t)vp_v;", b[3])
check("the pointer-offset form", b[1][0].startswith("long vp_po = 16L") and len(b[1][1]) == 2 and "vp_po)" in b[1][2], b[1])

print("[2. plumbing_check]")
check("the draft against itself passes", hc.plumbing_check(DRAFT, DRAFT) == [])
narrowed = DRAFT.replace("      vp_a3 = (void *)(uintptr_t)vp_v; }",
                         "      vp_v = vp_v % 201ULL;   /* 0<=a_dns_data_offset<=200, enforced by construction */\n"
                         "      vp_a3 = (void *)(uintptr_t)vp_v; }")
r = hc.plumbing_check(DRAFT, narrowed)
check("a statement inside the block is refused", len(r) == 1 and r[0].startswith("DOMAIN: argument 3's input bytes are narrowed by `vp_v = vp_v % 201ULL`"), r)
check("the refusal names the rule", r and "klee_assume with its cited VP_RANGE_PLAN line" in r[0], r)
closer = DRAFT.replace("vp_a3 = (void *)(uintptr_t)vp_v; }", "vp_a3 = (void *)(uintptr_t)(vp_v & 0xffULL); }")
r = hc.plumbing_check(DRAFT, closer)
check("a changed closer is refused", len(r) == 1 and "the plumbing of argument 3 differs" in r[0] and "vp_v & 0xffULL" in r[0], r)
opener = DRAFT.replace("{ uint64_t vp_v = (uint64_t)(0ULL);", "{ uint64_t vp_v = (uint64_t)(7ULL);")
r = hc.plumbing_check(DRAFT, opener)
check("a changed opener is refused", len(r) == 1 and "the plumbing of argument 3 differs" in r[0] and "7ULL" in r[0], r)
after = DRAFT.replace("      vp_a3 = (void *)(uintptr_t)vp_v; }", "      vp_a3 = (void *)(uintptr_t)vp_v; }\n    klee_assume((uintptr_t)vp_a3 <= 200ULL);")
check("a klee_assume after the block is not the block's matter", hc.plumbing_check(DRAFT, after) == [], hc.plumbing_check(DRAFT, after))
removed = DRAFT.replace("""    { uint64_t vp_v = (uint64_t)(0ULL);
      if (vp_input_size() > 1) ((unsigned char *)&vp_v)[0] = vp_in[1];
      if (vp_input_size() > 2) ((unsigned char *)&vp_v)[1] = vp_in[2];
      vp_a3 = (void *)(uintptr_t)vp_v; }
""", "    vp_a3 = (void *)(uintptr_t)(0ULL);\n")
check("a removed block is the domain lock's matter, not this", hc.plumbing_check(DRAFT, removed) == [])
po = DRAFT.replace("      klee_assume(vp_po >= 0 && vp_po <= 64);\n", "      klee_assume(vp_po >= 0 && vp_po <= 64);\n      vp_po = vp_po & 31L;\n")
r = hc.plumbing_check(DRAFT, po)
check("the pointer-offset form is locked too", len(r) == 1 and "argument 1" in r[0] and "vp_po = vp_po & 31L" in r[0], r)

print("[3. locked_check]")
r = [x for x in hc.locked_check(DRAFT, narrowed, "f") if x.startswith("DOMAIN")]
check("locked_check carries the refusal", any("argument 3's input bytes are narrowed" in x for x in r), r)
r2 = [x for x in hc.locked_check(DRAFT, narrowed, "f", after_patches=False) if x.startswith("DOMAIN")]
check("before the patches too", any("argument 3's input bytes are narrowed" in x for x in r2), r2)
check("the draft against itself raises no DOMAIN item", not [x for x in hc.locked_check(DRAFT, DRAFT, "f") if x.startswith("DOMAIN")])

print("[4. the prompt]")
src_loop = open(os.path.join(SRC, "contract_synthesis", "loop.py")).read()
check("the prompt names the lock", "the block that copies vp_in bytes into a vp_aK is locked text" in src_loop)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
