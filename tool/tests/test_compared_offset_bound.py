#!/usr/bin/env python3
"""An offset F adds to the start of the target object to form a pointer it only compares against is at most
the object's size, under the domain agent's plan too.

  For example, F forms str_val = js + tokens[*index].start and str_end = js + tokens[*index].end.
  The analysis's plan bounds start (the cursor rule), and only the agent's plan names end.
  analyse records a cursor bound for every such end offset
  (cursor_rules), the key is carried, plan_for takes the bounds of the locations its plan names, and the agent's
  harness may not drop a cursor bound. An offset F dereferences is not bounded.

Needs clang-14 and opt-14. Ends with ALL TESTS PASSED.
"""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path[:0] = [L.CONTRACT_SYNTHESIS, os.path.join(HERE, "fixtures")]
import materialize as M                                                 # noqa: E402
import domain_gate as DG                                                # noqa: E402
import harness_check as HC                                              # noqa: E402
import slice as vp_slice                                                # noqa: E402
import gtoy                                                             # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

# gtoy's carve: s -> region 1 {len = 6, buf -> region 0 (the 8-byte target object), ext}
C = """#include "shim.h"
long helper2(const unsigned char *p);
int F_end(struct S *s)
{
    const unsigned char *p = s->buf, *end = s->buf + s->len;
    int n = 0;
    while (p < end) n += *p++;
    return n;
}
int F_index(struct S *s) { return s->buf[s->len]; }
int F_callee(struct S *s) { return (int)helper2(s->buf + s->len); }
int F_sum(struct S *s)
{
    const unsigned char *p = s->buf, *end = s->buf + (s->len + 1);
    return p < end;
}
int F_other(struct S *s)
{
    const unsigned char *p = (const unsigned char *)s, *end = (const unsigned char *)s + s->len;
    return p < end;
}
"""
TMP = tempfile.mkdtemp(prefix="vp_test_compared_offset_bound_")
td, T = gtoy.make(TMP, name="compared_offset_bound", extra_files={"cur.c": C})
subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", "-I", T, os.path.join(T, "cur.c"), "-o",
                os.path.join(TMP, "cur.ll")], check=True)
ssa = vp_slice.ssa_form(open(os.path.join(TMP, "cur.ll")).read())
c = M.Carve.load(T)
RULE = {"region": 1, "off": 0, "width": 8, "max": 8, "rule": "cursor"}

print("[cursor_rules: the end of what F reads is at most the object's size]")
rules = M.cursor_rules(c, "F_end", ssa)
check("an offset forming a pointer F only compares against is bounded at the object's size", rules == [RULE], str(rules))
check("an offset F dereferences is not", M.cursor_rules(c, "F_index", ssa) == [], str(M.cursor_rules(c, "F_index", ssa)))
check("nor one whose pointer goes to a callee", M.cursor_rules(c, "F_callee", ssa) == [])
check("nor an offset that is not one captured integer", M.cursor_rules(c, "F_sum", ssa) == [])
check("nor an offset from a pointer into another object", M.cursor_rules(c, "F_other", ssa) == [])
check("no IR, no rule", M.cursor_rules(c, "F_end", "") == [] and M.cursor_rules(c, "F_none", ssa) == [])
check("the call leaves the plan's PoC-placed record and the PoC source alone",
      M._POC_PLACED == [] and M.POC_SOURCE is None)
d = json.load(open(os.path.join(T, "carve.json")))
d["regions"][1]["bytes_inline"] = (9).to_bytes(8, "little").hex() + d["regions"][1]["bytes_inline"][16:]
json.dump(d, open(os.path.join(T, "carve.json"), "w"))
check("an offset the PoC run holds past the object is not bounded", M.cursor_rules(M.Carve.load(T), "F_end", ssa) == [])

print("\n[plan_for: the agent's plan takes the bounds of the locations it names]")
check("cursor_rules is a carried key", "cursor_rules" in DG.CARRIED)
check("carry records it",
      DG.carry(c, {"layout": "OWN", "cursor_rules": rules, "leaves": [1]}).get("cursor_rules") == rules)
locs = [(1, 0), (1, 1)]
plan = DG.plan_for(c, locs, 2, {"cursor_rules": rules})
check("a plan naming the offset's bytes bounds it", plan.get("count_bounds") == [RULE], str(plan.get("count_bounds")))
check("a plan naming one of its bytes does too",
      DG.plan_for(c, [(1, 3)], 1, {"cursor_rules": rules}).get("count_bounds") == [RULE])
check("a plan that does not name it takes no bound",
      "count_bounds" not in DG.plan_for(c, [(0, 0)], 1, {"cursor_rules": rules}))
check("nor a plan on a base without the key", "count_bounds" not in DG.plan_for(c, locs, 2, {"layout": "OWN"}))
have = {"region": 1, "off": 0, "width": 8, "max": 8, "rule": "count"}
check("a location the analysis already bounded keeps that one bound",
      DG.plan_for(c, locs, 2, {"cursor_rules": rules, "count_bounds": [have]}).get("count_bounds") == [have])
other = {"region": 0, "off": 0, "width": 1, "max": 4, "rule": "count"}
check("the analysis's other bounds stay beside it",
      DG.plan_for(c, locs, 2, {"cursor_rules": rules, "count_bounds": [other]}).get("count_bounds") == [other, RULE])
text = M.emit_harness(c, dict(plan, n=2), "/* closure.h */\n", gtoy.SIG)
line = "{ uint64_t vp_c = 0; memcpy(&vp_c, (char *)vp_r1 + 0, 8); klee_assume(vp_c <= 8ULL); } /* vp_domain_rule: cursor bound */"
check("the harness emits the bound", line in text, [l for l in text.split("\n") if "vp_domain_rule" in l])

print("\n[the agent's harness keeps a cursor bound]")
draft = "void vp_harness_setup(void){\n    " + line + "\n}\nint vp_harness_call(void){return 0;}\n"
check("an unchanged harness drops nothing", HC.dropped_extent_bounds(draft, draft) == [])
gone = draft.replace("    " + line + "\n", "")
check("the harness without the bound is named", len(HC.dropped_extent_bounds(draft, gone)) == 1,
      str(HC.dropped_extent_bounds(draft, gone)))
out = HC.locked_check(draft, gone, "F")
check("locked_check refuses it (C3)", any(x.startswith("C3") and "klee_assume(vp_c <= 8ULL)" in x for x in out), str(out)[:300])
check("and passes the unchanged harness", not any("vp_c <= 8ULL" in x for x in HC.locked_check(draft, draft, "F")))

shutil.rmtree(TMP, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
