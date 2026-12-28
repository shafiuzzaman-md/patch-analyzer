#!/usr/bin/env python3
"""The domain agent's plan keeps the tool's bounds on the callee returns it names.

  The analysis's plan bounds the return of a length callee such as shim_strlen or g_strv_length
  (materialize.ret_bounds). analyse records ret_bounds for every callee with a recorded return (ret_rules), the key
  is among the CARRIED keys the domain agent's gated plan (domain_gate.plan_for) is built from, and plan_for takes
  the bounds of the callees its plan names. The agent's harness may not drop a length callee's extent bound.

Ends with ALL TESTS PASSED.
"""
import os, sys, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize as M                                                 # noqa: E402
import domain_gate as DG                                                # noqa: E402
import harness_check as HC                                              # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

SSA = """declare i32 @pred(i8*)
declare i64 @shim_strlen(i8*)
declare i32 @g_strv_length(i8**)
declare i32 @other(i8*)
declare i8* @alloc(i64)

define i32 @F(i8* %x, i8* %y, i8** %z, i8* %b) {
entry:
  %r = call i32 @pred(i8* %x)
  %c = icmp ne i32 %r, 0
  %n = call i64 @shim_strlen(i8* %y)
  %g = getelementptr inbounds i8, i8* %b, i64 %n
  %v = call i32 @g_strv_length(i8** %z)
  %w = icmp ult i32 %v, 4
  %o = call i32 @other(i8* %x)
  %h = getelementptr inbounds i8, i8* %b, i32 %o
  call void @quiet(i8* %x)
  ret i32 0
}
"""
REC = {"pred": [{"seq": 0, "ret": "01000000"}], "shim_strlen": [{"seq": 1}, {"seq": 2, "ret": "0300000000000000"}],
       "g_strv_length": [{"seq": 3, "ret": "07000000"}], "other": [{"seq": 4, "ret": "05000000"}],
       "quiet": [{"seq": 5}]}


class Carve:
    def __init__(self):
        self.d = {"function": "F", "calls": {"records": REC},
                  "args": [{"index": 0, "kind": "int", "value": 9}]}
        self.regions, self.blocks, self.outs = {}, {}, {}

    def arg(self, i):
        return next((a for a in self.d["args"] if a.get("index") == i), None)


print("[ret_rules: the tool's bound for every callee with a recorded return]")
c = Carve()
rules = M.ret_rules(c, "F", SSA)
got = {b["callee"]: b for b in rules}
check("a predicate callee is {0,1}", got.get("pred", {}).get("rule") == "predicate" and got["pred"]["max"] == 1, str(got))
check("shim_strlen has the string extent rule, eight bytes wide",
      got.get("shim_strlen", {}).get("kind") == "str" and got["shim_strlen"]["width"] == 8, str(got.get("shim_strlen")))
check("g_strv_length has the vector extent rule, four bytes wide",
      got.get("g_strv_length", {}).get("kind") == "vec" and got["g_strv_length"]["width"] == 4)
check("a callee of no known meaning is not bounded", "other" not in got)
check("a callee with no recorded return is not named", "quiet" not in got)
check("no IR, no rule", M.ret_rules(c, "F", "") == [])

print("\n[plan_for: the agent's plan takes the bounds of the callees it names]")
check("ret_rules is a carried key", "ret_rules" in DG.CARRIED)
check("carry records it", DG.carry(c, {"layout": "OWN", "ret_rules": rules, "leaves": [1]}).get("ret_rules") == rules)
locs = [("ret", "shim_strlen", 0), ("ret", "shim_strlen", 1), ("ret", "pred", 0), ("arg", 0, 0)]
plan = DG.plan_for(c, locs, len(locs))
rb = {b["callee"]: b["rule"] for b in plan.get("ret_bounds") or []}
check("the plan bounds the two returns it names", rb == {"shim_strlen": "extent", "pred": "predicate"}, str(rb))
check("and no return it does not name", "g_strv_length" not in rb)
check("the PoC's values are the recorded ones", plan["poc"] == [3, 0, 1, 9], str(plan["poc"]))
check("a plan with no return location has no return bound",
      "ret_bounds" not in DG.plan_for(c, [("arg", 0, 0)], 1))
check("nor a plan on a base without the key",
      "ret_bounds" not in DG.plan_for(c, locs, len(locs), {"layout": "OWN"}))
check("an explicit base's rules are taken",
      [b["callee"] for b in DG.plan_for(c, locs, 4, {"ret_rules": rules[:0] + [got["shim_strlen"]]})["ret_bounds"]]
      == ["shim_strlen"])

print("\n[the agent's harness keeps a length callee's extent bound]")
stub = ("unsigned long long vprr__shim_strlen(const void *vp_p) { unsigned long long vp_v = 0; "
        "memcpy(&vp_v, vp_ret_shim_strlen, sizeof vp_v); vp_extent_str(vp_p, (unsigned long long)vp_v); return vp_v; }")
draft = "\n".join(M.EXTENT_BOUND + [stub, "void vp_harness_setup(void){}", "int vp_harness_call(void){return 0;}"]) + "\n"
check("an unchanged harness drops nothing", HC.dropped_extent_bounds(draft, draft) == [])
check("a comment beside the bound is not a change",
      HC.dropped_extent_bounds(draft, draft.replace("vp_extent_str(vp_p,", "/* kept */ vp_extent_str(vp_p,")) == [])
nocall = draft.replace(" vp_extent_str(vp_p, (unsigned long long)vp_v);", "")
check("the leaf without its extent call is named", len(HC.dropped_extent_bounds(draft, nocall)) == 1,
      str(HC.dropped_extent_bounds(draft, nocall)))
noassume = draft.replace("if (!q[i]) { klee_assume(v < (unsigned long long)n); return; } /* vp_domain_rule: length within its object */",
                         "if (!q[i]) { return; }")
check("the helper without its assume is named", len(HC.dropped_extent_bounds(draft, noassume)) == 1)
out = HC.locked_check(draft, nocall, "F")
check("locked_check refuses the dropped call (C3)", any(x.startswith("C3") and "vp_extent_str" in x for x in out), str(out)[:300])
check("and passes the unchanged harness", not any("vp_extent" in x for x in HC.locked_check(draft, draft, "F")))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
