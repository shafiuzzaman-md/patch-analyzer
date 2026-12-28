#!/usr/bin/env python3
"""A location the harness agent makes symbolic keeps the analysis's bound.

  For example, F writes proc->nest_mark[proc->nest_depth++] with 256 marks, and the analysis carries
  counter_rules for nest_depth (region 1, offset 1012, 4 bytes, at most 256). Where the agent makes byte 1013
  symbolic with no bound, harness_check reports the carried rules on the bytes the agent's harness makes symbolic
  and the tool places their lines.

Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize as M                                                 # noqa: E402
import harness_check as HC                                              # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


class Carve:
    target_region, blocks, outs = 1, {}, {}

    def __init__(self, carried, depth=256, split=False):
        self.carried, self.d = carried, ({"split": True} if split else {})
        b = bytearray(2040)
        b[1012:1016] = depth.to_bytes(4, "little")
        self._b = {1: bytes(b), 3: bytes(16)}

    def region_bytes(self, rid):
        return self._b[rid]


RULE = {"region": 1, "off": 1012, "width": 4, "max": 256}
LINE = ("    { uint64_t vp_c = 0; memcpy(&vp_c, (char *)vp_obj + 1012, 4); klee_assume(vp_c <= 256ULL); } "
        "/* vp_domain_rule: count bound */")
DRAFT = """#include "vp_harness.h"
void f(void *p);
static void *vp_a0;
void vp_harness_setup(void)
{
    unsigned char *vp_obj;
    vp_obj = (unsigned char *)vp_sink_object();
    unsigned char *vp_in = (unsigned char *)vp_input();
    memcpy((char *)vp_obj + 0, vp_in, vp_input_size() < 2040 ? vp_input_size() : 2040);
    vp_a0 = (void *)((char *)vp_obj + 0);
}
void vp_harness_call(void)
{
    f(vp_a0);
}
"""
AGENT = DRAFT.replace("static void *vp_a0;\n", "static void *vp_a0;\nstatic unsigned char vp_hi;\n").replace(
    "    vp_a0 = (void *)", '    klee_make_symbolic(&vp_hi, 1, "hi");\n    vp_obj[1013] = vp_hi;\n    vp_a0 = (void *)')
WIDE = {(1, 0), (1, 1), (1, 1013)}

print("the line is emit_harness's own")
check("count_bound_line writes the count bound of a counter rule", M.count_bound_line(RULE, 1) == LINE,
      M.count_bound_line(RULE, 1))
check("a cursor rule keeps its label, another region its variable",
      M.count_bound_line({"region": 3, "off": 8, "width": 8, "max": 121, "rule": "cursor"}, 1)
      == "    { uint64_t vp_c = 0; memcpy(&vp_c, (char *)vp_r3 + 8, 8); klee_assume(vp_c <= 121ULL); } "
         "/* vp_domain_rule: cursor bound */")

print("which carried rules bound the agent's harness")
c = Carve({"counter_rules": [RULE]})
tb = HC.tool_bounds(c, DRAFT, WIDE)
check("the byte the agent made symbolic lies in the counter: its rule is a tool bound",
      len(tb) == 1 and tb[0]["line"] == LINE and tb[0]["max"] == 256, str(tb))
check("the draft's own bytes alone: no tool bound", HC.tool_bounds(c, DRAFT, {(1, 0), (1, 1)}) == [])
check("a rule the PoC's value breaks bounds nothing",
      HC.tool_bounds(Carve({"counter_rules": [RULE]}, depth=512), DRAFT, WIDE) == [])
check("a bound the draft holds is the draft's", HC.tool_bounds(c, HC.with_tool_bounds(DRAFT, tb), WIDE) == [])
check("a split carve takes none", HC.tool_bounds(Carve({"counter_rules": [RULE]}, split=True), DRAFT, WIDE) == [])
check("no carried rule: none", HC.tool_bounds(Carve({}), DRAFT, WIDE) == [])
both = Carve({"cursor_rules": [dict(RULE, rule="cursor", max=2040)], "counter_rules": [RULE],
              "extent_rules": [{"region": 1, "off": 0, "width": 2, "max": 7}]})
check("one rule per location, the cursor rule first",
      [(r["off"], r["max"]) for r in HC.carried_rules(both)] == [(1012, 2040), (0, 7)], str(HC.carried_rules(both)))

print("the tool places the line and the checks read the harness without it")
B = HC.with_tool_bounds(AGENT, tb)
setup = HC.function_text(B, "vp_harness_setup").rstrip().split("\n")
check("the line is the last of vp_harness_setup", setup[-2] == LINE and setup[-1] == "}", "\n".join(setup[-3:]))
check("placing it twice changes nothing", HC.with_tool_bounds(B, tb) == B)
check("without_tool_bounds gives the agent's own text back", HC.without_tool_bounds(c, DRAFT, B) == AGENT)
check("a harness with no such line is unchanged", HC.without_tool_bounds(c, DRAFT, AGENT) == AGENT)
D2 = HC.with_tool_bounds(DRAFT, tb)
check("a line the draft holds stays", HC.without_tool_bounds(c, D2, HC.with_tool_bounds(AGENT, tb)) == B)
NARROW = B.replace("256ULL", "100ULL")
check("a bound the agent changed is not the tool's", HC.without_tool_bounds(c, DRAFT, NARROW) == NARROW)
dom = lambda t: [x for x in HC.locked_check(DRAFT, t, "f") if x.startswith("DOMAIN")]
check("the lock passes the harness read without the tool's line", dom(HC.without_tool_bounds(c, DRAFT, B)) == [],
      str(dom(HC.without_tool_bounds(c, DRAFT, B))))
check("the lock rejects the changed bound", len(dom(HC.without_tool_bounds(c, DRAFT, NARROW))) == 1)
try:
    HC.with_tool_bounds(AGENT, [dict(RULE, region=3, line=M.count_bound_line(dict(RULE, region=3), 1))])
    check("a rule on a region the harness does not name is refused", False)
except ValueError:
    check("a rule on a region the harness does not name is refused", True)

print("ALL TESTS PASSED" if not fails else "FAILED: %d" % len(fails))
sys.exit(1 if fails else 0)
