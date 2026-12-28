#!/usr/bin/env python3
"""A carried bound holds whatever the agent does with the draft's line. Where the draft holds the pair
extent bound on pe->data_size (<= 1954) and the agent's harness removes it under a values=any range plan,
tool_bounds places it again, so data_size does not stay free over 2^64. Also: a rule whose bound is below the
PoC's own value is placed at the PoC's value (the PoC stays in the domain), not dropped. Ends with ALL TESTS
PASSED."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path[:0] = [L.CONTRACT_SYNTHESIS, os.path.join(HERE, "fixtures")]
os.environ.setdefault("VP_TARGET", "tool_bound_kept")
import materialize as M                                                 # noqa: E402
import harness_check as HC                                              # noqa: E402
import gtoy                                                             # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:600]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

TMP = tempfile.mkdtemp(prefix="vp_test_tool_bound_kept_")
td, T = gtoy.make(TMP, name="tool_bound_kept")
d = json.load(open(os.path.join(T, "carve.json")))
def region(rid, data, ptrs):
    return {"id": rid, "role": "other", "base_addr": str(0x4000000 + 0x100000 * rid), "size": len(data),
            "alloc_size": len(data), "alloc_kind": "heap", "bytes_inline": data.hex(), "pointers": ptrs,
            "unresolved_pointers": [], "functions": []}
w = lambda v: int(v).to_bytes(8, "little")
d["regions"] = [r for r in d["regions"] if int(r["id"]) in (0, 1)] + [
    region(2, w(0) + w(5), [{"off": 0, "to_region": 0, "to_off": 0}]),     # {data, len=5} beside the 8-byte object
    region(3, w(0) + w(9), [{"off": 0, "to_region": 0, "to_off": 0}]),     # the PoC's len 9 is the overflowing length
]
json.dump(d, open(os.path.join(T, "carve.json"), "w"))
c = M.Carve.load(T)
r2 = {"region": 2, "off": 8, "width": 8, "max": 8, "rule": "pair extent"}
r3 = {"region": 3, "off": 8, "width": 8, "max": 8, "rule": "length"}
c.carried = {"extent_rules": [r2, r3]}

print("[effective_rule]")
check("a rule the PoC's value meets is unchanged", HC.effective_rule(c, r2) == r2, HC.effective_rule(c, r2))
e3 = HC.effective_rule(c, r3)
check("a rule below the PoC's value is raised to it", e3["max"] == 9 and "raised to the PoC's value" in e3["rule"], e3)

print("[tool_bounds: the agent removed the draft's line]")
line2 = [b for b in HC.tool_bounds(c, "", {(2, 15)})][0]["line"]
draft = "void vp_harness_setup(void)\n{\n    unsigned char *vp_r2 = 0;\n%s\n}\n" % line2
agent = "void vp_harness_setup(void)\n{\n    unsigned char *vp_r2 = 0;\n}\n"
check("without the agent's text the call reads the draft as before (draft holds it: nothing)",
      HC.tool_bounds(c, draft, {(2, 15)}) == [])
tb = HC.tool_bounds(c, draft, {(2, 15)}, agent_text=agent)
check("the line the agent removed is placed back", len(tb) == 1 and "klee_assume(vp_c <= 8ULL)" in tb[0]["line"], tb)
check("none where the agent's harness keeps it", HC.tool_bounds(c, draft, {(2, 15)}, agent_text=draft) == [])
check("none where no byte of the word is symbolic", HC.tool_bounds(c, draft, {(2, 0)}, agent_text=agent) == [])

print("[tool_bounds: the PoC's value is the overflowing length]")
tb3 = HC.tool_bounds(c, "", {(3, 9)})
check("the word is bounded at the PoC's value, not dropped", len(tb3) == 1 and "klee_assume(vp_c <= 9ULL)" in tb3[0]["line"], tb3)
placed = "void vp_harness_setup(void)\n{\n    unsigned char *vp_r3 = 0;\n%s\n}\n" % tb3[0]["line"]
check("without_tool_bounds strips the raised line the tool placed",
      "9ULL" not in HC.without_tool_bounds(c, "", placed), HC.without_tool_bounds(c, "", placed))

print("[check() passes the agent's harness]")
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "harness_check.py")).read()
check("check() calls tool_bounds with agent_text", "tool_bounds(carve, draft_text, locs_a, agent_text=agent_text)" in src)

print("ALL TESTS PASSED" if not fails else "FAILED: %d" % len(fails))
sys.exit(1 if fails else 0)
