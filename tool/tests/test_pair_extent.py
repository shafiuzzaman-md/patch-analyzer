#!/usr/bin/env python3
"""The word after a pointer to the start of the target object (a {pointer, length} pair) is bounded at the
object's extent when a harness makes any byte of it symbolic. Checked: the rule on a pair; not on a value past the
extent, a pointer into the middle, a pointer word or an unresolved pointer word next to it, the target object's own
words; with_pair_extent keeps an earlier rule's location; tool_bounds gives the line for a harness that makes the
word's top byte symbolic, and none where the draft already holds it or no byte is symbolic. Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path[:0] = [L.CONTRACT_SYNTHESIS, os.path.join(HERE, "fixtures")]
os.environ.setdefault("VP_TARGET", "pair_extent")
import materialize as M                                                 # noqa: E402
import harness_check as HC                                              # noqa: E402
import gtoy                                                             # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:600]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

TMP = tempfile.mkdtemp(prefix="vp_test_pair_extent_")
td, T = gtoy.make(TMP, name="pair_extent")
d = json.load(open(os.path.join(T, "carve.json")))
def region(rid, data, ptrs, unres=()):
    return {"id": rid, "role": "other", "base_addr": str(0x4000000 + 0x100000 * rid), "size": len(data),
            "alloc_size": len(data), "alloc_kind": "heap",
            "bytes_inline": data.hex(), "pointers": ptrs, "unresolved_pointers": [{"off": o} for o in unres],
            "functions": []}
w = lambda v: int(v).to_bytes(8, "little")
base = [r for r in d["regions"] if int(r["id"]) in (0, 1)]
d["regions"] = base + [
    region(2, w(0) + w(5), [{"off": 0, "to_region": 0, "to_off": 0}]),            # {data, len=5}: the pair
    region(3, w(0) + w(9), [{"off": 0, "to_region": 0, "to_off": 0}]),            # len 9 past the 8-byte object
    region(4, w(0) + w(5), [{"off": 0, "to_region": 0, "to_off": 4}]),            # pointer into the middle
    region(5, w(0) + w(0), [{"off": 0, "to_region": 0, "to_off": 0}, {"off": 8, "to_region": 0, "to_off": 0}]),
    region(6, w(0) + w(3), [{"off": 0, "to_region": 0, "to_off": 0}], unres=(8,)),
]
json.dump(d, open(os.path.join(T, "carve.json"), "w"))
c = M.Carve.load(T)
check("the fixture's target object is region 0 of 8 bytes", c.target_region == 0 and M.object_size(c) == 8,
      (c.target_region, M.object_size(c)))

print("[pair_extent_rules]")
r = M.pair_extent_rules(c)
want = {"region": 2, "off": 8, "width": 8, "max": 8, "rule": "pair extent"}
check("the length beside a pointer to the object's start is bounded at the object's extent", want in r, r)
check("a value past the extent is no such length", not any(x["region"] == 3 for x in r), r)
check("a pointer into the middle of the object makes no pair", not any(x["region"] == 4 for x in r), r)
check("a pointer word after the pointer is no length", not any(x["region"] == 5 for x in r), r)
check("nor an unresolved pointer word", not any(x["region"] == 6 for x in r), r)
check("gtoy's own struct S {len, buf, ext}: ext is an unresolved pointer, no rule", not any(x["region"] == 1 for x in r), r)
check("the target object's own words make no rule", not any(x["region"] == 0 for x in r), r)

print("[with_pair_extent]")
plan = {"extent_rules": [{"region": 2, "off": 8, "width": 8, "max": 5, "rule": "length"}]}
M.with_pair_extent(c, plan)
check("an earlier rule's location keeps that rule", plan["extent_rules"] == [{"region": 2, "off": 8, "width": 8,
      "max": 5, "rule": "length"}], plan)
plan = {}
M.with_pair_extent(c, plan)
check("a plan with no rule gets the pair's", plan.get("extent_rules") == [want], plan)

print("[tool_bounds: the harness that widens the length's top byte]")
c.carried = {"extent_rules": [want]}
tb = HC.tool_bounds(c, "", {(2, 15)})
line = tb[0]["line"] if tb else ""
check("the tool adds the bound line", len(tb) == 1 and "+ 8, 8); klee_assume(vp_c <= 8ULL)" in line
      and "pair extent bound" in line, tb)
check("none where the draft already holds the line", HC.tool_bounds(c, line, {(2, 15)}) == [])
check("none where no byte of the word is symbolic", HC.tool_bounds(c, "", {(2, 0)}) == [])
txt = "void vp_harness_setup(void)\n{\n    unsigned char *vp_r2 = 0;\n}\n"
try:
    out = HC.with_tool_bounds(txt, tb)
    check("with_tool_bounds places the line in the setup", "klee_assume(vp_c <= 8ULL)" in out, out)
except Exception as e:
    check("with_tool_bounds places the line in the setup", False, f"{type(e).__name__}: {e}")

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
