"""test_sized_value_bounded.py -- a value that sized an allocated object is bounded by the recording, not held.

The rule this pins: a constraint never comes from the vulnerable region or from the patch's
own change; it comes from the pre-state or from a summary of the code the boundary cuts. A cut allocator needs
no new facts, because the recording already carries the call's arguments and the size of the block it returned.

The shape: calloc sizes a 4-entry array with g_count. A g_count symbolic over its type's width, while the
carve replays the array at 4 entries, would give STILL CRASHES on counts no run reaches. Bounded at the recorded
value it cannot happen.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "differential_analysis"), os.path.join(SRC, "common")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import extend as E                                                       # noqa: E402


class Carve:
    """Only what alloc_bound reads."""
    def __init__(self, records):
        self.d = {"calls": {"records": records}}


def le(n, w=8):
    return n.to_bytes(w, "little").hex()


print("\n[1.] the shape: calloc(g_count, sz) bounds g_count at its recorded value")

c = Carve({"calloc": [{"seq": 0, "args": {"0": le(4), "1": le(16)}, "block": {"size": 64}}]})
r = E.alloc_bound(c, 4)
check("a bound is found", r is not None, r)
check("the bound is the recorded value, not the type's width", r and r[0] == 4, r)
check("and it says which call justified it", r and "calloc" in r[1] and "64" in r[1], r)
check("it does not bound an unrelated value", E.alloc_bound(c, 7) is None)

print("\n[2.] malloc, where the argument IS the size")

c = Carve({"malloc": [{"seq": 0, "args": {"0": le(256)}, "block": {"size": 256}}]})
r = E.alloc_bound(c, 256)
check("malloc(n) bounds n", r and r[0] == 256, r)

print("\n[3.] a project wrapper is matched as well as the bare name")

for nm in ("xmalloc", "g_malloc0", "yr_calloc", "my_xcalloc"):
    c = Carve({nm: [{"seq": 0, "args": {"0": le(8), "1": le(4)}, "block": {"size": 32}}]})
    check(f"{nm} is recognised", E.alloc_bound(c, 8) is not None, nm)

print("\n[4.] it refuses where the recording does not justify a bound")

c = Carve({"parse_header": [{"seq": 0, "args": {"0": le(4)}, "block": {"size": 64}}]})
check("a non-allocator callee gives no bound", E.alloc_bound(c, 4) is None, "parse_header")

c = Carve({"calloc": [{"seq": 0, "args": {"0": le(4), "1": le(16)}, "block": {"size": 70}}]})
check("a size the value does not divide gives no bound", E.alloc_bound(c, 4) is None, "70 % 4")

c = Carve({"calloc": [{"seq": 0, "args": {"0": le(4), "1": le(16)}}]})
check("a call with no block gives no bound", E.alloc_bound(c, 4) is None)

check("zero is never bounded", E.alloc_bound(Carve({"malloc": [{"args": {"0": le(0)}, "block": {"size": 8}}]}), 0) is None)
check("a negative value is never bounded", E.alloc_bound(Carve({}), -1) is None)

print("\n[5.] it never raises on the shapes a carve can take")

for name, c in (("no calls at all", Carve({})),
                ("records None", Carve(None)),
                ("a record with no args", Carve({"malloc": [{"seq": 0, "block": {"size": 8}}]})),
                ("a record with no seq", Carve({"malloc": [{"args": {"0": le(8)}, "block": {"size": 8}}]})),
                ("an unparsable arg", Carve({"malloc": [{"args": {"0": "zz"}, "block": {"size": 8}}]})),
                ("block not a dict", Carve({"malloc": [{"args": {"0": le(8)}, "block": 8}]})),
                ("an empty record list", Carve({"malloc": []}))):
    try:
        r = E.alloc_bound(c, 8)
        ok, detail = (r is None or (isinstance(r, tuple) and len(r) == 2)), r
    except Exception as e:
        ok, detail = False, "%s: %s" % (type(e).__name__, e)
    check("alloc_bound survives: " + name, ok, detail)

check("a carve with no .d survives", E.alloc_bound(object(), 8) is None)

print("\n[6.] it is consulted only where the existing searches found nothing")

src = open(os.path.join(SRC, "differential_analysis", "extend.py")).read()
check("the argument site calls it in the else of length_bound",
      "else:\n                ab = alloc_bound(carve, int(o[\"captured\"]))" in src, "argument site")
check("the region site calls it only after extent_bound",
      "extent_bound(carve, plan, rid, off, w, bounds) or alloc_bound(carve, val)" in src, "region site")
check("length_bound is untouched", "def length_bound(carve, plan, idx, val, ll=None, fn=None, pointer=False):" in src)
check("the held rule is untouched", "HELD_RULE = (\"held at its PoC value" in src)
check("index_bounds is NOT removed by this script (that is the subtractive step)",
      "def index_bounds(" in src)

print("\n[7.] a bounded value is no longer held")

vals = [{"kind": "bounded", "region": 0, "off": 0, "width": 8, "captured": 4, "bound": 4},
        {"kind": "free", "region": 0, "off": 8, "width": 8, "captured": 9}]
kept, keptargs, held = E.hold_unbounded(vals, [])
check("the bounded one stays symbolic", len(kept) == 1 and kept[0]["kind"] == "bounded", kept)
check("the free one is still held", len(held) == 1 and held[0]["kind"] == "held", held)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
