#!/usr/bin/env python3
"""The domain lock compares a replayed call's locations by callee, not by index in vp_rr_names.

The draft replays find, init and mech, each return fed from the input. The agent drops init from vp_rr_names (its
own code runs), which moves mech from index 2 to index 1.

No build. Ends with ALL TESTS PASSED.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "contract_synthesis"))
sys.path.insert(0, os.path.join(SRC, "common"))
import harness_check as H

fails = []


def check(name, cond, detail=""):
    print(("  ok:   " if cond else "  FAIL: ") + name + ("" if cond else "   " + str(detail)[:300]))
    if not cond:
        fails.append(name)


def block(rets, regs=None, outs=()):
    return {"args": {}, "regs": regs or {}, "rets": list(rets), "outs": list(outs), "reached_F": True}


def locs(rets0, rets1, regs0=None, regs1=None, outs0=(), outs1=()):
    return H.input_locations(block(rets0, regs0, outs0), block(rets1, regs1, outs1))


ND = ["find", "init", "mech"]
NA = ["find", "mech"]
# the draft: the three returns follow the input, and so does region 1 offset 0
D = locs([(0, 0, 1), (1, 0, 0), (2, 0, 1)], [(0, 0, 0xa4), (1, 0, 0xa5), (2, 0, 0xa4)],
         {1: (0x1000, b"\x06")}, {1: (0x1000, b"\xa3")})
check("the draft's locations: three returns and one region byte",
      D == {("ret", 0, 0), ("ret", 1, 0), ("ret", 2, 0), (1, 0)}, sorted(D, key=str))

print("[1. a replay drop]")
A = locs([(0, 0, 1), (1, 0, 1)], [(0, 0, 0xa4), (1, 0, 0xa4)], {1: (0x1000, b"\x06")}, {1: (0x1000, b"\xa3")})
check("by index the drop reads as a pinned location (the defect)", sorted(D - A, key=str) == [("ret", 2, 0)],
      sorted(D - A, key=str))
check("by callee nothing is pinned", H.pinned_locations(D, ND, A, NA) == [], H.pinned_locations(D, ND, A, NA))

print("[2. a pin beside the drop]")
A = locs([(0, 0, 1), (1, 0, 1)], [(0, 0, 0xa4), (1, 0, 1)], {1: (0x1000, b"\x06")}, {1: (0x1000, b"\xa3")})
check("by index two locations read as pinned, under the draft's indices",
      sorted(D - A, key=str) == [("ret", 1, 0), ("ret", 2, 0)], sorted(D - A, key=str))
check("by callee mech's pinned return is named", H.pinned_locations(D, ND, A, NA) == [("ret", "mech", 0)],
      H.pinned_locations(D, ND, A, NA))
A = locs([(0, 0, 1), (1, 0, 1)], [(0, 0, 0xa4), (1, 0, 0xa4)], {1: (0x1000, b"\x06")}, {1: (0x1000, b"\x06")})
check("a pinned region byte is still reported", H.pinned_locations(D, ND, A, NA) == [(1, 0)],
      H.pinned_locations(D, ND, A, NA))

print("[3. no drop]")
A = locs([(0, 0, 1), (1, 0, 0), (2, 0, 1)], [(0, 0, 0xa4), (1, 0, 0), (2, 0, 0xa4)],
         {1: (0x1000, b"\x06")}, {1: (0x1000, b"\xa3")})
check("a still replayed callee whose return no longer follows the input is pinned",
      H.pinned_locations(D, ND, A, ND) == [("ret", "init", 0)], H.pinned_locations(D, ND, A, ND))
check("the draft against itself", H.pinned_locations(D, ND, D, ND) == [])
A2 = {("ret", 1, 0), ("ret", 0, 0), ("ret", 2, 0), (1, 0)}
check("the same callees in another order", H.pinned_locations(D, ND, A2, ["init", "find", "mech"]) == [])

print("[4. a returned block and written bytes]")
Db = {("retb", 1, 0, 4), ("out", 2, 0, 1, 0), ("retb", 2, 0, 8)}
check("the dropped callee's block is not counted, a later callee's is matched by name",
      H.pinned_locations(Db, ND, {("out", 1, 0, 1, 0), ("retb", 1, 0, 8)}, NA) == [])
check("a later callee's pinned block byte is named",
      H.pinned_locations(Db, ND, {("out", 1, 0, 1, 0)}, NA) == [("retb", "mech", 0, 8)],
      H.pinned_locations(Db, ND, {("out", 1, 0, 1, 0)}, NA))
check("an index outside vp_rr_names is kept as it is",
      H.pinned_locations({("ret", 7, 0)}, ND, set(), NA) == [("ret", 7, 0)])

print("[5. check() uses it]")
src = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
check("check() takes the pinned locations from pinned_locations",
      "pinned = pinned_locations(locs_d, replay_names(draft_text), locs_a, names)" in src and "sorted(locs_d - locs_a" not in src)

print()
print("ALL TESTS PASSED" if not fails else "FAILED: %s" % fails)
sys.exit(1 if fails else 0)
