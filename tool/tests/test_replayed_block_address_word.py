#!/usr/bin/env python3
"""An address word of a replayed block is not an input location.

The address words of a replayed block hold heap addresses of the check build, different in every run. Unmasked,
each of their bytes is an input location unless two runs agree on it.

1. recorded_words: the address words of the PoC run's block, by the harness's replay names.
2. input_locations: with the names those words are masked; a data byte that follows the input still counts.
3. two runs that agree on an address byte by chance give the same locations for the draft and the agent.
4. check() passes each harness's own names.

Ends with ALL TESTS PASSED.
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis")] + [SRC]
import harness_check as H                                               # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


def word(v):
    return int(v).to_bytes(8, "little")


class Carve:
    """The fields input_locations reads."""
    def __init__(self, block):
        self.regions = {}
        self.d = {"args": [], "calls": {"records": {
            "read_ahead": [{"seq": 0, "ret": word(0x612000000100).hex()}],
            "parse_file_info": [{"seq": 0, "ret": word(0x6120000007c0).hex(), "block": {"hex": block.hex()}}]}}}


# parse_file_info's block as the PoC run left it: addresses at 0, 8 and 24, data at 16 and 32
REC = word(0x612000000640) + word(0x612000000640) + word(7) + word(0x6030000001c0) + word(0x2a)
NAMES = ["read_ahead", "parse_file_info"]
carve = Carve(REC)


def run(heap, data=7, tail=0x2a):
    """A check run's dump: the block with this run's heap addresses."""
    blk = word(heap + 0xb0) + word(heap + 0xb0) + word(data) + word(heap + 0x4d0) + word(tail)
    return {"args": {}, "regs": {}, "rets": [], "retb": {(1, 0): blk}}


print("[1. recorded_words]")
w = H.recorded_words(carve, NAMES, 1, 0)
check("the address words of the PoC run's block", w == set(range(0, 16)) | set(range(24, 32)), sorted(w))
check("a call with no block has none", H.recorded_words(carve, NAMES, 0, 0) == set())
check("a call the PoC run did not make has none", H.recorded_words(carve, NAMES, 1, 5) == set())
check("an index past the names has none", H.recorded_words(carve, NAMES, 2, 0) == set())
check("no names, no carve: none", H.recorded_words(carve, None, 1, 0) == set()
      and H.recorded_words(None, NAMES, 1, 0) == set() and H.recorded_words(carve, [], 1, 0) == set())

print("[2. input_locations]")
a, b = run(0x234ff600), run(0x126ec600)
old = H.input_locations(a, b, carve=carve)
check("without the names the addresses are locations, as before", any(x[0] == "retb" for x in old), sorted(old)[:4])
check("with the names no address byte is one", H.input_locations(a, b, carve=carve, names=NAMES) == set(),
      sorted(H.input_locations(a, b, carve=carve, names=NAMES))[:4])
b2 = run(0x126ec600, data=9, tail=0x2b)
got = H.input_locations(a, b2, carve=carve, names=NAMES)
check("a data byte that follows the input still is", got == {("retb", 1, 0, 16), ("retb", 1, 0, 32)}, sorted(got))
hi = {"args": {}, "regs": {}, "rets": [], "retb": {(1, 0): REC}}
hi2 = {"args": {}, "regs": {}, "rets": [], "retb": {(1, 0): REC[:16] + word(8) + REC[24:]}}
check("a block with the PoC run's own addresses reads as before",
      H.input_locations(hi, hi2, carve=carve) == H.input_locations(hi, hi2, carve=carve, names=NAMES)
      == {("retb", 1, 0, 16)})

print("[3. two runs that agree on a byte by chance]")
# the agent's two heaps agree on byte 2 of every address, the draft's on none
d0, d1 = run(0x3deac600), run(0x3a188600)
g0, g1 = run(0x1475b600), run(0x2775c600)
pinned_old = H.input_locations(d0, d1, carve=carve) - H.input_locations(g0, g1, carve=carve)
check("before: bytes pinned by nothing the harness does", bool(pinned_old), sorted(pinned_old)[:4])
pinned = (H.input_locations(d0, d1, carve=carve, names=NAMES)
          - H.input_locations(g0, g1, carve=carve, names=NAMES))
check("now: none", pinned == set(), sorted(pinned)[:4])

print("[4. the wiring]")
src = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
check("the draft's locations are read with the draft's names",
      re.search(r"locs_d = input_locations\([^\n]*\n\s*names=replay_names\(draft_text\)\)", src) is not None)
check("the agent's with its own", "carve=carve, names=names)" in src)
check("C2 reads the same words of the recorded block", "words = materialize.opaque_words(want) | materialize.opaque_words(b)" in src)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
