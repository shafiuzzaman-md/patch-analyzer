#!/usr/bin/env python3
"""C2 compares a call's block and written bytes with the state the draft restores.

A line buffer is returned by rcfg_realloc call 0 and filled by rcfg_fgets call 0; the carve takes the
region's bytes at the second call. The draft lays the region in that state, and C2 accepts the draft.

1. a returned block: a byte passes where it holds the carved byte of a region captured at another call.
2. a written run inside a word that points to a block the call wrote through that argument is a relocated pointer.

Ends with ALL TESTS PASSED.
"""
import os, sys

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


BUF, FRESH, FILLED = 0x611000000040, b"\xbe" * 32, b"\x00\x00" + b"\xbe" * 30
NAMES = ["rcfg_fgets", "rcfg_fopen", "rcfg_realloc"]


class Carve:
    """The fields compare_calls reads, from shortened records."""
    target_region = 2

    def __init__(self, callee={"name": "rcfg_fgets", "seq": 0}):
        self.regions = {2: dict({"base_addr": str(BUF), "size": 32}, **({"callee": callee} if callee else {}))}
        self.d = {"args": [], "calls": {"records": {
            "rcfg_realloc": [{"seq": 0, "ret": word(BUF).hex(), "block": {"size": 32, "hex": FRESH.hex()}}],
            "rcfg_fgets": [{"seq": 0, "ret": word(BUF).hex(), "block": {"size": 32, "hex": FILLED.hex()},
                            "writes": [{"arg": 0, "off": 0, "hex": "0000"}, {"arg": 2, "off": 0, "hex": "98"},
                                       {"arg": 2, "off": 9, "hex": "29"}, {"arg": 2, "off": 12, "hex": "1062"},
                                       {"arg": 2, "off": 65, "hex": "39"}, {"arg": 2, "off": 68, "hex": "1062"}],
                            "blocks": [{"arg": 2, "off": 8, "size": 16, "hex": "00" * 16, "addr": 0x621000002900}]}],
            "rcfg_fopen": [{"seq": 0, "ret": word(0x616000000380).hex(), "block": {"size": 16, "hex": "88" * 16}}]}}}

    def region_bytes(self, rid):
        return FILLED


def got(realloc_blk=FILLED, fgets_blk=FILLED, outs=()):
    base = 0x1e4d578
    return {"args": {}, "regs": {2: (base, FILLED)}, "rets": [(2, 0, base), (0, 0, base)],
            "retb": {(2, 0): realloc_blk, (0, 0): fgets_blk}, "outs": list(outs)}


print("[1. a returned block]")
r = H.compare_calls(Carve(), got(), NAMES)
check("rcfg_realloc returns the region in its carved state: accepted", r["ok"], r)
r = H.compare_calls(Carve(), got(realloc_blk=FRESH), NAMES)
check("and in the state its own call recorded", r["ok"], r)
r = H.compare_calls(Carve(), got(realloc_blk=b"\x41" + FILLED[1:]), NAMES)
check("a byte that is neither is refused",
      r["failures"] == ["C2: rcfg_realloc call 0 returned a block whose byte 0 is 0x41, the PoC run's block has 0xbe"], r)
r = H.compare_calls(Carve(), got(fgets_blk=FRESH), NAMES)
check("the call the region was captured at keeps its own block",
      r["failures"] == ["C2: rcfg_fgets call 0 returned a block whose byte 0 is 0xbe, the PoC run's block has 0x00"], r)
r = H.compare_calls(Carve(callee=None), got(), NAMES)
check("a region captured at entry: as before", len(r["failures"]) == 1 and "rcfg_realloc call 0" in r["failures"][0], r)
g = got()
g["retb"][(1, 0)] = b"\x88" * 15 + b"\x00"
r = H.compare_calls(Carve(), g, NAMES)
check("a block no region holds: as before",
      r["failures"] == ["C2: rcfg_fopen call 0 returned a block whose byte 15 is 0x00, the PoC run's block has 0x88"], r)

print("[2. bytes written through an argument]")
PTR = [(0, 0, 2, 9, "f6"), (0, 0, 2, 12, "0000")]
SAME = [(0, 0, 0, 0, "0000"), (0, 0, 2, 0, "98"), (0, 0, 2, 65, "39"), (0, 0, 2, 68, "1062")]
r = H.compare_calls(Carve(), got(outs=PTR + SAME), NAMES)
check("runs inside the word at +8, which points to a written block: accepted", r["ok"], r)
r = H.compare_calls(Carve(), got(outs=[(0, 0, 2, 0, "99")]), NAMES)
check("a data byte is still compared",
      r["failures"] == ["C2: rcfg_fgets call 0 wrote 99 through argument 2 at +0, the PoC run's call wrote 98"], r)
r = H.compare_calls(Carve(), got(outs=[(0, 0, 2, 65, "40")]), NAMES)
check("a run in a word no written block is at is still compared", len(r["failures"]) == 1 and "at +65" in r["failures"][0], r)
r = H.compare_calls(Carve(), got(outs=[(0, 0, 0, 0, "4100")]), NAMES)
check("another argument's bytes are still compared", len(r["failures"]) == 1 and "argument 0 at +0" in r["failures"][0], r)
c = Carve()
c.d["calls"]["records"]["rcfg_fgets"][0]["writes"].append({"arg": 2, "off": 14, "hex": "00000000"})
r = H.compare_calls(c, got(outs=[(0, 0, 2, 14, "00000001")]), NAMES)
check("a run that leaves the word is still compared", len(r["failures"]) == 1 and "at +14" in r["failures"][0], r)

print()
if fails:
    print("%d FAILED: %s" % (len(fails), fails))
    sys.exit(1)
print("ALL TESTS PASSED")
