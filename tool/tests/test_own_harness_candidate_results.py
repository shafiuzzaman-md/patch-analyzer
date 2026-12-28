#!/usr/bin/env python3
"""The own harness keeps the candidate's own results where two runs of the vulnerable program differ only in
addresses, and sizes its object by the allocation where the carve holds a prefix of it (a
candidate that passes pixCreate depth 8 gets a larger pix in its run).

1. noise(): a record two runs of the vulnerable program differ on only by where a block lies is not the
   environment's; one whose value differs (a clock) is.
2. denoise(): the candidate keeps its own record of the first kind and takes the contract's for the second.
3. align() and own_extent(): the candidate's object is its allocation's recorded size where the carve holds a
   prefix; an object carved whole keeps its carved size.

Ends with ALL TESTS PASSED.
"""
import json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_own_harness_candidate_results_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
import materialize, own_harness as OH                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def word(v):
    return int(v).to_bytes(8, "little").hex()


def region(rid, base, raw, name, **kw):
    return dict({"id": rid, "role": "target", "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
                 "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
                 "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
                 "unresolved_pointers": [], "functions": []}, **kw)


def carve(data, pix, depth, alloc, clock, with_object=True, window=16):
    """A run of F: make(depth) returns a 16-byte pix whose word 8 points at its data, data() returns the data (a
    block of `alloc` bytes, the carve holds its first `window`), now() returns a clock."""
    regs = [region(0, 0x61a000000080, bytes(8), "tif")]
    if with_object:
        regs.append(region(1, data, bytes(window), None, alloc_size=alloc, truncated=alloc > window,
                           callee={"name": "data", "seq": 0}))
    recs = {"make": [{"seq": 0, "line": 3, "args": {"0": depth.to_bytes(4, "little").hex()}, "ret": word(pix),
                      "writes": [], "block": {"size": 16, "hex": depth.to_bytes(8, "little").hex() + word(data)}}],
            "data": [{"seq": 0, "line": 4, "ret": word(data), "writes": [],
                      "block": {"size": alloc, "hex": bytes(window).hex()}}],
            "now": [{"seq": 0, "line": 5, "ret": clock.to_bytes(4, "little").hex(), "writes": []}]}
    return {"format": "carve/v1", "target": "t172", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
            "crash": {"kind": "heap-buffer-overflow", "object_size": alloc}, "regions": regs,
            "args": [{"index": 0, "name": "tif", "kind": "ptr", "to_region": 0, "to_off": 0}],
            "target_region": 1, "faulting": {"fault_addr": str(data + alloc), "in_region": None, "in_region_off": None},
            "calls": {"ids": {"make": 0, "data": 1, "now": 2}, "records": recs}}


def lay(d, vul, again, cand):
    os.makedirs(d)
    for sub, c in (("", vul), ("own__vul_again", again), ("own_cand", cand)):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
        with open(os.path.join(d, sub, "carve.json"), "w") as fh:
            json.dump(c, fh)


class T:
    def __init__(self, d):
        self.directory = d


print("[a prefix of the object carved: two runs place the blocks apart, the candidate's are larger]")
d = os.path.join(TMP, "prefix")
lay(d, carve(0x7f348b6d0800, 0x606000000020, 4, 32, 0x11),
    carve(0x7f8ce91d0800, 0x606000000020, 4, 32, 0x12),
    carve(0x7fef290ca800, 0x606000000020, 8, 64, 0x13, with_object=False))
vc = materialize.Carve.load(d)
nz = OH.noise(T(d), vc)
check("a record that differs only by where a block lies is not the environment's; the clock's is",
      nz is not None and nz["records"] == {("now", 0)}, nz)
pc = OH.align(vc, os.path.join(d, "own_cand"))
r1 = pc.regions[1]
check("the candidate's object: the allocation its run recorded, the carve a prefix of it",
      int(r1["alloc_size"]) == 64 and int(r1["size"]) == 16 and r1["truncated"] is True
      and int(r1["base_addr"]) == 0x7fef290ca800, {k: r1.get(k) for k in ("size", "alloc_size", "truncated", "base_addr")})
dn = OH.denoise(vc, pc, nz)
recs = dn.d["calls"]["records"]
check("the candidate keeps its own pix and its own data block", recs["make"][0]["args"] == {"0": "08000000"}
      and recs["make"][0]["block"]["hex"].startswith("08") and recs["data"][0]["block"]["size"] == 64
      and recs["data"][0]["ret"] == word(0x7fef290ca800), recs["make"][0])
check("and takes the contract's clock", recs["now"][0]["ret"] == "11000000", recs["now"][0])
check("its data result is a pointer into its object", materialize._region_at(dn, 0x7fef290ca800) == (1, 0))
check("the own extent is the shared one shifted by the allocations' difference",
      OH.own_extent(T(d), vc, dn, 32, "", TMP, None) == 64, OH.own_extent(T(d), vc, dn, 32, "", TMP, None))

print("\n[the object carved whole: sized as before]")
d = os.path.join(TMP, "whole")
lay(d, carve(0x7f348b6d0800, 0x606000000020, 4, 16, 0x11),
    carve(0x7f8ce91d0800, 0x606000000020, 4, 16, 0x11),
    carve(0x7fef290ca800, 0x606000000020, 8, 24, 0x11, with_object=False, window=24))
vc = materialize.Carve.load(d)
nz = OH.noise(T(d), vc)
check("no record is the environment's", nz is not None and nz["records"] == set(), nz)
pc = OH.align(vc, os.path.join(d, "own_cand"))
check("the candidate's object is its block, whole", int(pc.regions[1]["size"]) == 24
      and int(pc.regions[1]["alloc_size"]) == 24 and pc.regions[1]["truncated"] is False, pc.regions[1].get("size"))
check("the own extent is shifted by the sizes' difference", OH.own_extent(T(d), vc, pc, 16, "", TMP, None) == 24)

print("\n[words that read as addresses]")
k = OH._rec_key
check("an address in the result, in an argument and in a block's bytes is masked; a value is not",
      k({"seq": 0, "line": 1, "ret": word(0x7f0000001000), "args": {"0": word(0x7f0000002000)},
         "block": {"size": 16, "hex": "07" * 8 + word(0x7f0000003000)}, "rwrites": [{"base": 0x7f0000004000, "off": 4, "hex": "01"}]})
      == k({"seq": 0, "line": 9, "ret": word(0x7e0000001000), "args": {"0": word(0x7e0000002000)},
            "block": {"size": 16, "hex": "07" * 8 + word(0x7e0000003000)}, "rwrites": [{"base": 0x7e0000004000, "off": 4, "hex": "01"}]})
      and k({"seq": 0, "ret": "0100000000000000"}) != k({"seq": 0, "ret": "0200000000000000"})
      and k({"seq": 0, "ret": "01000000"}) != k({"seq": 0, "ret": "02000000"}))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
