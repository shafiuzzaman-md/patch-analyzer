#!/usr/bin/env python3
"""test_report_located_object.py -- M's object is the one the report locates, and the access's own where the report names a neighbour.

Where the carved target region is a span of read-only data and the report's object is a string literal inside it,
a carve loads split at the object the report locates (materialize.report_span: P bytes right of an N-byte object
puts it at fault - P - N), the rest an ordinary region, and a candidate's carve is split alike
(own_harness._own_split). Where the report names the chunk nearest an access that lies before another heap block
and no region holds that chunk, the heap block the criteria's target rule carved apart from it is the target,
the chunk the reported neighbour (capture.build_carve_json).
Ends with ALL TESTS PASSED."""
import copy, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize, capture                                                     # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


BASE = 6088960


def span_carve(side="right", past=0, size=1, fault=BASE + 545, rsize=545):
    raw = bytes(range(256)) * 3
    return {"format": "carve/v1", "target": "t", "target_region": 0,
            "crash": {"kind": "global-buffer-overflow", "access_bytes": 1, "write": False, "side": side,
                      "object_size": size, "past_bytes": past, "object_kind": "global", "object_name": "<string literal>"},
            "regions": [{"id": 0, "role": "target", "base_addr": str(BASE), "size": rsize, "alloc_size": None,
                         "alloc_kind": "unknown", "ownership": False, "shadow_span": rsize, "truncated": False,
                         "global_name": "path", "read_only": True, "bytes_inline": raw[:rsize].hex(), "bytes_file": None,
                         "pointers": [{"off": 0, "to_region": 0, "to_off": 112}, {"off": 16, "to_region": 0, "to_off": 112}],
                         "unresolved_pointers": [], "functions": []}],
            "args": [{"index": 0, "name": "path", "kind": "ptr", "to_region": 0, "to_off": 544}],
            "faulting": {"fault_addr": str(fault), "in_region": None, "in_region_off": None}}


print("[the report locates its object inside a wider carved span]")
d = tempfile.mkdtemp(prefix="vp_test_report_located_object_")
c = materialize.narrow_to_report(materialize.Carve(span_carve(), d))
sp = c.d.get("split") or {}
check("split at the report's object: offset 544, 1 byte, by the report",
      sp.get("by") == "report" and sp.get("off") == 544 and sp.get("size") == 1 and sp.get("region_size") == 545, sp)
t = c.regions[c.target_region]
check("the target is that byte, at its own address, read-only as before",
      int(t["size"]) == 1 and int(t["base_addr"]) == BASE + 544 and t.get("read_only"), t)
check("the target keeps the object's own byte", c.region_bytes(c.target_region) == bytes([544 % 256]),
      c.region_bytes(c.target_region))
a = c.d["args"][0]
check("the argument into the object points at the sink's offset 0", (a["to_region"], a["to_off"]) == (0, 0), a)
blk = c.regions[sp["block_region"]]
check("the rest stays an ordinary region with its pointer words into itself",
      [(p["off"], p["to_region"], p["to_off"]) for p in blk["pointers"]]
      == [(0, sp["block_region"], 112), (16, sp["block_region"], 112)], blk["pointers"])
check("the sink object is the report's size", materialize.object_size(c) == 1, materialize.object_size(c))
check("loading it again does not split again", materialize.narrow_to_report(c) is c)
for name, kw in (("an object at the region's start keeps the old cut", dict(fault=BASE + 1)),
                 ("an object the region does not hold is left alone", dict(fault=BASE + 900)),
                 ("a region of the object's size is left alone", dict(rsize=1, fault=BASE + 1))):
    cc = materialize.narrow_to_report(materialize.Carve(span_carve(**kw), d))
    check(name, not cc.d.get("split"), cc.d.get("split"))
cl = materialize.narrow_to_report(materialize.Carve(span_carve(side="left", past=4, size=56, fault=BASE + 96), d))
check("P bytes to the left of the object puts it at fault + P",
      (cl.d.get("split") or {}).get("off") == 100 and (cl.d.get("split") or {}).get("size") == 56, cl.d.get("split"))

print("[a candidate's carve is split as the contract's]")
import own_harness                                                              # noqa: E402
pd = span_carve()
pd["target_region"] = None
got = own_harness._own_split(c.d, copy.deepcopy(pd), d)
check("same offset, same block id", got["split"]["off"] == 544 and got["split"]["block_region"] == sp["block_region"]
      and got["target_region"] == 0, got.get("split"))
bad = span_carve(rsize=600)
try:
    own_harness._own_split(c.d, bad, d)
    check("a span of another size is not aligned", False, "no NotOwn")
except own_harness.NotOwn:
    check("a span of another size is not aligned", True)

print("[the report names the chunk nearest an access off its own object]")
LO = 0x6030000004c0


def reg(i, role, base, size):
    return {"id": i, "role": role, "base_addr": str(base), "size": size, "alloc_size": size, "alloc_kind": "heap",
            "ownership": True, "shadow_span": size, "global_name": "c", "_bytes_hex": "00" * size,
            "pointers": [], "unresolved_pointers": []}


report = {"kind": "heap-buffer-overflow", "file": "f.c", "line": 293, "access_bytes": 1, "write": False,
          "side": "left", "object_size": 27, "past_bytes": 1, "object_kind": "heap", "region_lo": LO,
          "region_hi": LO + 27, "fault_addr": LO - 1}
regions = [reg(0, "arg", 0x603000000100, 216), reg(1, "target", LO + 0x90, 31)]
crit = [{"root": {"param": 0}, "hops": [{"off": 144, "size": 216}], "object": {"size": 8}, "role": "target", "why": "index"}]
doc = capture.build_carve_json("t", "f", "/src/f.c", "img", "clang", report, copy.deepcopy(regions),
                               [{"index": 0, "name": "c", "kind": "ptr", "to_region": 0, "to_off": 0}], 1, criteria=crit)
check("the access's own block is the target", doc["target_region"] == 1, doc["target_region"])
check("the reported chunk is recorded as a neighbour, the sink sized by the block",
      (doc["crash"].get("reported_object") or {}).get("size") == 27 and doc["crash"]["object_size"] == 31, doc["crash"])
inside = dict(report, fault_addr=LO + 10)
doc = capture.build_carve_json("t", "f", "/src/f.c", "img", "clang", inside, copy.deepcopy(regions),
                               [{"index": 0, "name": "c", "kind": "ptr", "to_region": 0, "to_off": 0}], 1, criteria=crit)
check("a fault inside the reported chunk leaves no target (the chunk is M's)", doc["target_region"] is None,
      doc["target_region"])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
