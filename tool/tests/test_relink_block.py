#!/usr/bin/env python3
"""A word the carve left unresolved that points into a block added after the scan is a pointer.

  callee_block_region makes the block behind a recorded callee's interior result the target region
  (F reads priv->obj_cache[enumtag].obj_data and hands it to such a callee). The scan runs before that,
  so the word in the carve that points into the block is unresolved. It becomes a pointer to the new
  region (one past its end too); other words stay unresolved.

Host only. Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture                                                         # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


lo = 0x616000000f80
regions = [{"id": 0, "role": "target", "base_addr": str(0x619000000080), "size": 64, "alloc_size": 64,
            "alloc_kind": "heap", "ownership": True, "shadow_span": 64, "global_name": "card",
            "_bytes_hex": "00" * 64, "pointers": [{"off": 8, "to_region": 1, "to_off": 0}],
            "unresolved_pointers": []},
           {"id": 1, "role": "path", "base_addr": str(0x61f000000080), "size": 256, "alloc_size": 256,
            "alloc_kind": "heap", "ownership": True, "shadow_span": 256, "global_name": None,
            "_bytes_hex": "00" * 256, "pointers": [],
            "unresolved_pointers": [{"off": 136, "addr": str(lo), "reason": "off-criteria"},
                                    {"off": 144, "addr": str(lo + 602), "reason": "off-criteria"},
                                    {"off": 456, "addr": str(0x606000000010), "reason": "off-criteria"}]}]
ret = (lo + 4).to_bytes(8, "little").hex()
records = {"find_tag": [{"seq": 0, "line": 1050, "ret": ret, "writes": [],
                         "block": {"size": 602, "off": 4, "hex": "ab" * 598}}]}
rid = capture.callee_block_region(regions, {"region_lo": lo, "region_hi": lo + 602}, records)
check("the returned block is the target region", rid == 2 and regions[2]["size"] == 602, rid)
p = regions[1]["pointers"]
check("priv's obj_data word (and a one-past word) now point to it",
      {(x["off"], x["to_region"], x["to_off"]) for x in p} == {(136, 2, 0), (144, 2, 602)}, p)
check("an unrelated word stays unresolved",
      [u["off"] for u in regions[1]["unresolved_pointers"]] == [456], regions[1]["unresolved_pointers"])
check("the other region's pointers are unchanged", regions[0]["pointers"] == [{"off": 8, "to_region": 1, "to_off": 0}])

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
