#!/usr/bin/env python3
"""C1 on a carve whose reported block is split to its object extent (allocator_block_array: the 65,584-byte block of Ghostscript's
own allocator, the 1,840-byte xref array the sink object): the drafts are emitted from the split carve, so the sink is
laid down apart from the block, and an agent round's C1 reads pointer words into the sink against the split carve.
Host only. Ends with ALL TESTS PASSED."""
import os, sys, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize, harness_check as hc, synthesize as S                     # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


BASE, ARG = 0x700000, 0x100000
block = bytes(range(128))
d = {"format": "carve/v1", "target": "toy", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
     "target_region": 0, "crash": {"object_size": 128},
     "object_extent": {"addr": str(BASE + 64), "size": 32, "pointer": "ctx->tbl", "size_expr": "obj_size(ctx->tbl)"},
     "regions": [
         {"id": 0, "role": "target", "base_addr": str(BASE), "size": 128, "alloc_size": 128, "global_name": None,
          "bytes_inline": block.hex(), "bytes_file": None, "pointers": [], "unresolved_pointers": [], "functions": []},
         {"id": 1, "role": "arg", "base_addr": str(ARG), "size": 16, "alloc_size": 16, "global_name": None,
          "bytes_inline": bytes(16).hex(), "bytes_file": None,
          "pointers": [{"off": 0, "to_region": 0, "to_off": 64}, {"off": 8, "to_region": 0, "to_off": 8}],
          "unresolved_pointers": [], "functions": []}],
     "args": [{"index": 0, "name": "ctx", "kind": "ptr", "to_region": 1, "to_off": 0},
              {"index": 1, "name": "entry", "kind": "ptr", "to_region": 0, "to_off": 72}],
     "calls": {"ids": {}, "records": {}}}
whole = materialize.Carve(d, "/nonexistent")
split = materialize.split_carve(whole)
bid = split.d["split"]["block_region"]
SINK, BLK = 0x900000, 0x500000
sink_bytes, hole = block[64:96], bytearray(block)
hole[64:96] = bytes(32)
# the harness emitted from the split carve: the sink apart from the block, the words relocated
got = {"reached_F": True, "partial": [], "args": {0: ARG, 1: SINK + 8},
       "regs": {1: (ARG, bytes(16)), 0: (SINK, sink_bytes), bid: (BLK, bytes(hole))},
       "ptrs": {(1, 0): SINK, (1, 8): BLK + 8}}
r = hc.compare_state(split, got)
check("C1 against the split carve: the words into the relocated sink and into the block pass", r["ok"], r["failures"])
got_whole = {"reached_F": True, "partial": [], "args": {0: ARG, 1: SINK + 8},
             "regs": {1: (ARG, bytes(16)), 0: (BLK, bytes(hole))}, "ptrs": {(1, 0): SINK, (1, 8): BLK + 8}}
r0 = hc.compare_state(whole, got_whole)
check("against the unsplit carve the same state is refused (the defect: 'does not point to region 0 offset 64')",
      not r0["ok"] and any("does not point to region 0 offset 64" in f for f in r0["failures"]), r0["failures"])
bad = dict(got, ptrs={(1, 0): SINK + 16, (1, 8): BLK + 8})
rb = hc.compare_state(split, bad)
check("a word that points elsewhere in the sink is still refused", not rb["ok"]
      and any("does not point to region 0 offset 0" in f for f in rb["failures"]), rb["failures"])
bad2 = dict(got, args={0: ARG, 1: SINK + 16})
rb2 = hc.compare_state(split, bad2)
check("an argument into the sink at the wrong offset is still refused", not rb2["ok"]
      and any("argument 1 (entry)" in f for f in rb2["failures"]), rb2["failures"])
# the proposer gives the agent's rounds the split carve once a round has split the block
P = types.SimpleNamespace(extent_split=True)
ac = S.CarveProposer._agent_carve(P, whole)
check("after a split round the agent's carve is the split one", bool(ac.d.get("split")) and ac.d["split"]["off"] == 64,
      ac.d.get("split"))
P2 = types.SimpleNamespace()
check("without a split round the carve is as loaded", S.CarveProposer._agent_carve(P2, whole) is whole)
check("an already split carve is not split again", S.CarveProposer._agent_carve(P, split) is split)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
