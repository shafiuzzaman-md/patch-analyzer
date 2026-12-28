#!/usr/bin/env python3
"""The candidate side on a carve whose reported block was split to its object extent (allocator_block_array: the program
allocator's block, the xref array the sink object): H was emitted from the split carve, so the own capture is split
alike (its own extent, the contract's block id) and aligned with it, and the candidate-side edit's C1 (own_edit.g_check)
reads pointer words against the split carve. Host only. Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize, harness_check as hc, own_harness as OH                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


BASE, ARG = 0x700000, 0x100000


def raw(block, ext_off, ext_size, ptr_to=64, ext=True):
    d = {"format": "carve/v1", "target": "toy", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
         "target_region": 0, "crash": {"object_size": 128},
         "regions": [
             {"id": 0, "role": "target", "base_addr": str(BASE), "size": 128, "alloc_size": 128, "global_name": None,
              "bytes_inline": block.hex(), "bytes_file": None, "pointers": [], "unresolved_pointers": [],
              "functions": []},
             {"id": 1, "role": "arg", "base_addr": str(ARG), "size": 16, "alloc_size": 16, "global_name": None,
              "bytes_inline": bytes(16).hex(), "bytes_file": None,
              "pointers": [{"off": 0, "to_region": 0, "to_off": ptr_to}, {"off": 8, "to_region": 0, "to_off": 8}],
              "unresolved_pointers": [], "functions": []}],
         "args": [{"index": 0, "name": "ctx", "kind": "ptr", "to_region": 1, "to_off": 0},
                  {"index": 1, "name": "entry", "kind": "ptr", "to_region": 0, "to_off": ext_off + 8}],
         "calls": {"ids": {}, "records": {}}}
    if ext:
        d["object_extent"] = {"addr": str(BASE + ext_off), "size": ext_size, "region": 0, "off": ext_off,
                              "pointer": "ctx->tbl", "size_expr": "obj_size(ctx->tbl)"}
    return d


tmp = tempfile.mkdtemp(prefix="vp_own_split_")
block = bytes(range(128))
cdir, odir, odir2 = (os.path.join(tmp, x) for x in ("contract", "own_cand", "own_noext"))
for d in (cdir, odir, odir2):
    os.makedirs(d)
json.dump(raw(block, 64, 32), open(os.path.join(cdir, "carve.json"), "w"))
pblock = bytearray(block)
pblock[70] = 0xee                                    # the candidate's run: one byte of the sink differs
json.dump(raw(bytes(pblock), 64, 32), open(os.path.join(odir, "carve.json"), "w"))
json.dump(raw(bytes(pblock), 64, 32, ext=False), open(os.path.join(odir2, "carve.json"), "w"))

T = types.SimpleNamespace(object_extent={"object_size": 32})
v = OH.contract_carve(T, cdir)
check("the contract's carve is the split one H was emitted from", bool(v.d.get("split")) and v.regions[0]["size"] == 32,
      v.d.get("split"))
check("without an extent in the target the carve is as loaded",
      not OH.contract_carve(types.SimpleNamespace(object_extent={}), cdir).d.get("split"))
try:
    p = OH.align(v, odir)
    err = None
except OH.NotOwn as e:
    p, err = None, str(e)
check("the candidate's own capture aligns with the split carve (was: 'not aligned')", p is not None, err)
if p is not None:
    bid = v.d["split"]["block_region"]
    check("its regions are the contract's ids (sink, arg, block)", sorted(p.regions) == sorted(v.regions),
          (sorted(p.regions), sorted(v.regions)))
    check("the candidate's sink byte is read at the sink's offset", p.materialized_bytes(0)[6] == 0xee
          and v.materialized_bytes(0)[6] == block[70], p.materialized_bytes(0)[:8].hex())
    check("the block is the hole, as the contract's", p.materialized_bytes(bid) == v.materialized_bytes(bid))
    check("no pointer fix-ups: the words point where the contract's do", not p.own_fixups, p.own_fixups)
    # own_edit.g_check's C1, against the aligned split carve (pcarve or vcarve)
    SINK, BLK = 0x900000, 0x500000
    hole = bytearray(block)
    hole[64:96] = bytes(32)
    got = {"reached_F": True, "partial": [], "args": {0: ARG, 1: SINK + 8},
           "regs": {1: (ARG, bytes(16)), 0: (SINK, bytes(pblock[64:96])), bid: (BLK, bytes(hole))},
           "ptrs": {(1, 0): SINK, (1, 8): BLK + 8}}
    r = hc.compare_state(p, got)
    check("C1 on the candidate's split carve passes the relocated sink", r["ok"], r["failures"])
    bad = dict(got, ptrs={(1, 0): SINK + 16, (1, 8): BLK + 8})
    rb = hc.compare_state(p, bad)
    check("a word pointing elsewhere is still refused", not rb["ok"]
          and any("does not point to region 0 offset 0" in f for f in rb["failures"]), rb["failures"])
try:
    OH.align(v, odir2)
    e2 = None
except OH.NotOwn as e:
    e2 = str(e)
check("a candidate run without its own extent is refused, with the reason", e2 is not None
      and "no extent of its own" in e2, e2)
unsplit = materialize.Carve.load(cdir)
try:
    OH.align(unsplit, odir)
    e3 = None
except OH.NotOwn as e:
    e3 = str(e)
check("an unsplit contract carve with an extent is still not aligned", e3 is not None and "not aligned" in e3, e3)
# allocator_block_array: a candidate's own capture names no target region (its PoC run does not fault on the object);
# the block holding its own extent is the target
odir3 = os.path.join(tmp, "own_notarget")
os.makedirs(odir3)
r3 = raw(bytes(pblock), 64, 32)
r3["target_region"] = None
r3["regions"][0]["role"] = "arg"
json.dump(r3, open(os.path.join(odir3, "carve.json"), "w"))
try:
    a3 = OH.align(v, odir3); why3 = None
except OH.NotOwn as e:
    a3, why3 = None, str(e)
check("an own capture without a target region aligns on the block its extent sits in", a3 is not None, why3)
r4 = dict(r3, object_extent=dict(r3["object_extent"], region=1))
odir4 = os.path.join(tmp, "own_otherregion"); os.makedirs(odir4)
json.dump(r4, open(os.path.join(odir4, "carve.json"), "w"))
try:
    OH.align(v, odir4); why4 = None
except OH.NotOwn as e:
    why4 = str(e)
check("an extent in another region is still refused", why4 and "target region" in why4, why4)
# allocator_block_array: the candidate's run also carved a block of its own at the id the contract's split gave the block (2)
odir5 = os.path.join(tmp, "own_extra_at_block_id"); os.makedirs(odir5)
r5 = json.loads(json.dumps(r3))
bid = v.d["split"]["block_region"]
r5["regions"].append({"id": bid, "role": "path", "base_addr": str(0x900000), "size": 8, "alloc_size": 8,
                      "global_name": None, "bytes_inline": bytes(8).hex(), "bytes_file": None, "pointers": [],
                      "unresolved_pointers": [], "functions": []})
r5["regions"][1]["pointers"].append({"off": 8, "to_region": bid, "to_off": 0})
r5["regions"][1]["pointers"] = [w for w in r5["regions"][1]["pointers"] if not (w["off"] == 8 and w["to_region"] == 0)]
json.dump(r5, open(os.path.join(odir5, "carve.json"), "w"))
try:
    a5 = OH.align(v, odir5); why5 = None
except OH.NotOwn as e:
    a5, why5 = None, str(e)
check("a block of the candidate's own at the contract's block id is renumbered, then aligned as its own region",
      a5 is not None and a5.own_extra and all(x != bid for x in a5.own_extra), (why5, a5 and a5.own_extra))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
