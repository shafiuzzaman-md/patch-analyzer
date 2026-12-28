#!/usr/bin/env python3
"""A candidate's own harness where its PoC run's pointer graph differs from the vulnerable run's (for example
pixs's colormap word is unresolved in the vulnerable carve, and points to a block of the candidate's own run).
align pairs the shared regions and takes the candidate's extra pointees as its own regions; the view lays them down
and fixes the pointer words while the candidate runs, restoring them after; the pointer words are not data bytes.
An agent-edited H (no deciding-bytes anchor) still takes the view at the end of its setup.
Host only (the judge on such a view runs in the task tests). Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize, own_harness as O                                  # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def region(rid, role, raw, name, pointers=(), unresolved=()):
    return {"id": rid, "role": role, "base_addr": str(0x10000000 * (rid + 1)), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False, "global_name": name,
            "bytes_inline": raw.hex(), "bytes_file": None,
            "pointers": [{"off": o, "to_region": r, "to_off": t} for o, r, t in pointers],
            "unresolved_pointers": [{"off": o} for o in unresolved], "functions": []}


def carve(regs):
    return {"format": "carve/v1", "target": "toy", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
            "regions": regs, "target_region": 1, "args": [{"index": 0, "name": "pix", "kind": "ptr", "to_region": 0,
                                                            "to_off": 0}],
            "calls": {"ids": {}, "records": {}}}


tmp = tempfile.mkdtemp(prefix="vp_test_own_extra_", dir=os.environ.get("TMPDIR"))
vdir, pdir = os.path.join(tmp, "vul"), os.path.join(tmp, "own")
os.makedirs(vdir), os.makedirs(pdir)
V = carve([region(0, "arg", bytes(24), "pix", [(16, 1, 0)], [8]), region(1, "target", bytes(32), "pix")])
P = carve([region(0, "arg", bytes(24), "pix", [(16, 1, 0), (8, 2, 0)]), region(1, "target", bytes(32), "pix"),
           region(2, "path", bytes([7, 7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), "pix", [(8, 3, 4)]),
           region(3, "path", bytes([1, 2, 3, 4, 5, 6, 7, 8]), "pix")])
json.dump(V, open(os.path.join(vdir, "carve.json"), "w"))
json.dump(P, open(os.path.join(pdir, "carve.json"), "w"))
vc = materialize.Carve.load(vdir)
pc = O.align(vc, pdir)
check("align takes the candidate's extra pointees as its own regions", pc.own_extra == [2, 3], pc.own_extra)
check("and fixes the pointer words: the shared region's word to region 2, region 2's to region 3 at its offset",
      sorted(pc.own_fixups) == [(0, 8, 2, 0), (2, 8, 3, 4)], pc.own_fixups)
inputs = {"regions": {}, "open": {}, "args": set(), "replay": False, "replay_callees": set()}
d = O.delta(vc, pc, inputs, 32, 32)
check("the pointer word is no data byte of the delta", not any(r == 0 and 8 <= o < 16 for r, o, _v in d), d)
H = ("#include \"vp_harness.h\"\nunsigned char *vp_obj;\nvoid vp_harness_setup(void)\n{\n"
     "    unsigned char *vp_r0 = (unsigned char *)malloc(24);\n    vp_obj = (unsigned char *)vp_sink_object();\n"
     "    *(void **)((char *)vp_r0 + 16) = (char *)vp_obj + 0;\n    /* the agent's own setup, no anchor */\n}\n")
view = {"target_region": 1, "regions": [0, 1], "delta": d, "extent": 32, "shared_extent": 32, "differs": True,
        "fixups": pc.own_fixups, "extra": {x: pc.materialized_bytes(x) for x in pc.own_extra}}
alone, prod = O.emit(H, view, "alone"), O.emit(H, view, "product")
check("the extra regions are laid down with the candidate's bytes",
      "vp_ro_x2[16]" in alone and "vp_ro_x3[8]" in alone and "0x07, 0x07, 0x07, 0x07" in alone, alone[:800])
check("the fixups write the pointers while the view is on and restore them after",
      "memcpy(vp_ro_reg[0] + 8, &q, 8)" in prod and "(void *)(vp_ro_x2 + 0)" in prod
      and "(void *)(vp_ro_x3 + 4)" in prod and "memcpy(vp_ro_reg[0] + 8, vp_ro_fold[" in prod, prod[:1500])
check("the view's own blocks are registered with the runtime (restored between the versions)",
      "vp_track(vp_ro_x2, sizeof vp_ro_x2);" in prod and "vp_track(vp_ro_x3, sizeof vp_ro_x3);" in prod, prod[-900:])
check("an H without the anchor takes the view at the end of its setup",
      "vp_ro_reg[0] = (unsigned char *)vp_r0;" in alone and alone.index("vp_ro_reg[0] = (unsigned char *)vp_r0;")
      > alone.index("/* the agent's own setup, no anchor */"), alone[-600:])
B = carve([region(0, "arg", (0x401000).to_bytes(8, "little") + bytes(16), "pix", [(16, 1, 0)], [8]),
           region(1, "target", bytes(32), "pix")])          # a function's address where the vulnerable run has 0
B["regions"][0]["functions"] = [{"off": 0, "function": "free"}]
bdir = os.path.join(tmp, "own_b"); os.makedirs(bdir); json.dump(B, open(os.path.join(bdir, "carve.json"), "w"))
try:
    O.align(vc, bdir); refused = None
except O.NotOwn as e:
    refused = str(e)
check("other function pointers are still refused", refused and "function pointers" in refused, refused)
# A data word of the target object whose value falls in the executable's text names another function in
# the candidate's build; its bytes are equal in both runs, so it is the same data, not a pointer difference
word = (0x4a1230).to_bytes(8, "little")
V2 = carve([region(0, "arg", bytes(24), "pix", [(16, 1, 0)], [8]), region(1, "target", word + bytes(24), "pix")])
V2["regions"][1]["functions"] = [{"off": 0, "function": "ZSTDv05_decompressBegin_usingDict"}]
P2 = carve([region(0, "arg", bytes(24), "pix", [(16, 1, 0)], [8]), region(1, "target", word + bytes(24), "pix")])
P2["regions"][1]["functions"] = [{"off": 0, "function": "ZSTDv05_decompress_continueDCtx"}]
v2dir, p2dir = os.path.join(tmp, "vul2"), os.path.join(tmp, "own2")
os.makedirs(v2dir), os.makedirs(p2dir)
json.dump(V2, open(os.path.join(v2dir, "carve.json"), "w")); json.dump(P2, open(os.path.join(p2dir, "carve.json"), "w"))
vc2 = materialize.Carve.load(v2dir)
try:
    pc2 = O.align(vc2, p2dir); why2 = None
except O.NotOwn as e:
    pc2, why2 = None, str(e)
check("a word with equal bytes that names another function in the candidate's build is data: aligned", pc2 is not None, why2)
check("and noted, with H's function list kept for the region",
      pc2 is not None and any("same bytes in both runs" in n for n in pc2.own_notes)
      and [f["function"] for f in pc2.regions[1].get("functions") or []] == ["ZSTDv05_decompressBegin_usingDict"],
      pc2 and (pc2.own_notes, pc2.regions[1].get("functions")))
P3 = carve([region(0, "arg", bytes(24), "pix", [(16, 1, 0)], [8]),
            region(1, "target", (0x4a2240).to_bytes(8, "little") + bytes(24), "pix")])
P3["regions"][1]["functions"] = [{"off": 0, "function": "ZSTDv05_decompress_continueDCtx"}]
p3dir = os.path.join(tmp, "own3"); os.makedirs(p3dir); json.dump(P3, open(os.path.join(p3dir, "carve.json"), "w"))
try:
    O.align(vc2, p3dir); why3 = None
except O.NotOwn as e:
    why3 = str(e)
check("where the bytes differ and both name functions, still refused", why3 and "function pointers" in why3, why3)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
