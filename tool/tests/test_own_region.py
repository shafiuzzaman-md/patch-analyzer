#!/usr/bin/env python3
"""A region only the candidate's run carved stays the view's own block when the candidate's carve is rebuilt
over other call records (denoise, keep_shared), so the replay's registry line for it names the view's block and not
a variable of H; a region outside the contract's carve with no own block is refused by name, with no layout round.
Host only. Ends with ALL TESTS PASSED."""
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


def region(rid, role, raw, name, pointers=()):
    return {"id": rid, "role": role, "base_addr": str(0x10000000 * (rid + 1)), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False, "global_name": name,
            "bytes_inline": raw.hex(), "bytes_file": None,
            "pointers": [{"off": o, "to_region": r, "to_off": t} for o, r, t in pointers],
            "unresolved_pointers": [], "functions": []}


def carve(regs, recs):
    return {"format": "carve/v1", "target": "toy", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
            "regions": regs, "target_region": 1,
            "args": [{"index": 0, "name": "p", "kind": "ptr", "to_region": 0, "to_off": 0}],
            "calls": {"ids": {"g": 0}, "records": {"g": recs}}}


rec = lambda seq, v: {"seq": seq, "ret": int(v).to_bytes(8, "little").hex(), "args": {}, "writes": []}
tmp = tempfile.mkdtemp(prefix="vp_test_own_region_", dir=os.environ.get("TMPDIR"))
vdir, pdir = os.path.join(tmp, "vul"), os.path.join(tmp, "own")
os.makedirs(vdir), os.makedirs(pdir)
V = carve([region(0, "arg", bytes(24), "p", [(16, 1, 0)]), region(1, "target", bytes(32), "p")], [rec(0, 5)])
P = carve([region(0, "arg", bytes(24), "p", [(16, 1, 0), (8, 2, 0)]), region(1, "target", bytes(32), "p"),
           region(2, "path", bytes(range(16)), "p")], [rec(0, 9)])
json.dump(V, open(os.path.join(vdir, "carve.json"), "w"))
json.dump(P, open(os.path.join(pdir, "carve.json"), "w"))
vc = materialize.Carve.load(vdir)
pc = O.align(vc, pdir)
check("align takes region 2 as the view's own block", pc.own_extra == [2] and pc.own_fixups == [(0, 8, 2, 0)],
      (pc.own_extra, pc.own_fixups))

print("the rebuilt carve is the same view")
dn = O.denoise(vc, pc, {"records": {("g", 0)}, "bytes": {}, "args": set()})
check("denoise replaces the noisy record", dn.d["calls"]["records"]["g"][0]["ret"] == rec(0, 5)["ret"])
check("and keeps the own block", getattr(dn, "own_extra", None) == [2], getattr(dn, "own_extra", None))
check("and the pointer word that names it", getattr(dn, "own_fixups", None) == [(0, 8, 2, 0)])
check("and the notes", any("carved only in the candidate's run" in n for n in getattr(dn, "own_notes", [])))
ks = O.keep_shared(vc, pc, {"g"})
check("keep_shared keeps the own block", getattr(ks, "own_extra", None) == [2], getattr(ks, "own_extra", None))
check("and the pointer word", getattr(ks, "own_fixups", None) == [(0, 8, 2, 0)])
check("and names the shared callee", ks.shared_callees == ["g"])
kc = O.keep_shared(vc, dn, set(), {"g": {0}})
check("through both, by call number too", getattr(kc, "own_extra", None) == [2])
pc.own_object_site = {"callee": "mk"}
check("the object's site is carried", getattr(O.denoise(vc, pc, {"records": {("g", 0)}, "bytes": {}, "args": set()}),
                                                   "own_object_site", None) == {"callee": "mk"})
check("extra_functions reads the carried block list", isinstance(O.extra_functions(dn), dict))

print("the view lays its own block down")
H = ("#include \"vp_harness.h\"\nstatic unsigned char *vp_rr_reg[2];\nstatic unsigned vp_rr_seq[1];\n"
     "const char vp_rr_names[] = \"g\";\n"
     "unsigned long long vp_rr_ret(int c) { (void)c; return 5; }\nvoid vp_rr_out(int c, int a, void *p) { (void)c; (void)a; (void)p; }\n"
     "void vp_harness_setup(void)\n{\n"
     "    unsigned char *vp_obj = (unsigned char *)vp_sink_object();\n"
     "    unsigned char *vp_r0 = (unsigned char *)malloc(24);\n"
     "    *(void **)((char *)vp_r0 + 16) = (char *)vp_obj + 0;\n"
     "    vp_rr_reg[0] = (unsigned char *)vp_r0;\n    vp_rr_reg[1] = (unsigned char *)vp_obj;\n}\n")


def view_of(c):
    defs, regs, names = O._replay(c, [], ())
    return {"target_region": 1, "regions": sorted(vc.regions), "delta": [], "extent": 32, "shared_extent": 32,
            "differs": True, "fixups": getattr(c, "own_fixups", []),
            "extra": {x: c.materialized_bytes(x) for x in getattr(c, "own_extra", [])},
            "extra_functions": {}, "differing": {"g": [0]}, "shared_callees": [], "shared_calls": {},
            "geometry": materialize.geometry(vc), "geometry_own": materialize.geometry(c), "pointers_into": {},
            "replay_defs": defs, "replay_regs": regs, "replay_names": names, "based_writes": []}


t = O.emit(H, view_of(dn), "product")
check("the registry line for region 2 names the view's block", "vp_ro_reg[2] = vp_ro_x2;" in t,
      [l for l in t.splitlines() if "vp_ro_reg[2]" in l])
check("no variable of H is invented for it", "vp_r2" not in t)
check("the block holds the candidate's bytes", "static unsigned char vp_ro_x2[16]" in t and "0x0f}" in t)
check("the pointer word is set while the candidate runs", "(void *)(vp_ro_x2 + 0)" in t)
check("the shared registry is unchanged", "static unsigned char *vp_rr_reg[2];" in t)

print("a region outside the contract's carve with no own block")
lost = materialize.Carve(dict(dn.d), dn.root)          # the view's attributes gone
try:
    O.emit(H, view_of(lost), "product")
    check("is refused", False)
except O.OwnRegionOutside as e:
    check("is refused by name", "OWN_REGION_OUTSIDE_CONTRACT" in str(e) and "region 2" in str(e), str(e))
    check("with the contract's regions", "region(s) 0, 1" in str(e), str(e))
    check("and says no edit lays it down, not that an edit removed it",
          "no edit of the harness lays it down" in str(e) and "may have removed" not in str(e), str(e))
    check("it is a NotOwn", isinstance(e, O.NotOwn))
except O.NotOwn as e:
    check("is refused by name", False, str(e))

print("a region of the contract's carve the harness no longer declares")
H2 = "\n".join(l for l in H.splitlines() if "vp_r0" not in l) + "\n"
v2 = view_of(dn)
try:
    O.emit(H2, v2, "product")
    check("still asks for the layout", False)
except O.OwnRegionOutside as e:
    check("still asks for the layout", False, str(e))
except O.NotOwn as e:
    check("still asks for the layout", "region 0" in str(e) and "not laid down" in str(e), str(e))

src = open(os.path.join(SRC, "differential_analysis", "own_harness.py")).read()
check("build gives no layout round for the own-only region",
      "except OwnRegionOutside as e:\n        return _shared(str(e))" in src)
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
