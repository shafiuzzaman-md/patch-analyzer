"""test_object_site.py -- the candidate's object found by its block's role, and a candidate with no object for M.

The own-harness route finds the candidate's object by the call that handed F the object in the
vulnerable run, by callee name and sequence (flb_sds_create_len#0). A candidate's PoC run may record no such call
but another (flb_sds_create_size#0) returning a block at the same address, which its later calls
take. The block's role names the call (address and offset, confirmed
by use, else the faulting address), the binding site is derived from the candidate's record, and a candidate whose
F makes no such call and whose run has no block in the role keeps no engine object: its crashes are removed by
construction and functionality is judged on the effects. Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import own_harness, materialize, probes, engine                                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


OBJ, OBJ2, ARG = 0x6030000290, 0x6030000ab0, 0x6060000020     # the pointer F receives, another block, the argument


def le(v, n=8):
    return v.to_bytes(n, "little").hex()


def region(rid, role, base, raw, name=None, callee=None):
    r = {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
         "alloc_kind": "heap", "ownership": True, "shadow_span": None, "truncated": False, "global_name": name,
         "read_only": False, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [], "unresolved_pointers": [],
         "functions": []}
    if callee:
        r["callee"] = callee
    return r


def rec(seq, line, ret, block=None, args=None):
    r = {"seq": seq, "line": line, "ret": ret, "writes": []}
    if block:
        r["block"] = block
    if args:
        r["args"] = args
    return r


def blk(size, content, pre=None):
    """A recorded heap block of `size` bytes with a 16-byte header before the pointer F received."""
    return {"size": size, "off": 16, "hex": content, "pre": pre or ("04" + "00" * 7) * 2}


URI = b"\x02{{\x01\x00\x00\x00" + b"{" * 43 + b"\x00"                                   # 51 bytes
VUL_OBJ = bytes.fromhex(("04" + "00" * 7) * 2 + "027b7b0100")                         # 21 bytes


def carve(records, regions=None, target_region=1, faulting=None):
    return {"format": "carve/v1", "target": "objsite", "function": "F", "file": "vul.c", "pointer_bytes": 8,
            "calls_before_fault": 1, "crash": {"kind": "heap-buffer-overflow", "object_size": 21},
            "regions": regions if regions is not None else [region(0, "arg", ARG, URI, "uri")],
            "args": [{"index": 0, "name": "uri", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "len", "kind": "int", "value": 4}],
            "target_region": target_region,
            "faulting": faulting or {"fault_addr": None, "in_region": None, "in_region_off": None},
            "calls": {"ids": {n: i for i, n in enumerate(sorted(records))}, "records": records}}


VUL = carve({"mk_len": [rec(0, 138, le(OBJ), blk(21, "027b7b0100"), {"0": le(ARG), "1": le(4)})],
             "len_set": [rec(0, 189, "", None, {"0": le(OBJ), "1": le(5)})]},
            regions=[region(0, "arg", ARG, URI, "uri"), region(1, "target", OBJ - 16, VUL_OBJ, None,
                                                               callee={"name": "mk_len", "seq": 0})],
            faulting={"fault_addr": str(OBJ + 5), "in_region": None, "in_region_off": None})
CAND = blk(22, "00bebebebebe", "00" * 16)
OWNS = {
    # the constructor renamed: the same address and offset, used by the same later call
    "renamed": carve({"mk_size": [rec(0, 143, le(OBJ), CAND, {"0": le(5)})],
                      "len_set": [rec(0, 149, "", None, {"0": le(OBJ), "1": le(4)}),
                                  rec(1, 197, "", None, {"0": le(OBJ), "1": le(5)})]}, target_region=0),
    # the same address, used by nothing the vulnerable run uses it for: matched by address alone
    "addr": carve({"mk_size": [rec(0, 143, le(OBJ), CAND, {"0": le(5)})],
                   "touch": [rec(0, 150, "", None, {"0": le(ARG)})]}, target_region=0),
    # two constructors at the same address, both used: ambiguous
    "ambig": carve({"mk_a": [rec(0, 143, le(OBJ), CAND, {"0": le(5)})],
                    "mk_b": [rec(0, 150, le(OBJ), CAND, {"0": le(5)})],
                    "len_set": [rec(0, 160, "", None, {"0": le(OBJ), "1": le(5)})]}, target_region=0),
    # another address, named by the candidate's own faulting address
    "fault": carve({"mk_other": [rec(0, 143, le(OBJ2), CAND, {"0": le(5)})]}, target_region=0,
                   faulting={"fault_addr": str(OBJ2 + 3), "in_region": None, "in_region_off": None}),
    # no block in the role at all
    "none": carve({"other": [rec(0, 150, le(0x1234), None, {"0": le(ARG)})]}, target_region=0),
    # the named call present
    "same": carve({"mk_len": [rec(0, 138, le(OBJ), blk(22, "027b7b010000", ("05" + "00" * 7) * 2),
                                  {"0": le(ARG), "1": le(5)})],
                   "len_set": [rec(0, 190, "", None, {"0": le(OBJ), "1": le(5)})]}, target_region=0),
    # the renamed constructor's size argument not evidenced: no binding site
    "nosize": carve({"mk_size": [rec(0, 143, le(OBJ), CAND, {"0": le(ARG)})],
                     "len_set": [rec(0, 149, "", None, {"0": le(OBJ), "1": le(4)})]}, target_region=0),
}

tmp = tempfile.mkdtemp(prefix="object_site_")
d = os.path.join(tmp, "objsite")
os.makedirs(d)
with open(os.path.join(d, "carve.json"), "w") as fh:
    json.dump(VUL, fh)
for c, cv in OWNS.items():
    os.makedirs(os.path.join(d, f"own_{c}"))
    with open(os.path.join(d, f"own_{c}", "carve.json"), "w") as fh:
        json.dump(cv, fh)
vc = materialize.Carve.load(d)


def align(c):
    try:
        return own_harness.align(vc, os.path.join(d, f"own_{c}"))
    except own_harness.NotOwn as e:
        return e
    except AttributeError as e:          # a tree without the helpers
        return e


print("\n[the object born at another call]")
r = align("renamed")
ok = not isinstance(r, Exception)
check("renamed: aligned (no refusal)", ok, str(r))
if ok:
    site = getattr(r, "own_object_site", None) or {}
    check("renamed: region 1 holds the candidate's 22-byte block", r.regions[1]["size"] == 22
          and r.regions[1]["bytes_inline"].endswith("00bebebebebe"), json.dumps(r.regions[1])[:200])
    check("renamed: the note names the call and the match",
          any("born at mk_size#0" in n and "matched by address and use" in n for n in r.own_notes), r.own_notes)
    check("renamed: the binding site is derived from the record (line 143, size argument 0, head 16, tail 1)",
          site.get("callee") == "mk_size" and site.get("line") == 143 and site.get("size_arg") == 0
          and site.get("head") == 16 and site.get("tail") == 1 and site.get("seq") == 0
          and site.get("matched") == "address and use" and site.get("instead_of") == "mk_len#0", site)
    check("renamed: not object-absent", getattr(r, "own_object_absent", None) is False)

r = align("addr")
check("address alone: aligned, matched by address", not isinstance(r, Exception)
      and (getattr(r, "own_object_site", None) or {}).get("matched") == "address", str(r)[:200])

r = align("ambig")
check("ambiguous: refused, naming both calls", isinstance(r, own_harness.NotOwn) and "ambiguous" in str(r)
      and "mk_a#0" in str(r) and "mk_b#0" in str(r), str(r))

r = align("fault")
check("faulting address: aligned, matched by the faulting address", not isinstance(r, Exception)
      and (getattr(r, "own_object_site", None) or {}).get("callee") == "mk_other"
      and (getattr(r, "own_object_site", None) or {}).get("matched") == "faulting address", str(r)[:200])

r = align("nosize")
check("size argument not evidenced: aligned, site carries the callee but no size_arg", not isinstance(r, Exception)
      and (getattr(r, "own_object_site", None) or {}).get("callee") == "mk_size"
      and "size_arg" not in (getattr(r, "own_object_site", None) or {}), str(getattr(r, "own_object_site", r))[:200])

print("\n[no object in the candidate's run]")
r = align("none")
ok = not isinstance(r, Exception)
check("none: aligned (no refusal)", ok, str(r))
if ok:
    check("none: object_absent set, no site", getattr(r, "own_object_absent", None) is True
          and getattr(r, "own_object_site", 1) is None)
    check("none: region 1 keeps the shared object's bytes", r.regions[1]["bytes_inline"] == VUL_OBJ.hex())
    check("none: the note says so", any("no recorded call of its run returns the block in that role" in n
                                        for n in r.own_notes), r.own_notes)

print("\n[the named call present: unchanged]")
r = align("same")
ok = not isinstance(r, Exception)
check("same: aligned, region 1 from mk_len's 22-byte block", ok and r.regions[1]["size"] == 22, str(r)[:200])
if ok:
    check("same: no site, not absent", getattr(r, "own_object_site", 1) is None
          and getattr(r, "own_object_absent", None) is False)

print("\n[the binding in the candidate's F]")
VUL_LL = ('define i8* @F(i8* %a, i64 %n) !dbg !1 {\n  %1 = call i8* @mk_len(i8* %a, i64 %n), !dbg !8\n'
          '  ret i8* %1\n}\n!8 = !DILocation(line: 138, column: 9, scope: !1)\n')
CND_LL = ('define i8* @F(i8* %a, i64 %n) !dbg !1 {\n  %1 = call i8* @mk_size(i64 5), !dbg !7\n'
          '  ret i8* %1\n}\n!7 = !DILocation(line: 143, column: 9, scope: !1)\n')
NONE_LL = ('define i8* @F(i8* %a, i64 %n) !dbg !1 {\n  %1 = call i8* @other(i64 5), !dbg !7\n'
           '  ret i8* %1\n}\n!7 = !DILocation(line: 150, column: 9, scope: !1)\n')


def target(**kw):
    t = types.SimpleNamespace(directory=d, function="F", vulnerable="vul.c", path=lambda n: os.path.join(d, n))
    for k, v in kw.items():
        setattr(t, k, v)
    return t


def bind(t, cnd):
    try:
        return engine.bind_program_alloc(t, VUL_LL, cnd)
    except engine.BuildError as e:
        return e


site = (getattr(align("renamed"), "own_object_site", None) or {})
txt, n, _c = probes.bind_target_sized(CND_LL, dict(site, function="F")) if "size_arg" in site else ("", 0, 0)
check("the derived site binds the renamed call to the engine's object", n == 1
      and "@vp_target_sized(i64 5, i32 16, i32 1, i32 0)" in txt, txt[:300])
r = bind(target(own_program_site=site), CND_LL)
check("bind_program_alloc: the vulnerable call and the renamed call are both bound", not isinstance(r, Exception)
      and "vp_target_sized" in r[0] and "vp_target_sized(i64 5, i32 16, i32 1, i32 0)" in r[1], str(r)[:300])
r = bind(target(), CND_LL)
check("without the mapping the renamed call is TARGET_SITE_UNMAPPED, as before", isinstance(r, engine.BuildError)
      and "TARGET_SITE_UNMAPPED: no call of mk_len" in str(r), str(r))
nos = getattr(align("nosize"), "own_object_site", None) or {}
r = bind(target(own_program_site=nos), CND_LL)
check("a site without an evidenced size argument is refused, naming the call", isinstance(r, engine.BuildError)
      and "size argument is not evidenced" in str(r) and "mk_size" in str(r), str(r))
t = target(own_object_absent=True)
r = bind(t, NONE_LL)
check("object absent: no refusal, the candidate stays unbound and the flag is set", not isinstance(r, Exception)
      and "vp_target_sized" in r[0] and "vp_target_sized" not in r[1]
      and getattr(t, "own_object_absent_used", False) is True, str(r)[:300])
r = bind(target(own_object_absent=False), NONE_LL)
check("not flagged absent: no call of the allocator is still TARGET_SITE_UNMAPPED", isinstance(r, engine.BuildError)
      and "no call of mk_len" in str(r), str(r))
r = bind(target(own_object_absent=True), VUL_LL)
check("flagged absent but the call present: bound as before", not isinstance(r, Exception)
      and "vp_target_sized" in r[1], str(r)[:200])

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
