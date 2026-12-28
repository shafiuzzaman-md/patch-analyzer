#!/usr/bin/env python3
"""C1 on an object only the closure's stand-ins read (F takes a TIFF *, closure.h defines struct
vp_opaque_TIFF and its h_tiff_* stand-ins read the fields; the carve holds libtiff's real TIFF). The region is
the stand-ins' own: its bytes are free, and once changed F must make every recorded call of the PoC run. Held
to the real TIFF's bytes, the stand-ins would read a pointer's low half as the sample format and F would return
before the fault. Host only. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize, harness_check as hc                                       # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


CLOSURE = """
struct vp_opaque_TIFF { int fmt; int tiled; int bps; int spp; unsigned w; unsigned h; long bpl; };
static int h_tiff_get(TIFF *tif, int tag, void *a)
{
	switch (tag) { case 339: *(unsigned short *)a = tif->fmt; return 1; }
	return 0;
}
static int h_tiff_is_tiled(TIFF *tif) { return tif->tiled; }
"""
IR = """%struct.vp_opaque_TIFF = type { i32, i32, i32, i32, i32, i32, i64 }
define dso_local %struct.Pix* @F(%struct.vp_opaque_TIFF* noundef %0, i8* noundef %1) #0 {
  %3 = alloca %struct.vp_opaque_TIFF*, align 8
  %4 = load %struct.vp_opaque_TIFF*, %struct.vp_opaque_TIFF** %3, align 8
  %5 = call i32 @h_tiff_get(%struct.vp_opaque_TIFF* noundef %4, i32 noundef 339, i8* noundef null)
  %6 = call i32 @h_tiff_is_tiled(%struct.vp_opaque_TIFF* noundef %4)
  ret %struct.Pix* null
}
define internal i32 @h_tiff_get(%struct.vp_opaque_TIFF* noundef %0, i32 noundef %1, i8* noundef %2) #0 {
  %4 = getelementptr inbounds %struct.vp_opaque_TIFF, %struct.vp_opaque_TIFF* %0, i32 0, i32 0
  ret i32 1
}
define internal i32 @h_tiff_is_tiled(%struct.vp_opaque_TIFF* noundef %0) #0 {
  %2 = getelementptr inbounds %struct.vp_opaque_TIFF, %struct.vp_opaque_TIFF* %0, i32 0, i32 1
  ret i32 0
}
"""
# the module itself reading a field: the bytes are then the program's state
IR_READ = IR + """define dso_local i32 @getRes(%struct.vp_opaque_TIFF* noundef %0) #0 {
  %2 = getelementptr inbounds %struct.vp_opaque_TIFF, %struct.vp_opaque_TIFF* %0, i32 0, i32 4
  ret i32 0
}
"""
# or its raw bytes, through a cast
IR_CAST = IR + """define dso_local i32 @dump(%struct.vp_opaque_TIFF* noundef %0) #0 {
  %2 = bitcast %struct.vp_opaque_TIFF* %0 to i8*
  ret i32 0
}
"""
BASE, OBJ = 0x700000, 0x900000
real = bytes.fromhex("58050000a0610000") + bytes(56)        # libtiff's TIFF: a pointer word at offset 0
d = {"format": "carve/v1", "target": "toy", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
     "target_region": 1, "crash": {"object_size": 32},
     "regions": [
         {"id": 0, "role": "target", "base_addr": str(BASE), "size": 64, "alloc_size": 64, "global_name": "tif",
          "bytes_inline": real.hex(), "bytes_file": None, "pointers": [{"off": 0, "to_region": 0, "to_off": 56}],
          "unresolved_pointers": [{"off": 40, "addr": "105690555220016", "reason": "off-criteria"}], "functions": []},
         {"id": 1, "role": "target", "base_addr": str(OBJ), "size": 32, "alloc_size": 32, "global_name": None,
          "bytes_inline": bytes(32).hex(), "bytes_file": None, "pointers": [], "unresolved_pointers": [],
          "functions": []}],
     "args": [{"index": 0, "name": "tif", "kind": "ptr", "to_region": 0, "to_off": 0},
              {"index": 1, "name": "buf", "kind": "ptr", "to_region": 1, "to_off": 0}],
     "calls": {"ids": {"h_tiff_is_tiled": 0, "pixCreate": 1},
               "records": {"h_tiff_is_tiled": [{"seq": 0, "line": 509, "ret": "00000000", "writes": []}],
                           "pixCreate": [{"seq": 0, "line": 551, "ret": "2000000060600000", "writes": []}]}}}
carve = materialize.Carve(d, "/nonexistent")

print("(a) which objects are the stand-ins' own")
check("the IR parameter types are read in order",
      hc._ir_params("define dso_local i8* @F(%struct.a* noundef %0, { i32, i64 } %1, i32 %2) #0 {", "F")
      == ["%struct.a* noundef %0", "{ i32, i64 } %1", "i32 %2"])
sr = hc.stub_regions_ir(IR, "F", carve, CLOSURE)
check("the TIFF region is the closure's: F passes the TIFF * on, only h_tiff_* index it", sr == {0: "vp_opaque_TIFF"}, sr)
check("a module function that indexes the struct makes it the program's state",
      hc.stub_regions_ir(IR_READ, "F", carve, CLOSURE) == {}, hc.stub_regions_ir(IR_READ, "F", carve, CLOSURE))
check("a module function that casts it to bytes does too", hc.stub_regions_ir(IR_CAST, "F", carve, CLOSURE) == {})
check("a struct the closure does not define is not the stand-ins'",
      hc.stub_regions_ir(IR, "F", carve, "static int h(void) { return 0; }") == {})
d_t = dict(d, target_region=0)
check("the target object is never the stand-ins'",
      hc.stub_regions_ir(IR, "F", materialize.Carve(d_t, "/nonexistent"), CLOSURE) == {})

print("(b) C1 on the stand-ins' fields")
fields = (1).to_bytes(4, "little") + bytes(4) + (4).to_bytes(4, "little") + (1).to_bytes(4, "little") \
    + (57).to_bytes(4, "little") + bytes(44)
got = {"reached_F": True, "partial": [], "args": {0: BASE, 1: OBJ},
       "regs": {0: (BASE, fields), 1: (OBJ, bytes(32))}, "ptrs": {(0, 0): 1}}
r0 = hc.compare_state(carve, got)
check("without the stub regions the agent's fields are refused (the defect: carved bytes changed)",
      not r0["ok"] and any("region 0 offset" in f for f in r0["failures"]), r0["failures"])
r1 = hc.compare_state(carve, got, stub=sr)
check("with them C1 passes, the pointer word at offset 0 included", r1["ok"], r1["failures"])
check("the changed offsets are listed as the stand-ins' state",
      {8, 12, 16} <= set(r1["stub_state"].get(0, {}).get("changed") or ())
      and r1["stub_state"][0]["struct"] == "vp_opaque_TIFF",
      r1["stub_state"])
check("no frontier word of the stand-ins' object becomes an addition", not r1["additions"], r1["additions"])
bad = dict(got, regs={0: (BASE, fields), 1: (OBJ, b"\x01" + bytes(31))})
r2 = hc.compare_state(carve, bad, stub=sr)
check("the program's own object is still held to the carve", not r2["ok"]
      and any("region 1 offset 0" in f for f in r2["failures"]), r2["failures"])

print("(c) the anchor: F makes the PoC run's recorded calls")
names = ["h_tiff_is_tiled", "pixCreate"]
full = dict(got, rets=[(0, 0, 0), (1, 0, 0x606000000020)])
check("both recorded calls made: nothing missed", hc.recorded_path(carve, full, names) == [])
early = dict(got, rets=[(0, 0, 0)])
check("F returns before pixCreate: the call is missed with its line",
      hc.recorded_path(carve, early, names) == [("pixCreate", 0, 551)], hc.recorded_path(carve, early, names))
check("a callee left out of the replay is not asked for", hc.recorded_path(carve, early, ["h_tiff_is_tiled"]) == [])
# The check build runs calloc, the h_tiff_* stand-ins and pixGetWpl for real, so they log no RET;
# only the native stubs that call vp_rr_ret do. A call the build cannot log is not a missed call.
import tempfile                                                                # noqa: E402
rd = tempfile.mkdtemp(prefix="vp_logged_")
open(os.path.join(rd, "stubs_native.ll"), "w").write(
    "define i8* @pixCreate(i32 noundef %a0) {\nentry:\n  %v = call i64 @vp_rr_ret(i32 1)\n  ret i8* null\n}\n")
open(os.path.join(rd, "v.ll"), "w").write("define internal i32 @h_tiff_is_tiled(i8* %0) {\n  ret i32 0\n}\n")
logged = hc.logged_callees(rd, names)
check("the logged callees are those whose index reaches vp_rr_ret", logged == {"pixCreate"}, logged)
check("so a stand-in the build runs for real is not counted as missed",
      hc.recorded_path(carve, dict(got, rets=[(1, 0, 0x606000000020)]), names, logged) == [])
check("while a logged call F skips still is",
      hc.recorded_path(carve, dict(got, rets=[]), names, logged) == [("pixCreate", 0, 551)])
open(os.path.join(rd, "extra_0.ll"), "w").write("  %w = call i64 @vp_rr_ret(i32 %c)\n")
check("an index that is not a constant makes every callee count", hc.logged_callees(rd, names) is None)
import shutil                                                                  # noqa: E402
shutil.rmtree(rd, ignore_errors=True)

print("(d) the candidate's pre-state delta leaves the stand-ins' object to H")
import own_harness as OH                                                       # noqa: E402
pd = dict(d, regions=[dict(d["regions"][0], bytes_inline=(real[:8] + b"\x11" * 4 + bytes(52)).hex()),
                      d["regions"][1]])
pcarve = materialize.Carve(pd, "/nonexistent")
inputs = {"regions": {}, "open": {}}
d0 = OH.delta(carve, pcarve, inputs, 32, 32)
check("without the stub regions the candidate's libtiff bytes would land on the fields", any(r == 0 for r, _, _ in d0), d0)
check("with them region 0 stays H's", OH.delta(carve, pcarve, inputs, 32, 32, stub=sr) == [])

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
