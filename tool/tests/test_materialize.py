#!/usr/bin/env python3
"""materialize.py builds the harness from a carve, with no agent: the LLVM layout
engine and the gep walker, the relocation / vp_track / closure-extern / assume
structure of emit_harness over synthetic carves, the pointer-chain evaluation, the
terminator-concrete placement, and the carve.json round-trip and the
no-carve fallback signal.

The plans here are hand-written ON PURPOSE: this tests the materialization mechanics,
not a target's verdict. A real target's plan is derived by materialize.analyse from the
slice and the oracle, never by hand (the fixture test covers that). Standalone; needs no
ARVO image. Ends with ALL TESTS PASSED.
"""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")      # a target these checks never read
os.environ.setdefault("VP_HARNESS", "reference")    # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
from materialize import (Carve, emit_harness, closure_externs, reply_text, object_decide_len,  # noqa: E402
                         carve_dir, assume_for, eval_location, defs_of, Layout, parse_structs,
                         base_offset, object_decide_window, window_avoiding, write_region_blobs, LINK_MIN_BYTES)

PV_HARNESS_H = os.path.join(L.CONTRACT_SYNTHESIS, "vp_harness.h")
fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


# A stub include tree so the emitted harness type-checks: a klee.h with the intrinsics
# and the tool's own vp_harness.h.
_INC = tempfile.mkdtemp(prefix="vp_mat_inc_")
os.makedirs(os.path.join(_INC, "klee"), exist_ok=True)
with open(os.path.join(_INC, "klee", "klee.h"), "w") as fh:
    fh.write("#ifndef KLEE_STUB_H\n#define KLEE_STUB_H\n#include <stddef.h>\n#include <stdint.h>\n"
             "void klee_make_symbolic(void *, size_t, const char *);\n"
             "void klee_assume(uintptr_t);\n"
             "unsigned klee_is_symbolic(uintptr_t);\n#endif\n")
if os.path.exists(PV_HARNESS_H):
    shutil.copy(PV_HARNESS_H, os.path.join(_INC, "vp_harness.h"))
_CLANG = shutil.which("clang-14")


def syntax_ok(harness_c, label):
    if not _CLANG or not os.path.exists(os.path.join(_INC, "vp_harness.h")):
        print("    (skipped compile: clang-14 or vp_harness.h not available here)")
        return True
    d = tempfile.mkdtemp(prefix="vp_mat_")
    src = os.path.join(d, "harness.c")
    with open(src, "w") as fh:
        fh.write(harness_c)
    r = subprocess.run([_CLANG, "-fsyntax-only", "-DVP_SINK_OBJECT=1", "-DVP_N=2",
                        "-I" + _INC, src], capture_output=True, text=True)
    if r.returncode:
        print("    compile error for %s:\n" % label
              + "\n".join("      " + l for l in r.stderr.splitlines()[:12]))
    return r.returncode == 0


# --------------------------------------------------------------------------- #
# The LLVM layout engine and the gep-offset walker (x86-64).
# --------------------------------------------------------------------------- #
lay = Layout({})
check(lay.size_align("i8") == (1, 1), "layout i8 is 1/1")
check(lay.size_align("i64") == (8, 8), "layout i64 is 8/8")
check(lay.size_align("i8*") == (8, 8), "layout pointer is 8/8")
check(lay.size_align("[3 x i32]") == (12, 4), "layout [3 x i32] is 12/4")
lay = Layout({"%s": "{ i8, i32 }"})
check(lay.size_align("%s") == (8, 4), "layout {i8,i32} is 8/4 (padding)")
check(lay.offsetof("%s", 1) == (4, "i32"), "layout {i8,i32} field1 at 4")
lay = Layout({"%p": "<{ i8, i32 }>"})
check(lay.offsetof("%p", 1) == (1, "i32"), "layout packed field1 at 1")

# The allocator_block_array shape (xref_entry_s stride 40, cache at 32) the assume relies on.
structs = {
    "%struct.xref_entry_s": "{ i32, i32, i64, %union.u_s, %struct.pdf_obj_cache_entry_s* }",
    "%union.u_s": "{ %struct.uncompressed_s }",
    "%struct.uncompressed_s": "{ i64, i32 }",
    "%struct.compressed_s": "{ i64, i32 }",
    "%struct.pdf_obj_cache_entry_s": "opaque",
}
lay = Layout(structs)
check(lay.size_align("%struct.xref_entry_s") == (40, 8), "layout xref_entry_s is 40/8 (stride)")
check(lay.offsetof("%struct.xref_entry_s", 4)[0] == 32, "layout xref_entry field4 (cache) at 32")
ir_lines = [
    "  %14 = getelementptr inbounds %struct.xref_entry_s, %struct.xref_entry_s* %4, i32 0, i32 3",
    "  %15 = bitcast %union.u_s* %14 to %struct.compressed_s*",
    "  %16 = getelementptr inbounds %struct.compressed_s, %struct.compressed_s* %15, i32 0, i32 0",
]
b, off, dyn, _ = base_offset(defs_of(ir_lines), lay, "%16", {"%4"})
check(b == "%4" and off == 16 and not dyn, "gep walk: base %%4, offset 16 (entry->u.compressed field0)")
ir2 = ["  %22 = getelementptr inbounds %struct.xref_entry_s, %struct.xref_entry_s* %17, i64 %21",
       "  %37 = getelementptr inbounds %struct.xref_entry_s, %struct.xref_entry_s* %22, i32 0, i32 4"]
b2, o2, d2, dt2 = base_offset(defs_of(ir2), Layout(structs), "%37", {"%17"})
check(b2 == "%17" and o2 == 32 and d2 == ["%21"] and dt2 == ["%struct.xref_entry_s"],
      "faulting gep: base %%17, field_off 32 (cache), dynamic index %%21 stride xref_entry_s")
# A constant index into an array field steps by the element stride.
lay_a = Layout({"%struct.b": "{ i32, [100 x i8], [4 x i32] }"})
check(lay_a.offsetof("[100 x i8]", 7) == (7, "i8"), "layout array element 7 of [100 x i8] at 7")
ir3 = ["  %5 = getelementptr inbounds %struct.b, %struct.b* %1, i32 0, i32 2, i64 3"]
b3, o3, d3, _ = base_offset(defs_of(ir3), lay_a, "%5", {"%1"})
check(b3 == "%1" and o3 == 104 + 12 and not d3, "gep walk: constant array index inside a struct field")


# --------------------------------------------------------------------------- #
# Case 1: args-only carve, shaped like log_sink_input (buffer/end into one object).
# --------------------------------------------------------------------------- #
obj17 = bytes(15) + bytes([0x33, 0x20])          # 15 zeros, then '3',' ' at 15,16
carve1 = Carve({
    "format": "carve/v1", "target": "fix38050", "function": "parse_content_length",
    "file": "x", "image": "x", "clang": "12", "pointer_bytes": 8, "calls_before_fault": 1,
    "crash": {"kind": "heap-buffer-overflow", "line": 251, "access_bytes": 1,
              "write": False, "side": "right", "object_size": 17, "past_bytes": 0},
    "regions": [
        {"id": 0, "role": "target", "base_addr": "1000", "size": 17, "alloc_size": 17,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 17, "truncated": False,
         "global_name": None, "bytes_inline": obj17.hex(), "bytes_file": None,
         "pointers": [], "unresolved_pointers": []},
        {"id": 1, "role": "arg", "base_addr": "2000", "size": 4, "alloc_size": 4,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 4, "truncated": False,
         "global_name": None, "bytes_inline": "00000000", "bytes_file": None,
         "pointers": [], "unresolved_pointers": []},
    ],
    "args": [
        {"index": 0, "name": "a_buffer", "type": "char * const", "kind": "ptr", "to_region": 0, "to_off": 15},
        {"index": 1, "name": "a_end", "type": "const char * const", "kind": "ptr", "to_region": 0, "to_off": 17},
        {"index": 2, "name": "a_length", "type": "int * const", "kind": "ptr", "to_region": 1, "to_off": 0},
    ],
    "target_region": 0,
    "faulting": {"fault_addr": "1017", "in_region": None, "in_region_off": None},
}, root="/nonexistent")
sig1 = {"ret": "char *",
        "params": [["char * const", "buffer"], ["const char * const", "end"], ["int * const", "length"]],
        "tags": []}
plan1 = {"layout": "OWN", "n": 2, "decide_region": 0, "decide_off": 15, "assume": None,
         "reason": "object-is-input: 2 byte(s) at offset 15"}
h1 = emit_harness(carve1, plan1, "", sig1)
check("memcpy(vp_obj, vp_obj_bytes, 17);" in h1, "case1 target object filled from carve")
check("vp_r1 = (unsigned char *)malloc(4);" in h1, "case1 length region malloc'd")
check("vp_track(vp_r1, 4);" in h1, "case1 length region tracked")
check("memcpy((char *)vp_obj + 15, vp_in, vp_input_size());" in h1,
      "case1 deciding bytes placed at object offset 15 (not a prefix)")
check("vp_a0 = (void *)((char *)vp_obj + 15);" in h1, "case1 buffer = object+15")
check("vp_a1 = (void *)((char *)vp_obj + 17);" in h1, "case1 end = object+17 (the bound)")
check("vp_a2 = (void *)((char *)vp_r1 + 0);" in h1, "case1 length -> its own region")
check("VP_INPUT_LAYOUT VP_INPUT_OWN" in h1, "case1 declares OWN layout")
# a pointer typedef the harness does not know (glib's gconstpointer), carved as a pointer: void *,
# never an int that truncates the address
sig1t = dict(sig1, params=[["char * const", "buffer"], ["const char * const", "end"], ["gconstpointer", "length"]])
h1t = emit_harness(carve1, plan1, "", sig1t)
check("void * length);" in h1t and "(void *)vp_a2" in h1t and "(int)vp_a2" not in h1t,
      "case1 a pointer typedef argument is declared and passed as void *")
check("vp_bound_set" not in h1, "case1 does not call vp_bound_set (engine declares the bound)")
check(syntax_ok(h1, "case1"), "case1 harness type-checks")

# A report that sizes no object (a stack local): the engine's object is N bytes, so a wider
# carved region is cut at VP_S instead of overrunning the object in the setup.
import copy
carve1n = Carve(copy.deepcopy(carve1.d), root="/nonexistent")
carve1n.d["crash"]["object_size"] = None
h1n = emit_harness(carve1n, dict(plan1, n=8), "", sig1)
check("memcpy(vp_obj, vp_obj_bytes, 17 < VP_S ? 17 : VP_S);" in h1n,
      "case1 unsized: the 17-byte region is cut at the N-byte object")
check("17 < VP_S" not in h1, "case1 sized: a region the size of the object is copied whole")

# The fault lands on a block a callee handed F (pixGetData), of the report's size: the block
# becomes the target region and the recorded call returns the engine's object.
import materialize as _M
carve1r = Carve(copy.deepcopy(carve1.d), root="/nonexistent")
carve1r.d["crash"]["object_size"] = 4
carve1r.d["faulting"] = {"fault_addr": str(0x5000 + 4 + 2), "in_region": None, "in_region_off": None}
carve1r.d["calls"] = {"records": {"getdata": [{"seq": 0, "line": 3, "ret": (0x5000).to_bytes(8, "little").hex(),
                                               "writes": [], "block": {"size": 4, "hex": "0a0b0c0d"}}]}}
ad = _M.adopt_returned_object(carve1r)
check(ad.target_region == 2 and ad.region_bytes(2) == bytes.fromhex("0a0b0c0d")
      and ad.regions[0]["role"] == "arg", "returned block: adopted as the target region")
hr = emit_harness(ad, dict(plan1, decide_region=2, decide_off=0), "", sig1)
check("case 0: return (unsigned long long)(unsigned long)(vp_rr_reg[2] + 0);" in hr
      and "vp_rr_reg[2] = (unsigned char *)vp_obj;" in hr,
      "returned block: the recorded call returns the engine's object")
check(_M.adopt_returned_object(carve1).target_region == 0, "no returned block: the carve is unchanged")
# the PoC's fault lies 161 bytes before the target object: the redzone holds it;
# one byte past the end needs no wider redzone
carvez = Carve(copy.deepcopy(carve1.d), root="/nonexistent")
carvez.d["faulting"] = {"fault_addr": str(1000 - 161), "in_region": None, "in_region_off": None}
check(_M.fault_rz(carvez) == 168, "fault 161 bytes before the object: a 168-byte redzone (%r)" % _M.fault_rz(carvez))
carvez.d["faulting"]["fault_addr"] = str(1000 + 17)
check(_M.fault_rz(carvez) == 0, "fault one past the object: the default redzone")
carvez.d["faulting"]["fault_addr"] = str(1000 - 100000)
check(_M.fault_rz(carvez) == 0, "fault farther than VP_RZ_MAX: no redzone is asked for")
# a count beside the pointer to the array the access walks element by element (lcms's
# Tables->nCurves = 2 beside Tables->TheCurves, two curve pointers): the count is at most 2
cc_d = {"format": "carve/v1", "target": "t", "function": "f", "pointer_bytes": 8, "crash": {"object_size": 4},
        "target_region": 3,
        "args": [{"index": 0, "name": "T", "kind": "ptr", "to_region": 1, "to_off": 0}],
        "regions": [{"id": 1, "size": 16, "base_addr": "4096", "bytes_inline": "0200000000000000" + "00" * 8,
                     "pointers": [{"off": 8, "to_region": 2, "to_off": 0}]},
                    {"id": 2, "size": 16, "base_addr": "8192", "bytes_inline": "00" * 16,
                     "pointers": [{"off": 0, "to_region": 3, "to_off": 0}]},
                    {"id": 3, "size": 4, "base_addr": "12288", "bytes_inline": "00" * 4, "pointers": []}],
        "criteria": [{"root": {"param": 0}, "hops": [{"off": 8, "size": 16}, {"off": 0, "size": 8, "each": 8}],
                      "object": {"size": 4, "enclosing": True, "array": None}, "role": "target", "why": "index"}]}
cvc = Carve(cc_d, root="/nonexistent")
check(_M.count_bounds(cvc, [("load", 1, 0, 4)]) == [{"region": 1, "off": 0, "width": 4, "max": 2}],
      "count leaf beside the walked array: bounded by its 2 carved elements (%r)" % _M.count_bounds(cvc, [("load", 1, 0, 4)]))
cc_d2 = copy.deepcopy(cc_d); cc_d2["regions"][0]["bytes_inline"] = "0500000000000000" + "00" * 8
check(_M.count_bounds(Carve(cc_d2, root="/nonexistent"), [("load", 1, 0, 4)]) == [],
      "a value that is not the array's element count is not taken for its count")
check(_M.count_bounds(cvc, [("load", 1, 8, 8)]) == [], "the array's own pointer word is no count")
# a field beside the pointer to the target object (leptonica's pix->wpl beside pix->data): at most its captured value, so no row stride describes a larger object
cc_d3 = copy.deepcopy(cc_d); cc_d3["regions"][1]["bytes_inline"] = "00" * 8 + "1000000000000000"
check(_M.count_bounds(Carve(cc_d3, root="/nonexistent"), [("load", 2, 8, 4)])
      == [{"region": 2, "off": 8, "width": 4, "max": 16}],
      "a field beside the target pointer is bounded by its captured value (%r)"
      % _M.count_bounds(Carve(cc_d3, root="/nonexistent"), [("load", 2, 8, 4)]))
hcb = emit_harness(carve1, dict(plan1, parts=[], count_bounds=[{"region": 1, "off": 0, "width": 4, "max": 2}]), "", sig1)
check("memcpy(&vp_c, (char *)vp_r1 + 0, 4); klee_assume(vp_c <= 2ULL);" in hcb and syntax_ok(hcb, "count bound"),
      "the harness assumes the count at most the array's elements")
# a pointer 2 bytes into the block (a read-ahead buffer): the block from its start, the call
# returns the engine's object at that offset
carve1i = Carve(copy.deepcopy(carve1r.d), root="/nonexistent")
carve1i.d["calls"]["records"]["getdata"][0].update(ret=(0x5002).to_bytes(8, "little").hex(),
                                                   block={"size": 4, "off": 2, "hex": "0c0d"})
adi = _M.adopt_returned_object(carve1i)
hi = emit_harness(adi, dict(plan1, decide_region=2, decide_off=0), "", sig1) if adi.target_region == 2 else ""
check(adi.target_region == 2 and adi.region_bytes(2) == bytes.fromhex("00000c0d")
      and "case 0: return (unsigned long long)(unsigned long)(vp_rr_reg[2] + 2);" in hi,
      "interior returned pointer: its block adopted from the start, the call returns the offset")
carve1c = Carve(copy.deepcopy(carve1r.d), root="/nonexistent")
carve1c.d["regions"][1]["base_addr"] = str(0x5000)
check(_M.adopt_returned_object(carve1c).target_region == 0,
      "returned block the carve already holds: the carve is unchanged")
# the fault is one past a carved region of the report's size, a returned block of that size
# lies near too: the carved region stays the target
carve1p = Carve(copy.deepcopy(carve1.d), root="/nonexistent")
carve1p.d["faulting"] = {"fault_addr": str(1000 + 17), "in_region": None, "in_region_off": None}
carve1p.d["calls"] = {"records": {"bn_new": [{"seq": 0, "line": 3, "ret": (1000 + 64).to_bytes(8, "little").hex(),
                                              "writes": [], "block": {"size": 17, "hex": "00" * 17}}]}}
check(_M.adopt_returned_object(carve1p).target_region == 0,
      "fault one past the carved target: a near returned block is not adopted")

# --------------------------------------------------------------------------- #
# Case 2: a nested pointer chain, ctx -> xref_table -> target(+32).
# --------------------------------------------------------------------------- #
carve2 = Carve({
    "format": "carve/v1", "target": "fixnest", "function": "f",
    "file": "x", "image": "x", "clang": "14", "pointer_bytes": 8, "calls_before_fault": 1,
    "crash": {"kind": "heap-buffer-overflow", "line": 10, "access_bytes": 8,
              "write": False, "side": "right", "object_size": 65584, "past_bytes": 12536},
    "regions": [
        {"id": 0, "role": "target", "base_addr": "100000", "size": 64, "alloc_size": 65584,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 65584, "truncated": True,
         "global_name": None, "bytes_inline": ("ab" * 64), "bytes_file": None,
         "pointers": [], "unresolved_pointers": []},
        {"id": 1, "role": "arg", "base_addr": "200000", "size": 320, "alloc_size": 320,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 320, "truncated": False,
         "global_name": None, "bytes_inline": ("00" * 320), "bytes_file": None,
         "pointers": [{"off": 304, "to_region": 2, "to_off": 0}], "unresolved_pointers": []},
        {"id": 2, "role": "reached", "base_addr": "300000", "size": 80, "alloc_size": 80,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 80, "truncated": False,
         "global_name": None, "bytes_inline": ("00" * 80), "bytes_file": None,
         "pointers": [{"off": 72, "to_region": 0, "to_off": 32}], "unresolved_pointers": []},
    ],
    "args": [
        {"index": 0, "name": "a_ctx", "type": "struct c *", "kind": "ptr", "to_region": 1, "to_off": 0},
        {"index": 1, "name": "a_obj", "type": "unsigned long", "kind": "int", "value": 7},
        {"index": 2, "name": "a_entry", "type": "struct e *", "kind": "ptr", "to_region": 3, "to_off": 0},
    ],
    "target_region": 0,
    "faulting": {"fault_addr": "1", "in_region": None, "in_region_off": None},
}, root="/nonexistent")
carve2.d["regions"].append(
    {"id": 3, "role": "arg", "base_addr": "400000", "size": 40, "alloc_size": 40,
     "alloc_kind": "heap", "ownership": True, "shadow_span": 40, "truncated": False,
     "global_name": None, "bytes_inline": ("00" * 40), "bytes_file": None,
     "pointers": [], "unresolved_pointers": []})
carve2.regions[3] = carve2.d["regions"][-1]
sig2 = {"ret": "int",
        "params": [["struct c *", "ctx"], ["unsigned long", "obj"], ["struct e *", "entry"]],
        "tags": ["struct c;", "struct e;"]}
plan2 = {"layout": "OWN", "n": 2, "decide_region": 3, "decide_off": 16, "assume": None,
         "reason": "index-argument"}
h2 = emit_harness(carve2, plan2, "", sig2)
check("*(void **)((char *)vp_r1 + 304) = (char *)vp_r2 + 0;" in h2,
      "case2 ctx.xref_table word patched to region 2")
check("*(void **)((char *)vp_r2 + 72) = (char *)vp_obj + 32;" in h2,
      "case2 xref_table.xref word patched INTO the target object at offset 32")
check("vp_a1 = (void *)(uintptr_t)(7ULL);" in h2, "case2 integer arg obj = 7")
check("memcpy((char *)vp_r3 + 16, vp_in, vp_input_size());" in h2,
      "case2 deciding index bytes placed at entry+16")
check("struct c;" in h2 and "struct e;" in h2, "case2 forward tags emitted")
check(syntax_ok(h2, "case2"), "case2 harness type-checks")

# --------------------------------------------------------------------------- #
# Case 3: the mechanical assume (allocator_block_array shape).
# --------------------------------------------------------------------------- #
plan3 = dict(plan2)
plan3["assume"] = {"idx_region": 3, "idx_off": 16, "idx_width": 8, "base_off": 32,
                   "stride": 40, "field_off": 32, "acc_width": 8, "size": 65584, "rz": 8}
h3 = emit_harness(carve2, plan3, "", sig2)
# limit = (65584 + 8 - 32 - 32 - 8) / 40 = 65520 / 40 = 1638
check("klee_assume(vp_idx <= (uint64_t)1638);" in h3, "case3 assume limit computed as 1638")
check("klee_assume((long long)vp_idx >= 0);" in h3, "case3 assume keeps 0 <= idx")
check("memcpy(&vp_idx, (char *)vp_r3 + 16, 8);" in h3, "case3 reads the 8-byte index from entry+16")
check(syntax_ok(h3, "case3"), "case3 harness type-checks")
check("vp_idx != vp_v" not in h3, "case3 no case split unless the plan asks for one")

# Case 3b: few admitted values, so the harness splits paths on the index value and stores
# each value concretely, and F reads the large object at a concrete offset on every path.
plan3b = dict(plan3)
plan3b["assume"] = dict(plan3["assume"], split=True)
h3b = emit_harness(carve2, plan3b, "", sig2)
check("while (vp_v < (uint64_t)1638 && vp_idx != vp_v) vp_v++;" in h3b,
      "case3b one path per admitted index value (0..1638)")
check("memcpy((char *)vp_r3 + 16, &vp_v, 8);" in h3b,
      "case3b each path stores its index value concretely where F reads it")
check(h3b.index("klee_assume(vp_idx <= (uint64_t)1638);") < h3b.index("vp_idx != vp_v"),
      "case3b the split follows the assume, so it ranges over the admitted values only")
check(syntax_ok(h3b, "case3b"), "case3b split harness type-checks")

# Case 3c: the redzone the real layout needs. The first violating element's
# field starts 16 bytes past the end, so VP_RZ=8 leaves the domain with no violation and a
# redzone of 24 admits exactly one (index 449).
from materialize import _first_past, _round8                    # noqa: E402
i0, past = _first_past(47608, 40, 32, 8, 65584)
need = _round8(47608 + i0 * 40 + 32 + 8 - 65584)
check((i0, past, need) == (449, 16, 24), "case3c first violating index 449, 16 bytes past, redzone 24")
a8, f8 = assume_for(47608, 40, 32, 8, 65584, 8, 65535)
check(a8["violating_admitted"] == [] and f8, "case3c with VP_RZ=8 no admitted index violates (the old dead end)")
a24, f24 = assume_for(47608, 40, 32, 8, 65584, need, 65535)
check(a24["limit"] == 449 and a24["violating_admitted"] == [449] and f24 is None,
      "case3c with the derived redzone the domain holds idx <= 449, one violating (449)")

# --------------------------------------------------------------------------- #
# Case 4: closure externs (the object defined, the function left to the engine).
# --------------------------------------------------------------------------- #
closure = ("/* closure.h */\n#define mem_h 1\n"
           "extern volatile long vp_log_sink;\n"
           "static void vp_log(long v) { vp_log_sink = v; }\n"
           "extern int some_table[64];\n"
           "extern int a_function(int, int);\n")
ext = closure_externs(closure)
decls = [d for d, _n, _a in ext]
check("volatile long vp_log_sink;" in decls, "case4 extern object vp_log_sink is defined")
check(any("some_table" in d and "[64]" in d for d in decls), "case4 extern array some_table is defined")
check(not any("a_function" in d for d in decls), "case4 extern function is NOT defined (engine stubs it)")
h4 = emit_harness(carve1, plan1, closure, sig1)
check("volatile long vp_log_sink;" in h4, "case4 the definition appears in the harness")
check("vp_track(&vp_log_sink, sizeof vp_log_sink);" in h4,
      "case4 the extern object is vp_track'd (the call may write it)")
check("vp_track(some_table, sizeof some_table);" in h4, "case4 the extern array is vp_track'd by name")
check(syntax_ok(h4, "case4"), "case4 harness with closure externs type-checks")

# --------------------------------------------------------------------------- #
# Case 5: the reply file has two named fenced blocks the tool parses.
# --------------------------------------------------------------------------- #
reply = reply_text(h1, closure)
check(reply.count("```c") == 2, "case5 reply has two c blocks")
check("/* harness.c */" in reply and "/* closure.h */" in reply, "case5 both blocks named")

# --------------------------------------------------------------------------- #
# Case 6: no PoC-run pointer value survives in the emitted bytes.
# --------------------------------------------------------------------------- #
wild = (0x631000050858).to_bytes(8, "little")
carve6 = Carve({
    "format": "carve/v1", "target": "fixptr", "function": "f", "file": "x", "image": "x",
    "clang": "14", "pointer_bytes": 8, "calls_before_fault": 1,
    "crash": {"kind": "heap-buffer-overflow", "line": 1, "access_bytes": 1, "write": False,
              "side": "right", "object_size": 32, "past_bytes": 0},
    "regions": [
        {"id": 0, "role": "target", "base_addr": "1000", "size": 32, "alloc_size": 32,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 32, "truncated": False,
         "global_name": None, "bytes_inline": (wild + wild + b"\x11" * 8 + wild).hex(),
         "bytes_file": None,
         "pointers": [{"off": 0, "to_region": 0, "to_off": 16}],
         "unresolved_pointers": [{"off": 24, "addr": "1", "reason": "budget"}]},
    ],
    "args": [{"index": 0, "name": "p", "kind": "ptr", "to_region": 0, "to_off": 0}],
    "target_region": 0,
    "faulting": {"fault_addr": "1", "in_region": None, "in_region_off": None},
}, root="/nonexistent")
mb = carve6.materialized_bytes(0)
check(mb[0:8] == bytes(8) and mb[24:32] == bytes(8), "case6 recorded and unresolved words are zero")
check(mb[8:16] == wild and mb[16:24] == b"\x11" * 8, "case6 other words are kept as carved")
plan6 = {"layout": "OWN", "n": 2, "decide_region": 0, "decide_off": 16, "decide_len": 8,
         "assume": None, "reason": "x"}
h6 = emit_harness(carve6, plan6, "", {"ret": "int", "params": [["char *", "p"]], "tags": []})
check("*(void **)((char *)vp_obj + 0) = (char *)vp_obj + 16;" in h6, "case6 recorded word patched in setup")
check("1 unresolved pointer word(s) left null" in h6, "case6 the null frontier is stated")
# the symbolic copy is capped at the deciding location
check("memcpy((char *)vp_obj + 16, vp_in, vp_input_size() < 8 ? vp_input_size() : 8);" in h6,
      "case6 the copy stops at decide_len")
check(syntax_ok(h6, "case6"), "case6 harness type-checks")

# --------------------------------------------------------------------------- #
# Case 7: the mechanical assume, on an assumed layout and the carved one.
# --------------------------------------------------------------------------- #
a7, f7 = assume_for(32, 40, 32, 8, 65584, 8, 65535)
check(a7["limit"] == 1638 and a7["violating_admitted"] == [1638] and f7 is None,
      "case7 array at 32: idx <= 1638, index 1638 reads exactly at the end (in the window)")
a7, f7 = assume_for(47608, 40, 32, 8, 65584, 8, 65535)
check(a7["limit"] == 448 and a7["violating_admitted"] == [] and "449" in f7 and "16 byte(s)" in f7,
      "case7 array at 47608: idx <= 448, no admitted index in the window (449 reads 16 past)")
check(assume_for(47608, 40, 32, 8, 65584, 8, 448) == (None, None),
      "case7 no assume when the largest domain index stays inside obj_end")

# --------------------------------------------------------------------------- #
# Case 8: a pointer chain evaluated in the carved state (ctx->tab->arr).
# --------------------------------------------------------------------------- #
lay9 = Layout(parse_structs("%struct.ctx = type { i64, i64, %struct.tab* }\n"
                            "%struct.tab = type { i32, i32, %struct.el* }\n"
                            "%struct.el = type { i64, i64 }\n"))
ir9 = ["  %5 = getelementptr inbounds %struct.ctx, %struct.ctx* %0, i32 0, i32 2",
       "  %6 = load %struct.tab*, %struct.tab** %5, align 8",
       "  %7 = getelementptr inbounds %struct.tab, %struct.tab* %6, i32 0, i32 2",
       "  %8 = load %struct.el*, %struct.el** %7, align 8"]
carve9 = Carve({
    "format": "carve/v1", "target": "fixchain", "function": "f", "file": "x", "image": "x",
    "clang": "14", "pointer_bytes": 8, "calls_before_fault": 1,
    "crash": {"kind": "heap-buffer-overflow", "line": 1, "access_bytes": 8, "write": False,
              "side": "right", "object_size": 4096, "past_bytes": 0},
    "regions": [
        {"id": 0, "role": "target", "base_addr": "1000", "size": 4096, "alloc_size": 4096,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 4096, "truncated": False,
         "global_name": None, "bytes_inline": "00" * 4096, "bytes_file": None,
         "pointers": [{"off": 108, "to_region": 0, "to_off": 2000}], "unresolved_pointers": []},
        {"id": 1, "role": "arg", "base_addr": "9000", "size": 64, "alloc_size": 64,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 64, "truncated": False,
         "global_name": None, "bytes_inline": "00" * 64, "bytes_file": None,
         "pointers": [{"off": 24, "to_region": 0, "to_off": 100}],
         "unresolved_pointers": [{"off": 40, "addr": "5", "reason": "budget"}]},
    ],
    "args": [{"index": 0, "name": "ctx", "kind": "ptr", "to_region": 1, "to_off": 8}],
    "target_region": 0,
    "faulting": {"fault_addr": "1", "in_region": None, "in_region_off": None},
}, root="/nonexistent")
check(eval_location(defs_of(ir9), lay9, "%8", ["%0"], carve9) == (0, 2000),
      "case8 ctx(+8) -> tab word at +16 -> region 0+100, ->arr word at +8 -> region 0+2000")
try:
    ir9b = ["  %5 = getelementptr inbounds %struct.ctx, %struct.ctx* %0, i32 0, i32 2",
            "  %6 = load %struct.tab*, %struct.tab** %5, align 8"]
    carve9.d["args"][0]["to_off"] = 24                  # tab word now lands on the unresolved one
    eval_location(defs_of(ir9b), lay9, "%6", ["%0"], carve9)
    check(False, "case8 an unresolved word stops the walk")
except RuntimeError as e:
    check("unresolved: budget" in str(e), "case8 an unresolved word stops the walk with its reason")

# --------------------------------------------------------------------------- #
# Case 9: the terminator-concrete placement (terminated_tag_scan).
# --------------------------------------------------------------------------- #
tag = bytes.fromhex("5f5f5f5f5f575f547c5c5c5c5c5c00")           # the carved 15-byte tag, NUL at 14
check(object_decide_len(tag, 0, True) == 14,
      "case9 a C string's symbolic bytes stop before the carved NUL terminator")
check(object_decide_len(tag, 0, False) == 15,
      "case9 a non-string input may cover the whole object")
check(object_decide_len(tag, 5, True) == 9, "case9 a mid-object sink pointer counts from its offset")
check(object_decide_len(bytes([1, 2, 3, 4]), 0, True) == 4,
      "case9 an unterminated buffer keeps its whole length")

# --------------------------------------------------------------------------- #
# Case 10: the carve.json round-trip (parse + region bytes + pointers).
# --------------------------------------------------------------------------- #
d = tempfile.mkdtemp(prefix="vp_carve_rt_")
with open(os.path.join(d, "region_0.bin"), "wb") as fh:
    fh.write(bytes(range(16)))
doc = {"format": "carve/v1", "target": "rt", "function": "f", "pointer_bytes": 8,
       "regions": [{"id": 0, "role": "target", "size": 16, "bytes_inline": None,
                    "bytes_file": "region_0.bin",
                    "pointers": [{"off": 8, "to_region": 0, "to_off": 4}],
                    "unresolved_pointers": [{"off": 0, "addr": "9", "reason": "depth"}]}],
       "args": [{"index": 0, "name": "p", "kind": "ptr", "to_region": 0, "to_off": 0}],
       "target_region": 0, "crash": {"object_size": 16},
       "faulting": {"fault_addr": None, "in_region": None, "in_region_off": None}}
with open(os.path.join(d, "carve.json"), "w") as fh:
    json.dump(doc, fh)
rt = Carve.load(d)
check(rt.region_bytes(0) == bytes(range(16)), "case10 region bytes read from the .bin")
check(rt.pointer_at(0, 8) == {"off": 8, "to_region": 0, "to_off": 4}, "case10 pointer_at finds the word")
check(rt.unresolved_at(0, 0)["reason"] == "depth", "case10 unresolved_at finds the cut word")
check(rt.arg(0)["to_region"] == 0, "case10 arg(0) is the carved pointer")
check(rt.materialized_bytes(0)[0:8] == bytes(8) and rt.materialized_bytes(0)[8:16] == bytes(8),
      "case10 both the recorded and the unresolved word are zeroed")
try:
    with open(os.path.join(d, "carve.json"), "w") as fh:
        json.dump({"format": "carve/v2"}, fh)
    Carve.load(d)
    check(False, "case10 a wrong format is rejected")
except ValueError:
    check(True, "case10 a wrong format is rejected")

# --------------------------------------------------------------------------- #
# Case 11: the no-carve fallback signal (carve_dir).
# --------------------------------------------------------------------------- #
empty = tempfile.mkdtemp(prefix="vp_nocarve_")
check(carve_dir(empty) is None, "case11 a directory with no carve.json has no carve (agent path)")
with open(os.path.join(empty, "carve.json"), "w") as fh:
    json.dump({"format": "carve/v1"}, fh)
check(carve_dir(empty) == empty, "case11 carve_dir returns the directory once a carve is there")


class _T:                                       # a Target-like object with a .directory
    directory = empty
check(carve_dir(_T()) == empty, "case11 carve_dir accepts a target object")

# --------------------------------------------------------------------------- #
# Case 12: the capture's in-image path (from the report) and the no-image fallback.
# --------------------------------------------------------------------------- #
import capture                                                            # noqa: E402
rep = ("READ of size 1 at 0x... thread T0\n"
       "SUMMARY: AddressSanitizer: heap-buffer-overflow "
       "/src/kamailio/parser/parse_content.c:251:9 in parse_content_length\n")
check(capture.in_image_path(None, rep, {}, None, None, "log_sink_input")
      == "/src/kamailio/parser/parse_content.c",
      "case12 the in-image path comes from the report's SUMMARY")
check(capture.in_image_path("/explicit.c", rep, {}, None, None, "t") == "/explicit.c",
      "case12 an explicit path wins over the report")
check(capture.in_image_path(None, "", {"source_file": "x/src-vul/proj/f.c"}, None, None, "t")
      == "/src/proj/f.c",
      "case12 falls back to the spec source_file below src-vul/")
check(capture.in_image_path(None, "", {}, None, None, "t") is None,
      "case12 no path where the report and the spec give none")
# A missing image (or no docker) reads as unavailable, so from_task falls back, no error.
check(capture.image_available(None, "n132/arvo:does-not-exist-vul") is False,
      "case12 a missing ARVO image reads as unavailable")

# --------------------------------------------------------------------------- #
# Case 13: the scan window lands at the string's tail, before the carved terminator,
# not unconditionally at offset 0 (terminated_tag_scan), over the trial carve.
# --------------------------------------------------------------------------- #
CARVES = os.path.join(HERE, "fixtures", "carve", "carves")
tag31491 = Carve.load(os.path.join(CARVES, "terminated_tag_scan")).region_bytes(0)   # 15 bytes, NUL at 14
check(tag31491[14] == 0x00, "case13 the trial carve's terminator is at byte 14")
for Nb in (1, 2, 4):
    off, ln = object_decide_window(tag31491, 0, Nb, True, True)
    check(off > 0 and off + ln == 14 and ln == min(Nb, 14),
          "case13 N=%d: the scan window is the %d tail byte(s) before the terminator (offset %d), not 0"
          % (Nb, ln, off))
check(object_decide_window(b"\x00rest", 0, 2, True, True) == (0, 0),
      "case13 an empty string (NUL at the base) clamps to the base: no symbolic byte")
check(object_decide_window(b"ab\x00rest", 0, 8, True, True) == (0, 2),
      "case13 a string shorter than N clamps to the base and keeps its whole length")
check(object_decide_window(tag31491, 0, 2, True, False) == (0, 14),
      "case13 the non-scan (left-scan / Rule 2) placement stays at the base")
# Where a scan's tail window crashes on every input, the next round takes the head's
_tlv = bytes([0x88]) + b" " * 7
check(window_avoiding(_tlv, 0, 0, 2, False, True, ()) == (6, 2, True),
      "case13 a scan over an 8-byte object decides at its 2 tail bytes")
check(window_avoiding(_tlv, 0, 0, 2, False, True, {(0, 6), (0, 7)}) == (0, 8, False),
      "case13 the tail window avoided (all crashing): the window moves to the object's base")
check(window_avoiding(_tlv, 0, 0, 2, False, True, {(0, 0), (0, 6), (0, 7)})[0] == 6,
      "case13 both ends avoided: the window stays where the rule puts it")
# A window of 99 bytes with N=1 makes one byte symbolic, so only that
# byte crashes on every input; the avoid set must not take in the other 98
import synthesize  # noqa: E402
_dl = synthesize.deciding_locations({"n": 1, "decide_region": 0, "decide_off": 103, "decide_len": 99})
check(_dl == {(0, 103)}, "case13 an all-crashing window avoids only its N symbolic bytes, not its length")
check(synthesize.deciding_locations({"n": 4, "decide_region": 2, "decide_off": 0, "decide_len": 2})
      == {(2, 0), (2, 1)}, "case13 a window shorter than N avoids its own length")

# --------------------------------------------------------------------------- #
# Case 14: a large region is linked as binary (.incbin), not inlined; the source
# stays small and the small region keeps its inline literal (the allocator_block_array scale).
# --------------------------------------------------------------------------- #
big = (bytes([0x11]) * 8) + bytes(range(256)) * 4             # 1032 bytes, >= LINK_MIN_BYTES
carve14 = Carve({
    "format": "carve/v1", "target": "fixbig", "function": "f", "file": "x", "image": "x",
    "clang": "14", "pointer_bytes": 8, "calls_before_fault": 1,
    "crash": {"kind": "heap-buffer-overflow", "line": 1, "access_bytes": 8, "write": False,
              "side": "right", "object_size": len(big), "past_bytes": 0},
    "regions": [
        {"id": 0, "role": "target", "base_addr": "1000", "size": len(big), "alloc_size": len(big),
         "alloc_kind": "heap", "ownership": True, "shadow_span": len(big), "truncated": False,
         "global_name": None, "bytes_inline": big.hex(), "bytes_file": None,
         "pointers": [{"off": 0, "to_region": 0, "to_off": 16}], "unresolved_pointers": []},
        {"id": 1, "role": "arg", "base_addr": "2000", "size": 4, "alloc_size": 4,
         "alloc_kind": "heap", "ownership": True, "shadow_span": 4, "truncated": False,
         "global_name": None, "bytes_inline": "01020304", "bytes_file": None,
         "pointers": [], "unresolved_pointers": []},
    ],
    "args": [{"index": 0, "name": "p", "kind": "ptr", "to_region": 0, "to_off": 0}],
    "target_region": 0,
    "faulting": {"fault_addr": "1", "in_region": None, "in_region_off": None},
}, root="/nonexistent")
sig14 = {"ret": "int", "params": [["char *", "p"]], "tags": []}
plan14 = {"layout": "OWN", "n": 2, "decide_region": 0, "decide_off": 16, "decide_len": 8,
          "assume": None, "reason": "x"}
check(len(big) >= LINK_MIN_BYTES > 4, "case14 region 0 is large, region 1 small")
blobdir = tempfile.mkdtemp(prefix="vp_blob_")
h14 = emit_harness(carve14, plan14, "", sig14, blob_dir=blobdir)
check("extern const unsigned char vp_obj_bytes[];" in h14,
      "case14 the large target object is linked as an extern, not inlined")
check(".incbin" in h14 and os.path.join(blobdir, "region_0.bin") in h14,
      "case14 the large region is pulled from its region_0.bin beside the harness")
check("vp_obj_bytes[%d]" % len(big) not in h14,
      "case14 no %d-byte C array literal is emitted for the object" % len(big))
check("/* vp_region_blob vp_obj_bytes" in h14, "case14 the linked region is recorded for the KLEE build")
check("static const unsigned char vp_r1_bytes[4] = {" in h14,
      "case14 the small region stays an inline literal")
check(len(h14) < 8192, "case14 the emitted source stays small (%d bytes) though the object is %d"
      % (len(h14), len(big)))
written = write_region_blobs(carve14, blobdir)
check(written == [0], "case14 only the large region is written as a blob")
blob = open(os.path.join(blobdir, "region_0.bin"), "rb").read()
check(blob == carve14.materialized_bytes(0), "case14 the blob is byte-identical to the carve (materialized)")
check(blob[0:8] == bytes(8) and blob[8:16] == big[8:16],
      "case14 the carved pointer word is zeroed in the blob, the rest kept as carved")
check(not os.path.exists(os.path.join(blobdir, "region_1.bin")), "case14 the small region is not blobbed")
check(syntax_ok(h14, "case14"), "case14 the linked harness type-checks")
if _CLANG:                                       # the build: .incbin resolves and assembles
    _d = tempfile.mkdtemp(prefix="vp_mat_obj_")
    _src = os.path.join(_d, "h.c")
    with open(_src, "w") as _fh:
        _fh.write(h14)
    _r = subprocess.run([_CLANG, "-O0", "-c", "-DVP_SINK_OBJECT=1", "-DVP_N=2", "-I" + _INC,
                         _src, "-o", os.path.join(_d, "h.o")], capture_output=True, text=True)
    check(_r.returncode == 0, "case14 the linked harness assembles natively (the .incbin resolves)")

# emit without a blob_dir keeps a small region inline and is deterministic (small cases)
check(emit_harness(carve1, plan1, "", sig1) == emit_harness(carve1, plan1, "", sig1),
      "case14 emit is deterministic for the small inline path")

# --------------------------------------------------------------------------- #
# Case 9: a double argument and a function pointer word.
# --------------------------------------------------------------------------- #
import copy, struct
carve9f = copy.deepcopy(carve1.d)
carve9f["regions"][1]["functions"] = [{"off": 0, "addr": "5609632", "function": "my_alloc"}]
carve9f["args"] = [carve1.d["args"][0],
                   {"index": 1, "name": "scale", "kind": "float", "bits": struct.unpack("<Q", struct.pack("<d", 2.5))[0]},
                   {"index": 2, "name": "length", "kind": "ptr", "to_region": 1, "to_off": 0}]
sig9f = {"ret": "int", "params": [["char *", "buffer"], ["double", "scale"], ["int *", "length"]], "tags": []}
h9f = emit_harness(Carve(carve9f, "/nonexistent"), plan1, "", sig9f)
check("vp_a1 = (void *)(uintptr_t)(%dULL);" % struct.unpack("<Q", struct.pack("<d", 2.5))[0] in h9f,
      "case9 a double argument carries its recorded bits")
check("(double)vp_double((uintptr_t)vp_a1)" in h9f, "case9 and is passed back as a double")
check('*(void **)((char *)vp_r1 + 0) = vp_program_function(0x%08xu, "my_alloc");'
      % __import__("materialize").program_function_key("my_alloc") in h9f, "case9 a function pointer word names its function")
check(syntax_ok(h9f, "case9"), "case9 harness type-checks")

# --------------------------------------------------------------------------- #
# Case 15: a struct passed by value: the harness takes the type from
# the target's headers and passes the carved bytes under it; a pointer word is relocated.
# --------------------------------------------------------------------------- #
with open(os.path.join(_INC, "bv_shim.h"), "w") as fh:
    fh.write("struct bv { union { double f; void *p; long i; } value; int tt; };\n"
             "int parse_content_length(char *buffer, struct bv v, int k);\n")
carve15 = copy.deepcopy(carve1.d)
bv_bytes = (1000).to_bytes(8, "little") + (7).to_bytes(4, "little") + bytes(4)
carve15["args"] = [carve1.d["args"][0],
                   {"index": 1, "name": "v", "kind": "bytes", "hex": bv_bytes.hex(),
                    "pointers": [{"off": 0, "to_region": 0, "to_off": 15}]},
                   {"index": 2, "name": "k", "kind": "int", "value": 3}]
sig15 = {"ret": "int", "params": [["char *", "buffer"], ["struct bv", "v"], ["int", "k"]],
         "tags": ["struct bv;"], "headers": ["bv_shim.h"]}
h15 = emit_harness(Carve(carve15, "/nonexistent"), plan1, "", sig15)
check('#include "bv_shim.h"' in h15, "case15 a by-value struct brings the target's headers")
check("static union { struct bv v; unsigned char b[16]; } vp_u1 = {.b = {0x00, 0x00, 0x00, 0x00, "
      "0x00, 0x00, 0x00, 0x00, 0x07," in h15, "case15 the carved bytes, pointer word zeroed")
check('_Static_assert(sizeof(struct bv) == 16' in h15, "case15 the carved size is checked against the type")
check("*(void **)(vp_u1.b + 0) = (char *)vp_obj + 15;" in h15, "case15 the pointer word is relocated")
check("parse_content_length((char *)vp_a0, vp_u1.v, (int)(uintptr_t)vp_a2)" in h15, "case15 passed by value under its type")
check(syntax_ok(h15, "case15"), "case15 harness type-checks")
# natively, the definer's unit receives the carved value and the relocated pointer (the ABI
# agrees because both units see one definition)
if _CLANG:
    _d = tempfile.mkdtemp(prefix="vp_bv_")
    with open(os.path.join(_d, "h.c"), "w") as fh:
        fh.write(h15)
    with open(os.path.join(_d, "def.c"), "w") as fh:
        fh.write('#include <stddef.h>\n#include "bv_shim.h"\n'
                 "static char vp_buf[64];\n"
                 "void *vp_input(void) { return vp_buf; }\nsize_t vp_input_size(void) { return 0; }\n"
                 "void *vp_sink_object(void) { return vp_buf; }\nvoid vp_track(const void *p, size_t n) {}\n"
                 "int parse_content_length(char *buffer, struct bv v, int k) {\n"
                 "    return v.tt == 7 && k == 3 && v.value.p == buffer ? *(unsigned char *)v.value.p : -1; }\n"
                 "void vp_harness_setup(void); int vp_harness_call(void);\n"
                 "int main(void) { vp_harness_setup(); return vp_harness_call(); }\n")
    _r = subprocess.run([_CLANG, "-O0", "-DVP_N=2", "-I" + _INC, os.path.join(_d, "h.c"),
                         os.path.join(_d, "def.c"), "-o", os.path.join(_d, "t")], capture_output=True, text=True)
    _x = subprocess.run([os.path.join(_d, "t")]).returncode if _r.returncode == 0 else None
    check(_x == 0x33, "case15 natively, F receives the carved struct with its pointer relocated (%r)" % _x)
sig15o = dict(sig15)
carve15o = copy.deepcopy(carve15); carve15o["args"][1] = {"index": 1, "name": "v", "kind": "opaque"}
h15o = emit_harness(Carve(carve15o, "/nonexistent"), plan1, "", sig15o)
check("vp_u1.v" in h15o and syntax_ok(h15o, "case15o"), "case15 an uncarved by-value struct passes zero")

# --------------------------------------------------------------------------- #
# Case 16: the sink is F's own local: the carved target is an ordinary
# region, not copied into the engine's object; elsewhere a carve wider than VP_S is refused.
# --------------------------------------------------------------------------- #
h16 = emit_harness(carve1, dict(plan1, sink_local=True), "", sig1)
check("(void)vp_sink_object();" in h16 and "vp_obj = (unsigned char *)malloc(17);" in h16
      and "vp_track(vp_obj, 17);" in h16, "case16 a local sink: the target region is malloc'd and tracked")
check(syntax_ok(h16, "case16"), "case16 harness type-checks")
if _CLANG:
    _d = tempfile.mkdtemp(prefix="vp_m16_")
    carve16 = copy.deepcopy(carve1.d)
    carve16["crash"] = dict(carve16["crash"], object_size=None)     # a stack or global report
    with open(os.path.join(_d, "h.c"), "w") as fh:
        fh.write(emit_harness(Carve(carve16, "/nonexistent"), plan1, "", sig1))
    _r = subprocess.run([_CLANG, "-fsyntax-only", "-DVP_SINK_OBJECT=1", "-DVP_N=2", "-DVP_S=4", "-DVP_RZ=8",
                         "-I" + _INC, os.path.join(_d, "h.c")], capture_output=True, text=True)
    check(_r.returncode != 0 and "not the sink object" in _r.stderr,
          "case16 a 17-byte target over a 4-byte engine object is a build error, not an overflow")

# a local of F is the engine's object (vp_sink_local): the carved target region is allocated
# as its own, never copied over the local (74 bytes over a 70-byte local)
hloc = emit_harness(carve1, dict(plan1, sink_local=True), "", sig1)
check("(void)vp_sink_object();" in hloc and "unsigned char *vp_obj = (unsigned char *)malloc(17);" in hloc
      and "vp_track(vp_obj, 17);" in hloc, "case17 a local sink leaves the engine's object alone")
check(syntax_ok(hloc, "case17"), "case17 harness type-checks")

# a closure extern of a type only the project's headers name: defined as the module's bytes
cl = "typedef struct bfd_section asection;\nextern asection _bfd_std_section[4];\nextern unsigned int bfd_use_reserved_id;\n"
hext = emit_harness(carve1, dict(plan1, global_bytes={"_bfd_std_section": 1120}), cl, sig1)
check("unsigned char _bfd_std_section[1120] __attribute__((aligned(16)));" in hext
      and "unsigned int bfd_use_reserved_id;" in hext and "vp_track(_bfd_std_section, sizeof _bfd_std_section);" in hext,
      "case18 a project-typed extern is defined by its size, a plain one as declared")
check(syntax_ok(hext, "case18"), "case18 harness type-checks")
# a bool in F's signature (binutils' assign_file_to_slot): the harness includes no
# stdbool.h, so it declares F with _Bool
check(_M._harness_type("bool") == "_Bool" and _M._harness_type("const bool *") == "const _Bool *"
      and _M._harness_type("unsigned int") == "unsigned int", "case19 bool is spelt _Bool")
sigb = dict(sig1, ret="bool")
hb = emit_harness(carve1, plan1, "", sigb)
check("_Bool " in hb and syntax_ok(hb, "case19"), "case19 a harness for a bool-returning F type-checks")
lay11 = Layout(parse_structs("%struct.s = type { i64, i32 }\n"))
check(lay11.size_align("[4 x %struct.s]")[0] == 64, "layout [4 x {i64,i32}] is 64 bytes")

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
