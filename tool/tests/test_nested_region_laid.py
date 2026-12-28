"""test_nested_region_laid.py -- a region the PoC run holds inside another is laid inside it, and C1 refuses a harness that lays
it elsewhere.

Region 3 (32 bytes) lies inside region 5 (65584 bytes) at offset 34056 in the PoC run. A draft that lays
region 3 as a block of its own, or an edit that moves it past region 5's end, changes the layout F runs on.
The containment computation (materialize.holder) places a held region in the draft and is checked in C1 for
every edit, with the region, its holder and the offset the agent needs. The target object stays the engine's
own (allocator_block_array's split lays it apart from its block by design). Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import materialize                                                                # noqa: E402
import harness_check as hc                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


R2, R3, R5, OBJ = 0x7fa9aafb5ba0, 0x6310000a8d08, 0x6310000a0800, 0x199fbe0

print("[1. the containment computation]")
geo = {2: (R2, 48), 3: (R3, 32), 4: (OBJ, 17), 5: (R5, 65584)}
check("region 3 lies in region 5 at 34056", materialize.holder(geo, 3) == (5, 34056))
check("a region nothing holds has no holder", materialize.holder(geo, 5) is None and materialize.holder(geo, 2) is None)
nest = {1: (0x1000, 0x1000), 2: (0x1100, 0x100), 3: (0x1110, 0x10)}
check("the smallest holder is the one", materialize.holder(nest, 3) == (2, 0x10) and materialize.holder(nest, 2) == (1, 0x100))
same = {4: (0x2000, 16), 6: (0x2000, 16)}
check("of two regions with one range the lower id holds the other",
      materialize.holder(same, 6) == (4, 0) and materialize.holder(same, 4) is None)
check("a holder can be restricted", materialize.holder(geo, 3, lambda x: x != 5) is None)


def region(rid, role, base, size, pointers=()):
    return {"id": rid, "role": role, "base_addr": str(base), "size": size, "alloc_size": size, "alloc_kind": "heap",
            "ownership": True, "truncated": False, "global_name": None, "bytes_inline": "00" * size, "bytes_file": None,
            "pointers": list(pointers), "unresolved_pointers": [], "functions": []}


def carve_doc(obj=OBJ):
    return {"format": "carve/v1", "target": "fixcontain", "function": "ps_font_def_func", "pointer_bytes": 8,
            "crash": {"kind": "global-buffer-overflow", "line": 9, "access_bytes": 20, "write": False,
                      "side": "right", "object_size": 17},
            "regions": [region(2, "arg", R2, 48, [{"off": 8, "to_region": 3, "to_off": 16},
                                                  {"off": 16, "to_region": 5, "to_off": 39784}]),
                        region(3, "path", R3, 32, [{"off": 8, "to_region": 4, "to_off": 0}]),
                        region(4, "target", obj, 17), region(5, "path", R5, 65584)],
            "args": [{"index": 0, "name": "s", "kind": "ptr", "to_region": 2, "to_off": 0}],
            "target_region": 4, "calls": {}}


carve = materialize.Carve(carve_doc(), tempfile.mkdtemp(prefix="vp_nested_region_laid_"))
B5 = 0x7f0000100000


def got(r3_at, obj_at=0x7f0000500000):
    return {"reached_F": True, "partial": [], "args": {}, "ptrs": {},
            "regs": {2: (0x7f0000000000, bytes(48)), 3: (r3_at, bytes(32)), 4: (obj_at, bytes(17)),
                     5: (B5, bytes(65584))}}


def contain_fails(res):
    return [f for f in res["failures"] if "lies inside region" in f]


print("[2. C1 on the layout]")
res = hc.compare_state(carve, got(B5 + 65584 + 8))
fx = contain_fails(res)
check("the layout (region 3 eight bytes past region 5's end) is refused", not res["ok"] and len(fx) == 1, res)
check("the diagnostic names the region, its holder and the offset to use",
      fx and "region 3 (32 bytes) lies inside region 5 at offset 34056" in fx[0]
      and "outside region 5 (+65592 bytes from its base)" in fx[0] and "region 5's base + 34056" in fx[0], fx)
check("the layout (region 3 at region 5's base + 34056) passes",
      not contain_fails(hc.compare_state(carve, got(B5 + 34056))))
fx = contain_fails(hc.compare_state(carve, got(B5 + 100)))
check("a held region at the wrong offset inside its holder is refused with that offset",
      fx and "at region 5's base + 100;" in fx[0], fx)
check("a stub region is the closure's and not checked",
      not contain_fails(hc.compare_state(carve, got(B5 + 65592), stub={3: "s"})))
inside = materialize.Carve(carve_doc(obj=R5 + 1000), tempfile.mkdtemp(prefix="vp_nested_region_laid_"))
check("the target object stays the engine's own even where the PoC run holds it in a region",
      not contain_fails(hc.compare_state(inside, got(B5 + 34056))))

print("[3. the draft lays a held region inside its holder]")
sig = {"ret": "int", "params": [["void *", "s"]], "tags": []}
plan = {"layout": "OWN", "n": 2, "decide_region": 2, "decide_off": 0, "decide_len": 2, "reason": "x"}
try:
    h = materialize.emit_harness(carve, plan, "", sig)
except Exception as e:
    h = "%s: %s" % (type(e).__name__, e)
i5 = h.find("unsigned char *vp_r5 = (unsigned char *)malloc(65584);")
i3 = h.find("unsigned char *vp_r3 = vp_r5 + 34056;")
check("region 3 is laid at region 5's base + 34056, after region 5", 0 <= i5 < i3, h[:600])
check("and it is neither allocated nor tracked on its own",
      "malloc(32)" not in h and "vp_track(vp_r3" not in h and "memcpy(vp_r3, vp_r3_bytes, 32);" in h, h[:600])
check("the pointer into region 3 resolves through it", "*(void **)((char *)vp_r2 + 8) = (char *)vp_r3 + 16;" in h)
check("the target object is still the engine's own", "vp_r4" not in h and "vp_obj" in h)

print("ALL TESTS PASSED" if not fails else "FAILED: %d (%s)" % (len(fails), ", ".join(fails)))
sys.exit(1 if fails else 0)
