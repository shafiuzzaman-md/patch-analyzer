"""test_dropped_region_laid.py -- a region an edit of H dropped is laid where the PoC run held it.

The agent's H drops vp_r3 and re-points r2+8 from vp_r3+16 to vp_r5+34072, since region 3
(32 bytes) lies inside region 5 (65584 bytes) at 34056 in the PoC run. A view of that H needs a place for
region 3, so emit lays such a region at the declared region holding it, and refuses where nothing holds it
or H's own pointers disagree. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import own_harness                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


R2, R3, R5, OBJ = 0x7fa9aafb5ba0, 0x6310000a8d08, 0x6310000a0800, 0x199fbe0
GEO = {2: (R2, 48), 3: (R3, 32), 4: (OBJ, 17), 5: (R5, 65584)}


def harness(r2_8="(char *)vp_r5 + 34072", r5_size=65584, with_r3=False):
    r3 = ("    unsigned char *vp_r3 = (unsigned char *)malloc(32);\n    vp_track(vp_r3, 32);\n" if with_r3 else "")
    return ("#include <stdlib.h>\nvoid vp_harness_setup(void)\n{\n"
            "    unsigned char *vp_r2 = (unsigned char *)malloc(48);\n    vp_track(vp_r2, 48);\n"
            "    unsigned char *vp_r5 = (unsigned char *)malloc(%d);\n    vp_track(vp_r5, %d);\n%s"
            "    unsigned char *vp_obj = (unsigned char *)malloc(17);\n"
            "    *(void **)((char *)vp_r2 + 8) = %s;\n"
            "    *(void **)((char *)vp_r5 + 34064) = (char *)vp_obj + 0;\n"
            "%s\n}\n" % (r5_size, r5_size, r3, r2_8, own_harness.ANCHOR))


def view(**kw):
    v = {"target_region": 4, "regions": [2, 3, 4, 5], "delta": [(3, 0, 0x41)], "extent": 17, "shared_extent": 17,
         "differs": True, "fixups": [], "extra": {}, "extra_functions": {}, "differing": {}, "shared_callees": [],
         "geometry": dict(GEO), "geometry_own": dict(GEO), "pointers_into": {3: [(2, 8, 16)]}}
    v.update(kw)
    return v


def emit(h, v):
    try:
        return own_harness.emit(h, v, "alone")
    except own_harness.NotOwn as e:
        return e


AT = "vp_ro_reg[3] = (unsigned char *)((unsigned char *)vp_r5 + 34056);"

out = emit(harness(), view())
check("a delta in the dropped region lands where the PoC run held it, inside region 5",
      isinstance(out, str) and AT in out, out)

out = emit(harness(), view(delta=[], replay_names=["f"], replay_defs=[],
                           replay_regs=["    vp_rr_reg[3] = (unsigned char *)vp_r3;",
                                        "    vp_rr_reg[5] = (unsigned char *)vp_r5;"]))
check("replayed results into the dropped region are laid there too",
      isinstance(out, str) and AT in out and "vp_ro_reg[5] = (unsigned char *)vp_r5;" in out, out)

out = emit(harness(with_r3=True), view())
check("a region H still declares keeps its own variable",
      isinstance(out, str) and "vp_ro_reg[3] = (unsigned char *)vp_r3;" in out, out)

out = emit(harness(r2_8="(char *)vp_r5 + 40000"), view())
check("a pointer word of H that disagrees with the placement refuses", isinstance(out, own_harness.NotOwn), out)

out = emit(harness(), view(geometry={**GEO, 3: (R5 + 70000, 32)}))
check("a region no declared region holds is still refused",
      isinstance(out, own_harness.NotOwn) and "region 3 is not laid down" in str(out), out)

out = emit(harness(), view(geometry_own={**GEO, 3: (R5 + 100, 32)}))
check("a candidate run that places the region elsewhere refuses", isinstance(out, own_harness.NotOwn), out)

out = emit(harness(r5_size=34000), view())
check("a holder H lays down shorter than the region's end refuses", isinstance(out, own_harness.NotOwn), out)

out = emit(harness(), view(geometry=None, geometry_own=None, pointers_into=None))
check("a view without the PoC run's geometry refuses as before", isinstance(out, own_harness.NotOwn), out)

print("ALL TESTS PASSED" if not fails else "FAILED: %d (%s)" % (len(fails), ", ".join(fails)))
sys.exit(1 if fails else 0)
