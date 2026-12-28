"""test_own_local.py -- a region H lays down under another name is found by the blob it is filled from.

An agent's edit of H may keep `vp_obj` for the engine's object standing for a local and
lay the carved region 0 down as `vp_region`, filled from vp_obj_bytes, or fill `r0` to `r5` through a helper,
`r0 = vp_alloc_region(vp_r0_bytes, 320)`, with no memcpy line of its own. The layout takes the variable from the
memcpy of the region's blob or from the call the blob is passed to, whatever the name, and keeps the canonical names.
Ends with ALL TESTS PASSED."""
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


R0, R1, R2 = 0x60b0000a0800, 0x60200000a010, 0x602000012340


def harness(var="vp_region", second=None):
    """The engine's object in vp_obj, the carved region under `var`."""
    r1 = ("    unsigned char *%s = (unsigned char *)malloc(8);\n    vp_track(%s, 8);\n"
          "    memcpy(%s, vp_r1_bytes, 8);\n" % (second, second, second)) if second else ""
    return ("#include <stdlib.h>\n#include <string.h>\nstatic unsigned char *vp_obj;\n"
            "void vp_harness_setup(void)\n{\n"
            "    vp_obj = (unsigned char *)vp_sink_object();\n"
            "    unsigned char *%s = (unsigned char *)malloc(3032);\n    vp_track(%s, 3032);\n"
            "    memcpy(%s, vp_obj_bytes, 3032);\n%s"
            "%s\n}\n" % (var, var, var, r1, own_harness.ANCHOR))


def harness_helper():
    """The regions filled by a helper the blob is passed to, the object canonical."""
    return ("#include <stdlib.h>\n#include <string.h>\n"
            "static unsigned char *vp_alloc_region(const unsigned char *bytes, unsigned long n)\n{\n"
            "    unsigned char *p = (unsigned char *)malloc(n);\n    memcpy(p, bytes, n);\n    return p;\n}\n"
            "void vp_harness_setup(void)\n{\n"
            "    unsigned char *vp_obj = (unsigned char *)malloc(4);\n    vp_track(vp_obj, 4);\n"
            "    memcpy(vp_obj, vp_obj_bytes, 4);\n"
            "    unsigned char *r0 = vp_alloc_region(vp_r0_bytes, 320);\n"
            "    unsigned char *r1 = vp_alloc_region(vp_r1_bytes, 16);\n"
            "%s\n}\n" % own_harness.ANCHOR)


def view(**kw):
    geo = {0: (R0, 3032)}
    v = {"target_region": 0, "regions": [0], "delta": [(0, 100, 0x41)], "extent": 16, "shared_extent": 16,
         "differs": True, "fixups": [], "extra": {}, "extra_functions": {}, "differing": {}, "shared_callees": [],
         "geometry": dict(geo), "geometry_own": dict(geo), "pointers_into": {}}
    v.update(kw)
    return v


def emit(h, v):
    try:
        return own_harness.emit(h, v, "alone")
    except own_harness.NotOwn as e:
        return e


out = emit(harness(), view())
check("region 0 laid down as vp_region (filled from vp_obj_bytes) is found, and the view writes into it",
      isinstance(out, str) and "vp_ro_reg[0] = (unsigned char *)vp_region;" in out, out)

out = emit(harness(var="vp_obj").replace("    vp_obj = (unsigned char *)vp_sink_object();\n", ""), view())
check("the canonical name vp_obj is laid down as before",
      isinstance(out, str) and "vp_ro_reg[0] = (unsigned char *)vp_obj;" in out, out)

geo2 = {0: (R0, 3032), 1: (R1, 8)}
out = emit(harness(second="vp_second"), view(regions=[0, 1], delta=[(0, 100, 0x41), (1, 2, 0x7)],
                                             geometry=dict(geo2), geometry_own=dict(geo2)))
check("a second region filled from vp_r1_bytes under another name is found too",
      isinstance(out, str) and "vp_ro_reg[1] = (unsigned char *)vp_second;" in out
      and "vp_ro_reg[0] = (unsigned char *)vp_region;" in out, out)

out = emit(harness().replace("    memcpy(vp_region, vp_obj_bytes, 3032);\n", ""), view())
check("a region filled from no blob under an unknown name is still refused",
      isinstance(out, own_harness.NotOwn) and "region 0 is not laid down" in str(out), out)

geo3 = {0: (R0, 320), 1: (R1, 16), 2: (R2, 4)}
out = emit(harness_helper(), view(target_region=2, regions=[0, 1, 2], delta=[(0, 4, 0x41), (1, 2, 0x7)],
                                  extent=4, shared_extent=4, geometry=dict(geo3), geometry_own=dict(geo3)))
check("regions filled through a helper the blob is passed to (r0, r1) are found by that call",
      isinstance(out, str) and "vp_ro_reg[0] = (unsigned char *)r0;" in out
      and "vp_ro_reg[1] = (unsigned char *)r1;" in out, out)

print("ALL TESTS PASSED" if not fails else "FAILED: %d (%s)" % (len(fails), ", ".join(fails)))
sys.exit(1 if fails else 0)
