#!/usr/bin/env python3
"""The report's chunk holds a carved region that starts past the chunk's first byte.

  a program allocator that keeps a header before the pointer it hands out (fz_malloc's size
  word): ASan names the whole chunk, the carve the object F was given, 16 bytes in. That region
  is the target, and the object runs from its base to the chunk's end; the criteria's other
  target region (another argument) is not taken instead.
  a region that is a heap chunk of its own is never taken as an interior of another one.

Host only. Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture                                                         # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


def _reg(i, role, base, size, kind="heap", own=True):
    return {"id": i, "role": role, "base_addr": str(base), "size": size, "alloc_size": size if own else None,
            "alloc_kind": kind, "ownership": own, "shadow_span": size, "global_name": None,
            "_bytes_hex": "00" * size, "pointers": [], "unresolved_pointers": []}


lo = 0x51d000000a80
rep = {"kind": "heap-buffer-overflow", "object_size": 2056, "region_lo": lo, "region_hi": lo + 2056,
       "fault_addr": lo + 2056}
regs = [_reg(0, "target", 0x7000000, 60400), _reg(1, "arg", lo + 16, 2040, kind="unknown", own=False)]
check("target_region_id: the region 16 bytes into the chunk", capture.target_region_id(regs, rep) == 1,
      capture.target_region_id(regs, rep))
d = capture.build_carve_json("t", "f", "x.c", "img", "18", rep, [dict(r) for r in regs], [], 1,
                             criteria=[{"role": "target"}, {"role": "arg"}])
check("the interior region is the target, the other argument's region is not",
      d["target_region"] == 1 and d["regions"][1]["role"] == "target", d["target_region"])
check("its object runs to the chunk's end; the report's chunk is kept",
      d["crash"]["object_size"] == 2040
      and d["crash"]["reported_object"] == {"size": 2056, "region_lo": str(lo), "interior_off": 16},
      d["crash"])
check("the fault is the object's end", int(d["faulting"]["fault_addr"]) == lo + 16 + 2040)
own = [_reg(0, "target", 0x7000000, 60400), _reg(1, "arg", lo + 16, 64)]
check("a chunk of its own inside the named range is not an interior",
      capture.target_region_id(own, rep) is None)
whole = [_reg(0, "target", lo, 2056)]
dw = capture.build_carve_json("t", "f", "x.c", "img", "18", rep, whole, [], 1, criteria=[])
check("the chunk itself carved: the report's size stands",
      dw["target_region"] == 0 and dw["crash"]["object_size"] == 2056
      and "reported_object" not in dw["crash"], dw["crash"])

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
