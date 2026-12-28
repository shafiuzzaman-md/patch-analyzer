#!/usr/bin/env python3
"""A nested block of a recorded result that is a carved region is that region (materialize._rr_tree).
A recorded struct may hold a pointer into region 1, the target object; a fresh copy of the nested block would
have F write into a buffer M never sees.
Checked on a toy record: the struct's word into region 1 gives t[1] = vp_rr_reg[1] + 16 and no fresh copy of it; a
nested block outside every region stays a fresh copy. No image needed. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize                                                          # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


R1 = 0x7f0000001000                          # region 1's base in the PoC run
HEAP = 0x5a0000002000                        # a heap block no region holds
le = lambda v: v.to_bytes(8, "little").hex()
struct = "00" * 8 + le(R1 + 16) + le(HEAP) + "00" * 8     # word 8 -> region 1 + 16, word 16 -> the heap block
carve = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1,
                           "pointer_bytes": 8, "crash": {"line": 2, "object_size": 64},
                           "args": [], "regions": [
                               {"id": 0, "size": 8, "role": "path", "base_addr": str(0x600000), "bytes_inline": "00" * 8},
                               {"id": 1, "size": 64, "role": "target", "base_addr": str(R1), "bytes_inline": "00" * 64}]},
                          "/nonexistent")
rec = {"ret": le(0x5b0000003000), "seq": 0, "line": 3,
       "block": {"hex": struct, "size": 32,
                 "nested": [{"idx": 1, "parent": 0, "off": 8, "size": 48, "hex": "11" * 48},
                            {"idx": 2, "parent": 0, "off": 16, "size": 8, "hex": "22" * 8}]}}
lines, chains, _cuts = materialize._rr_tree(carve, "vp_rr_b0_0", rec, 0)
text = "\n".join(lines)
check("the word into region 1: t[1] is vp_rr_reg[1] + 16", "t[1] = t[0] ? (unsigned char *)(vp_rr_reg[1] + 16) : 0;" in text,
      text)
check("and no fresh copy of it", "vp_rr_b0_0_n1" not in text, text)
check("the heap block outside every region stays a fresh copy", "vp_rr_block(vp_rr_b0_0_n2, sizeof vp_rr_b0_0_n2, 8)" in text,
      text)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
