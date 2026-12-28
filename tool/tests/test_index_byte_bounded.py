"""test_index_byte_bounded.py -- an input byte released as an index into the target object is bounded to the object's extent.

Enumtag (arg 1 bytes 0-3) indexes priv->obj_cache[enumtag] at offset 56 + 40*enumtag inside the 602-byte
target object, with no bound in the function. Released fully, KLEE finds a far out-of-bound pointer the native
guard-page replay cannot confirm (the access overshoots the guard), which blocks VAL. widen bounds such a byte
to the extent's index range [0, (extent + rz - base)/stride]. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import widen                                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


ADDR = ("(ReadLSB w64 N0:(Extract w32 0 (Add w64 56\n   (Mul w64 40\n   (SExt w64 (ReadLSB w32 8 vp_input)))))"
        " const_arr1)\n\texample: 42949672960\n\trange: [0, 85899345920]\n")
print("[1. the affine offset]")
check("base 56, stride 40, the input bytes 8-11", widen._affine_offset(ADDR) == (56, 40, [8, 9, 10, 11]))
check("a bare Mul has base 0", widen._affine_offset("(Mul w64 24 (ZExt w64 (ReadLSB w32 4 vp_input)))") == (0, 24, [4, 5, 6, 7]))
check("a bare Add has stride 1", widen._affine_offset("(Add w64 16 (SExt w64 (ReadLSB w16 2 vp_input)))") == (16, 1, [2, 3]))
check("an address with no vp_input read is not affine", widen._affine_offset("(Add w64 8 (ReadLSB w64 0 const_arr1))") is None)

print("[2. the extent bound over a run's errors]")
errs = {"test000004": ("ptr", "Error: memory error: out of bound pointer\nInfo:\n\taddress: " + ADDR),
        "test000007": ("vpm", "Error: M failed\nInfo:\n\taddress: (Add w64 56 (Mul w64 40 (SExt w64 (ReadLSB w32 8 vp_input))))\n\texample: 96\n\trange: [96, 96]\n"),
        "test000009": ("early", "")}
WIN = widen.GUARD_WINDOW
out = widen.over_extent_bounds(".", errs, 8, 602)
check("the far overshoot (offset 4.29e10) is bounded, the in-window one (96) is not",
      out == {frozenset({0, 1, 2, 3}): (602 + WIN) // 40}, out)
check("the bound is the displacement within object + the guard page", out.get(frozenset({0, 1, 2, 3})) == (602 + WIN) // 40)
check("an absolute-address base is handled (not a small offset)",
      widen.over_extent_bounds(".", {"t": ("ptr", "address: (Add w64 22620728262728 (Mul w64 40 "
          "(SExt w64 (ReadLSB w32 8 vp_input))))\n\texample: 22654508587448\n\trange: [22534828916808, 22706627608608]\n")}, 8, 602)
      == {frozenset({0, 1, 2, 3}): (602 + WIN) // 40})
check("a smaller extent gives a tighter bound",
      widen.over_extent_bounds(".", {"t": ("ptr", "address: " + ADDR + "example: 999999999\n\trange: [0, 85899345920]\n")}, 8, 216)
      == {frozenset({0, 1, 2, 3}): (216 + WIN) // 40})
check("a stride wider than the window yields no bound",
      widen.over_extent_bounds(".", {"t": ("ptr", "address: (Mul w64 999999 (SExt w64 (ReadLSB w32 8 vp_input)))"
          "\n\texample: 999999999\n\trange: [0, 85899345920]\n")}, 8, 602) == {})
check("an in-window access (range span 0) yields no bound even if affine",
      widen.over_extent_bounds(".", {"test000007": errs["test000007"]}, 8, 602) == {})
check("a ptr access whose range span fits the object + guard is not bounded",
      widen.over_extent_bounds(".", {"t": ("ptr", "address: (Add w64 56 (Mul w64 40 (SExt w64 (ReadLSB w32 8 vp_input))))"
          "\n\texample: 400\n\trange: [56, 4000]\n")}, 8, 602) == {})

print("[3. range_expr builds the bound as C over vp_in]")
rx = widen.range_expr([0, 1, 2, 3], 0, 13)
check("the 4-byte value is assembled low byte first and bounded [0, 13]",
      "((unsigned long long)vp_in[0] << 0)" in rx and "((unsigned long long)vp_in[3] << 24)" in rx
      and ">= 0ULL" in rx and "<= 13ULL" in rx, rx)

print("ALL TESTS PASSED" if not fails else "FAILED: %d (%s)" % (len(fails), ", ".join(fails)))
sys.exit(1 if fails else 0)
