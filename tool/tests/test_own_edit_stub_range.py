#!/usr/bin/env python3
"""The candidate side (own_edit) under the same C2 rule as synthesis: a stub for a call the
candidate's own run never made may narrow its result (vp_g2_assume) only to a range every return of the real callee
lies in, stated as /* VP_STUB_RANGE: return in [lo, hi]: <why> */ and checked against the callee's definition in the
program's tree; the narrowing must keep every value of that range. A narrowing that restates the candidate's own
recorded results stays accepted. Host only (clang for the assume check). Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import own_edit as OE                                                           # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_g2_range_", dir=os.environ.get("TMPDIR"))
os.makedirs(os.path.join(d, "proj", "src"))
open(os.path.join(d, "proj", "src", "lib.c"), "w").write(
    "int added_call(void *ctx, int n) {\n  if (!ctx)\n    return -1;\n  if (n > 9)\n    return -2;\n  return 0;\n}\n")
T = types.SimpleNamespace(source_tree=lambda: d, source_file="proj/src/F.c", cflags=[], name="toy",
                          path=lambda n: os.path.join(d, n))
work = os.path.join(d, "work")


def stub(assume, mark=""):
    return ("int added_call(void *ctx, int n)\n{\n" + (f"    /* {mark} */\n" if mark else "")
            + "    vp_hv_begin(VP_G2_K_added_call);\n    int r = vp_hv_word(0);\n"
            + (f"    vp_g2_assume({assume});\n" if assume else "") + "    return r;\n}\n")


sig = ("own_edit.stub_problems takes the target", "target" in OE.stub_problems.__code__.co_varnames)
check(*sig)
if sig[1]:
    p = OE.stub_problems("added_call", stub("r < 0"), {}, ["added_call"], work, T)
    check("an unrecorded call narrowed with no stated range is refused",
          any("never made" in x and "VP_STUB_RANGE" in x for x in p), p)
    p = OE.stub_problems("added_call", stub("r >= -2 && r <= 0", "VP_STUB_RANGE: return in [-2, 0]: -1, -2 or 0"),
                         {}, ["added_call"], work, T)
    check("narrowed to a stated range the callee's definition bears out: accepted", p == [], p)
    p = OE.stub_problems("added_call", stub("r == 0", "VP_STUB_RANGE: return in [-2, 0]: -1, -2 or 0"),
                         {}, ["added_call"], work, T)
    check("narrowed past the stated range (it excludes -1, -2): refused", any("excludes a value" in x for x in p), p)
    p = OE.stub_problems("added_call", stub("r >= 0", "VP_STUB_RANGE: return in [0, 5]: wrong"), {}, ["added_call"],
                         work, T)
    check("a stated range the definition contradicts: refused", any("does not bear out" in x for x in p), p)
    p = OE.stub_problems("added_call", stub(""), {}, ["added_call"], work, T)
    check("an unconstrained stub stays accepted", p == [], p)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
