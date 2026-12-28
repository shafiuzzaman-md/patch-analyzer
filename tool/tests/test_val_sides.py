#!/usr/bin/env python3
"""VAL gets KLEE's side for every violating path, not only the MAX_VIOLATIONS the feedback lists (a path
past the list whose native run faults at the object at the reported line is confirmed like a listed one, not
refused as "M holds on it natively"). klee_feedback.violations_sided keeps every
violation's [at the reported access, pointer on the object] by ktest, feedback stores it as val_sides, and
loop.klee_sides reads it, falling back to the list. Host only. Ends with ALL TESTS PASSED."""
import collections, json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import klee_feedback as kf                                                     # noqa: E402
import loop as LP                                                              # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


N = kf.MAX_VIOLATIONS + 5
d = tempfile.mkdtemp(prefix="vp_test_val_sides_", dir=os.environ.get("TMPDIR"))
open(os.path.join(d, "stderr.txt"), "w").write("vp_sink_object:1000000\nvp_sink_object_end:1016400\n")
for i in range(N):
    open(os.path.join(d, f"test{i:06d}.ptr.err"), "w").write(
        "Error: memory error: out of bound pointer\nFile: src-vul/lept/src/pix3.c\nLine: 3378\nassembly.ll line: 7016\n"
        f"State: {i}\nStack: \n\t#000007016 in pixCountArbInRect_vul(1, 2, symbolic, symbolic, 5) at src-vul/lept/src/pix3.c:3378\n"
        "\t#100005912 in pixCountArbInRect(1, 2, symbolic, symbolic, 5) at work/synth/round5/spec/wrapper_spec.c:154\n"
        "Info: \n\taddress: (Xor w64 3\n          (Add w64 1000008\n                   (SExt w64 (ReadLSB w32 18 vp_input))))\n"
        "\texample: 1016459\n")
facts = {"report": {"site": {"file": "src/pix3.c", "function": "pixCountArbInRect", "line": 3378}},
         "f": {"name": "pixCountArbInRect", "file": "src-vul/lept/src/pix3.c"}, "poc": {"n": 14}}
out = kf.violations_sided(d, facts)
check("violations_sided returns the list, the other errors, the total and the sides", len(out) == 4, len(out))
viol, errs, total, sides = out
check("violations() keeps its three values for its callers", kf.violations(d, facts) == (viol, errs, total))
check(f"the list stops at MAX_VIOLATIONS ({kf.MAX_VIOLATIONS}), the total is {N}",
      len(viol) == kf.MAX_VIOLATIONS and total == N and not errs, (len(viol), total, errs))
check(f"the sides cover all {N} violating paths", len(sides) == N and set(sides) == {f"test{i:06d}" for i in range(N)},
      len(sides))
check("each side: at the reported access, pointer on the object",
      all(s == [True, True] for s in sides.values()), sides)
fb = json.loads(json.dumps({"violations": viol, "violations_total": total, "val_sides": sides}))
at, ptr = LP.klee_sides(fb)
check(f"klee_sides reads KLEE's side for all {N} after the JSON round trip",
      len(at) == N and len(ptr) == N and all(at.values()) and all(ptr.values()), (len(at), len(ptr)))
at2, ptr2 = LP.klee_sides({"violations": viol})
check("without val_sides (an older record, a stand-in) it falls back to the list",
      len(at2) == kf.MAX_VIOLATIONS and len(ptr2) == kf.MAX_VIOLATIONS, (len(at2), len(ptr2)))
Rec = collections.namedtuple("Rec", "declared faulted at_obj first_off excluded")
r = Rec(False, True, True, -1, False)       # M's own check passed, the guard-page run faulted at the object
stem = f"test{N - 1:06d}"                   # past the list
got, ok = LP.native_outcome(r, 3378, 3378, at.get(stem), bool(ptr.get(stem)))
check("a path past the list is confirmed by the native fault at the reported line with KLEE's pointer on the object",
      ok and got.get("site_from") == "native fault, KLEE's pointer error on the object", got)
got0, ok0 = LP.native_outcome(r, 3378, 3378, at2.get(stem), bool(ptr2.get(stem)))
check("the same path with the list alone was refused", not ok0 and not got0.get("M"), got0)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
