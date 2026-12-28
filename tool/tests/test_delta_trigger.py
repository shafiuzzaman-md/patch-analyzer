#!/usr/bin/env python3
"""CANDIDATE_DELTA_NOT_REACHED triggers the candidate-side agent: own_edit lists it among its
triggers, run.py asks the agent and flags the verdict CHANGE_PARTLY_EXERCISED rather than abandoning the
candidate, and the feedback names the unreached own
lines and the outcome never taken of each condition of the change (a KLEE toy). Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


import own_edit, own_harness                                                     # noqa: E402
check("own_edit is triggered by CANDIDATE_DELTA_NOT_REACHED", "CANDIDATE_DELTA_NOT_REACHED" in own_edit.TRIGGERS)
run_text = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
i = run_text.find('if DELTA["missing"]:')
blk = run_text[i:i + 900] if i >= 0 else ""
check("run.py asks the candidate-side agent, and no longer abandons the candidate",
      blk.find('g2_try("CANDIDATE_DELTA_NOT_REACHED"') >= 0
      and 'candidate_undecided("CANDIDATE_DELTA_NOT_REACHED"' not in blk
      and "CHANGE_PARTLY_EXERCISED" in blk,
      blk[:400])

# The block above also runs where the exploration decided nothing, and v is then a Feedback, which
# carries no flags. The flag goes through classify.add_flag, which is checked here on both shapes
# rather than by reading the source.
import classify as C                                                             # noqa: E402
check("run.py flags through add_flag, not by assigning the attribute",
      "C.add_flag(v, \"CHANGE_PARTLY_EXERCISED\")" in blk
      and 'v.flags = list(v.flags) + ["CHANGE_PARTLY_EXERCISED"]' not in blk, blk[:400])
_v = C.Verdict(C.PATCH_VERIFIED, C.EXHAUSTIVE)
C.add_flag(_v, "CHANGE_PARTLY_EXERCISED")
check("a verdict carries the flag", _v.flags == ["CHANGE_PARTLY_EXERCISED"], _v.flags)
C.add_flag(_v, "CHANGE_PARTLY_EXERCISED")
check("and carries it once", _v.flags == ["CHANGE_PARTLY_EXERCISED"], _v.flags)
_f = C.Feedback("EXPLORATION_PARTIAL", "the exploration stopped at its limit")
try:
    C.add_flag(_f, "CHANGE_PARTLY_EXERCISED")
    _ok, _d = not hasattr(_f, "flags"), ""
except Exception as e:
    _ok, _d = False, f"{type(e).__name__}: {e}"
check("an inadequate experiment takes the call without raising and keeps no flags", _ok, _d)
fb = getattr(own_harness, "delta_feedback", None)
check("own_harness.delta_feedback exists", fb is not None)
KLEE = shutil.which("klee") or next((p for p in ("/opt/klee_build/bin/klee",) if os.path.exists(p)), None)
if fb is not None and KLEE:
    import vp_layout as L
    d = tempfile.mkdtemp(prefix="vp_test_delta_trigger_", dir=os.environ.get("TMPDIR"))
    c = os.path.join(d, "t.c")
    open(c, "w").write("#include <klee/klee.h>\nint F_patched(int *p, int n) {\n  int r = p[0];\n  if (n == 0)\n"
                       "    return -3;\n  return r + n;\n}\nint main(void) {\n  int x = 1, n = 7;\n"
                       "  return F_patched(&x, n);\n}\n")
    bc = os.path.join(d, "t.bc")
    subprocess.run(["clang-14", "-c", "-emit-llvm", "-g", "-O0", "-I", L.klee_include(), c, "-o", bc], check=True)
    ko = os.path.join(d, "k")
    subprocess.run([KLEE, "--output-dir=" + ko, "--max-time=60s", bc], capture_output=True, text=True)
    T = types.SimpleNamespace(function="F")
    text = fb(T, {"missing": ["own 5"], "own_lines": [4, 5], "own_missing": [5]}, ko)
    check("the feedback names the unreached own line and the condition's missing outcome",
          "own changed lines not reached: 5" in text and "line 4: the true outcome is never taken" in text, text)
elif not KLEE:
    print("  skip: no klee")
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
