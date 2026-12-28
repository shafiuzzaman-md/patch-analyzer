#!/usr/bin/env python3
"""What a run covers of a candidate's change, and the loop's guards.
  (1) the candidate's own changed lines in its frame are checked (own_harness.delta_reach, branchcov.fn_lines);
  (2) both outcomes of a condition a change inserts are read from a KLEE run (branchcov.outcomes), and a missing one
      is recorded and reported partly exercised at the end, never silently. It does not block phase 1: it is
      that candidate's own coverage, and own_harness.delta_reach raises BRANCH_OUTCOME_NOT_REACHED over that
      candidate's own harness, in the phase that owns it;
  (3) an edit that covers fewer of F's file's lines than the best earlier round is COVERAGE_REDUCED, unless the lost
      lines are off the slice, the patches' lines and the PoC's path and the harness states why.
KLEE in the image. Ends with ALL TESTS PASSED."""
import glob, os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


try:
    import branchcov
except ImportError as e:
    check("branchcov.py exists", False, e)
    print(f"\n{len(fails)} FAILED: {fails}")
    sys.exit(1)
import loop                                                                     # noqa: E402

VUL = "int F_patched(int *p, int n) {\n  int r = p[0];\n  return r + n;\n}\n"
CND = "int F_patched(int *p, int n) {\n  int r = p[0];\n  if (n == 0)\n    return -3;\n  return r + n;\n}\n"
own = branchcov.changed_lines(VUL, CND)
check("the candidate's own changed lines, in its numbering", own == [3, 4], own)

KLEE = shutil.which("klee") or next((p for p in ("/opt/klee_build/bin/klee",) if os.path.exists(p)), None)
if not KLEE:
    print("  skip: no klee")
else:
    import vp_layout as L
    d = tempfile.mkdtemp(prefix="vp_test_change_cov_", dir=os.environ.get("TMPDIR"))

    def run(tag, set_n):
        c = os.path.join(d, tag + ".c")
        open(c, "w").write("#include <klee/klee.h>\n" + CND.replace("int F_patched", "#line 1\nint F_patched", 1)
                           + "int main(void) {\n  int x = 1, n;\n" + set_n + "\n  return F_patched(&x, n);\n}\n")
        bc = os.path.join(d, tag + ".bc")
        subprocess.run(["clang-14", "-c", "-emit-llvm", "-g", "-O0", "-I", L.klee_include(), c, "-o", bc], check=True)
        out = os.path.join(d, "k_" + tag)
        subprocess.run([KLEE, "--output-dir=" + out, "--max-time=60s", bc], capture_output=True, text=True)
        return out

    k_one = run("one", "  n = 7;")                                   # the environment fixes n: one way only
    k_both = run("both", '  klee_make_symbolic(&n, sizeof n, "n");')
    o1 = branchcov.outcomes(k_one, "F_patched", own)
    o2 = branchcov.outcomes(k_both, "F_patched", own)
    check("a condition the environment decides one way: its other outcome is named missing",
          o1 and not (o1[0]["true"] and o1[0]["false"]), o1)
    check("with the input free both outcomes are taken", o2 and o2[0]["true"] and o2[0]["false"], o2)
    c1, cov1 = branchcov.fn_lines(k_one, "F_patched")
    check("(1) the candidate's own line the run never took is reported uncovered", 4 in c1 and 4 not in cov1,
          (sorted(c1), sorted(cov1)))

# (2) the loop's criterion and its report
fb = {"violations": [{"ktest": "t1", "at_reported_access": True}], "coverage": {}, "standin": False}
val = {"replayed": 1, "confirmed": 1}
sc = {"slice": {"in": [10, 11]}, "impacted": {"gpt": {"in": [20]}}}
br = {"gpt": {"conditions": [{"line": 627, "true": False, "false": True}],
              "missing": [{"line": 627, "true": False, "false": True}]}}
cr = loop.criteria(fb, sc, val, {"exploration_completed": True}, "", None, br)
sig, det = loop.signal_of(cr)
check("(2) a one-way condition is recorded, and does not block phase 1",
      cr["BR"] is False and cr["branch"]["gpt"]["missing"] and sig is None, (sig, det, cr["BR"]))
suffix = loop.provenance_suffix({"label": "exhaustive", "coverage": {"branch_partial": {"gpt": br["gpt"]["missing"]}}},
                                "gpt")
check("(2) at the end it is reported partly exercised on the candidate's line", "partly exercised" in suffix
      and "627:no-true" in suffix, suffix)

# (3) coverage reduction
red = loop.coverage_reduction([10, 11, 20, 30, 31], [10, 11, 20], sc, [10, 11], "int x;", 2)
check("(3) lines lost off the protected set, no reason stated: blocked", red and red["blocked"]
      and red["lost"] == [30, 31] and not red["protected"], red)
red2 = loop.coverage_reduction([10, 11, 20, 30], [10, 11, 20], sc, [10, 11],
                               "/* VP_COVERAGE_REDUCED: the retry loop at 30 needs a second stream */", 2)
check("(3) with the reason stated and nothing protected lost: allowed", red2 and not red2["blocked"]
      and "retry loop" in red2["reason"], red2)
red3 = loop.coverage_reduction([10, 11, 20, 30], [10, 30], sc, [10, 11],
                               "/* VP_COVERAGE_REDUCED: shorter */", 2)
check("(3) losing a slice or a patch's line blocks even with a reason", red3 and red3["blocked"]
      and red3["protected"] == [11, 20], red3)
cr3 = loop.criteria(fb, sc, val, {"exploration_completed": True}, "", red)
sig3, det3 = loop.signal_of(cr3)
check("(3) the round's signal is COVERAGE_REDUCED with the lost lines as evidence",
      sig3 == "COVERAGE_REDUCED" and "30 31" in det3, (sig3, det3))
import signals
check("the new signals are in the agent's vocabulary",
      signals.agent_visible("COVERAGE_REDUCED") and signals.agent_visible("BRANCH_OUTCOME_NOT_REACHED"))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
