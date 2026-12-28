#!/usr/bin/env python3
"""A finding is re-asked one frame up, and the answer depends on the caller.

Two candidates against the same caller:

  halffix   overruns on inputs the caller passes straight down, so its finding
            must survive.
  overbroad differs from the original only on a value length of one, which this
            caller rejects before calling down, so its finding must not.

The second is only allowed to be reported as caller-impossible if the frame-1 run
was exhaustive. An incomplete search that saw nothing has not shown anything.
"""
import os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
N = int(os.environ.get("VP_N_ESC", "3"))
TARGET = os.environ.get("VP_ESC_TARGET", "tlv")      # the target with a caller
sys.path.insert(0, L.DIFFERENTIAL_ANALYSIS); import escalate                      # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(f"  {'ok:  ' if ok else 'FAIL:'} {name}" + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

print("[the classes a negative verdict rests on]")
import classify as C                                                              # noqa: E402
k = {"crash_removed": 1, "effects_agree": 1, "candidate_violates_bound": 1, "effects_differ": 0}
check("Complete fix but functionality differs rests on a regression as much as on changed effects",
      escalate.resting(k, escalate.NEGATIVE[C.FIXES_BUT_CHANGES]) == {"candidate_violates_bound": 1})
check("STILL CRASHES rests on the violation alone",
      escalate.resting(k, escalate.NEGATIVE[C.STILL_CRASHES]) == {"candidate_violates_bound": 1})



print(f"[the same caller, two candidates, all {N}-byte inputs]")
for cand, must_survive in (("halffix", True), ("overbroad", False)):
    r = subprocess.run([sys.executable, L.script("escalate.py"), cand, str(N)],
                       capture_output=True, text=True,
                       env=dict(os.environ, VP_TARGET=TARGET))
    out = r.stdout + r.stderr
    survived = "finding SURVIVES one frame up" in out
    impossible = "CALLER_IMPOSSIBLE" in out
    unsound = "not evidence that the finding is unreachable" in out
    frames = re.findall(r"VERDICT (.*?)\s+\[(\w+)\]", out)
    if must_survive:
        check(f"{cand}: the finding survives at the caller", survived,
              out[-300:] if not survived else "")
    else:
        check(f"{cand}: the finding does not survive at the caller",
              impossible or unsound, out[-300:] if not (impossible or unsound) else "")
        check(f"{cand}: and that is claimed only from an exhaustive frame-1 run",
              impossible and not unsound,
              "reported as not-observed because the run was incomplete"
              if unsound else "")
    check(f"{cand}: both frames produced a verdict", len(frames) == 2,
          f"got {frames}")

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)} "
      f"({len(fails)} failures)")
sys.exit(1 if fails else 0)
