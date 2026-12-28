#!/usr/bin/env python3
"""test_relaxation_and_verdict_corrections.py -- four properties of the relaxation and the verdict.

a. the relaxation budget bounds its own runs, not the agent's deliberation, so a long submit call does not
   keep the proposed domain from being run.
b. a STILL CRASHES verdict is not returned where no violating path is one the vulnerable version
   also ran AND crashes were seen removed, and its witness is an attributable path when one exists.
c. a cell that is zero only because its paths went uncounted says so.
d. the approxmc fallback is off by default, because pyapproxmc 4.3.3 discards projected variables its
   preprocessing finds unconstrained.
Ends with ALL TESTS PASSED.
"""
import io, contextlib, inspect, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import classify as C                                                           # noqa: E402
import signals as SIG                                                          # noqa: E402
from classify import Path                                                      # noqa: E402
fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def decide(paths, **kw):
    kw.setdefault("violation_present", True)
    kw.setdefault("exploration_completed", True)
    return C.decide(paths, **kw)


# the path shapes, as classify.classify reads them (common/classify.py)
def remaining(i):       # violating, and the vulnerable version violated here too: attributable
    return Path(1, 1, 1, 0, ktest="t_rem%d" % i)


def unmeasured(i):      # violating, and the vulnerable version never ran here
    return Path(1, 0, 1, 0, v_ran=False, ktest="t_unm%d" % i)


def introduced(i):      # violating, and the vulnerable version ran clean here: a regression
    return Path(1, 0, 1, 0, ktest="t_new%d" % i)


def removed(i):         # the vulnerable version violated, the candidate does not
    return Path(1, 1, 0, 1, ktest="t_fix%d" % i)


print("[a. the relaxation budget counts its runs, not the agent]")
import widen as WD                                                            # noqa: E402
wsrc = inspect.getsource(WD)
rsrc = inspect.getsource(WD.relax)
check("the relaxation has a spent() of its own", "def spent():" in rsrc,
      [l.strip() for l in rsrc.splitlines() if "def spent" in l])
check("and it subtracts what the agent spent", "return time.time() - t0 - agent_s[0]" in rsrc,
      [l.strip() for l in rsrc.splitlines() if "agent_s[0]" in l][:4])
check("both budget checks in relax go through it", rsrc.count("if spent() > budget:") == 2,
      rsrc.count("if spent() > budget:"))
check("neither of them still measures raw wall clock",
      "time.time() - t0 > budget" not in rsrc, "still present in relax")
check("the widening, which calls no agent, is left as it was",
      wsrc.count("time.time() - t0 > budget") == 1, wsrc.count("time.time() - t0 > budget"))
check("every agent call in the relaxation is taken off the budget",
      rsrc.count("agent_s[0] += time.time() - _t_agent") == 2,
      rsrc.count("agent_s[0] += time.time() - _t_agent"))
check("one accumulator per relaxation, so a later pass starts clean",
      rsrc.count("agent_s = [0.0]") == 1)
check("the budget message is unchanged, which test_relaxation_budget_outcome pins",
      'the run did not happen: the relaxation budget of %ds is spent' in rsrc)

print("[b. a verdict needs a path the vulnerable version also ran]")
check("the signal is in the vocabulary, so the Feedback can be built",
      "VIOLATION_NOT_ATTRIBUTABLE" in SIG.ALL, sorted(SIG.ALL)[:3])
# 15 of 15 violating paths unmeasured, 8 crashes seen removed
g = decide([unmeasured(i) for i in range(15)] + [removed(i) for i in range(8)])
check("no attributable violation and a crash removed is not a verdict",
      isinstance(g, C.Feedback) and g.signal == "VIOLATION_NOT_ATTRIBUTABLE",
      getattr(g, "label", None) or g.signal)
check("and it says both halves of why", "ran on none of them" in g.detail and "removed" in g.detail,
      g.detail)
check("the counts travel with it", g.counts["candidate_violates_bound"] == 15
      and g.counts["crash_removed"] == 8, g.counts)
# the pinned case: one unmeasured violation, nothing seen removed, still convicts
u = decide([unmeasured(0)], violation_present=False)
check("one unmeasured violation with nothing removed still convicts, as classify_test pins",
      isinstance(u, C.Verdict) and u.label == C.STILL_CRASHES, getattr(u, "signal", None) or u.label)
check("and it still says the split was not measured", "not measured" in u.reason, u.reason)
check("the flag is still raised", "VULNERABLE_NOT_RUN" in u.flags, u.flags)
# 42 unmeasured, 7 attributable, 11 removed
p = decide([unmeasured(i) for i in range(42)] + [remaining(i) for i in range(7)]
           + [removed(i) for i in range(11)])
check("an attributable violation among unmeasured ones still convicts",
      isinstance(p, C.Verdict) and p.label == C.STILL_CRASHES, getattr(p, "signal", None) or p.label)
check("and the witness is one the vulnerable version ran, never an unmeasured path",
      p.witness.startswith("t_rem"), p.witness)
# the noop: every violating path attributable
n = decide([remaining(i) for i in range(64)])
check("the no-op keeps its verdict", isinstance(n, C.Verdict) and n.label == C.STILL_CRASHES,
      getattr(n, "signal", None) or n.label)
check("and witnesses it with an attributable path", n.witness.startswith("t_rem"), n.witness)
# every violation measured new, with a crash removed: the behaviour change, untouched
r = decide([introduced(0), removed(0)])
check("a measured regression is still a behaviour change, not the new signal",
      isinstance(r, C.Verdict) and r.label == C.FIXES_BUT_CHANGES,
      getattr(r, "signal", None) or r.label)
check("no violating path at all is untouched by the gate",
      isinstance(decide([removed(0)]), C.Verdict))

print("[c. a cell nobody counted does not print as a measured zero]")
try:
    import count as CT
    HAVE = True
except Exception as e:                      # the counting interpreter owns z3
    HAVE = False
    print(f"  (count.py needs its own interpreter: {type(e).__name__}: {str(e)[:70]})")
csrc = open(os.path.join(os.path.dirname(HERE), "patch_impact_analysis", "count.py")).read()
check("the tally exists", "UNCOUNTED_BY_CELL = {}" in csrc)
check("impact() resets it, so one candidate does not inherit another's",
      "global ASSIGNMENT, UNCOUNTED_BY_CELL" in csrc)
check("a path the phase never reached is tallied against its cell",
      csrc.count("UNCOUNTED_BY_CELL[cell] = UNCOUNTED_BY_CELL.get(cell, 0) + 1") == 2,
      csrc.count("UNCOUNTED_BY_CELL[cell] = UNCOUNTED_BY_CELL.get(cell, 0) + 1"))
check("and the phase deadline stops claiming the counter timed out on a path it never reached",
      "spent before this path" in csrc
      # count_path, count_conj and count_union report their own TimeoutExpired, where the counter
      # really did run; the deadline branch's message is the continued f-string, the one with a trailing space
      and 'the counter did not return in time "' not in csrc,
      [l.strip() for l in csrc.splitlines() if "did not return in time" in l][:4])
check("a path the phase never reached still counts as a time limit, so a time-limited count "
      "still reports COUNT_BUDGET_EXHAUSTED and not an incomplete measurement",
      'skipped = sum("spent before this path" in u for u in uncounted)' in csrc
      and 'timed_out = sum("did not return in time" in u for u in uncounted) + skipped' in csrc,
      [l.strip() for l in csrc.splitlines() if "timed_out" in l][:3])
check("and the summary names how many were never reached",
      "of them never reached" in csrc, "absent")
# tests/test_count_phase.py is the behavioural proof of the two above: it runs impact() with a 1s
# phase budget and asserts the shortfall is a budget.

if HAVE:
    cells = {n: 0 for n, _ in CT.VULN_CELLS + CT.FUNC_CELLS}
    cells[CT.TRIVIAL] = 0
    cells["remaining"] = 500
    CT.UNCOUNTED_BY_CELL = {"removed": 11, "remaining": 3}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        CT.report(dict(cells), 1000, 14, "ganak")
    out = buf.getvalue()
    CT.UNCOUNTED_BY_CELL = {}
    check("a zero cell whose paths went uncounted says unmeasured",
          "removed" in out and "unmeasured, 11 path(s) uncounted" in out,
          [l for l in out.splitlines() if "removed" in l][:2])
    check("a counted cell with uncounted paths says it is a lower bound",
          "a lower bound, 3 path(s) uncounted" in out,
          [l for l in out.splitlines() if "remaining" in l][:2])
    rows = [l for l in out.splitlines() if l.strip().startswith("introduced")]
    check("a cell with nothing uncounted says neither, on its own row",
          rows and not any("uncounted" in l for l in rows), rows or out[:300])

print("[d. the approxmc fallback is off until the binary is vendored]")
check("the default is off", 'os.environ.get("VP_APPROX_FALLBACK", "0")' in csrc,
      [l.strip() for l in csrc.splitlines() if "VP_APPROX_FALLBACK" in l][:3])
check("the reason is recorded with its measurement, not just asserted",
      "38624" in csrc and "pyapproxmc" in csrc and "711121984041503214796800" in csrc)
check("and what would turn it back on is named",
      "approxmc binary is what turns this back on" in csrc, "absent")
if HAVE:
    check("so FALLBACK is False with nothing set in the environment",
          CT.FALLBACK is False or os.environ.get("VP_APPROX_FALLBACK") == "1", CT.FALLBACK)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
