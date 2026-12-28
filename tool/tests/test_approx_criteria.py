"""The criteria of the approximate-count fallback.

(a) only functionality cells are estimated; (b) only after the exact counter's time limit, and while the phase has
time; (c) only by a trusted approxmc binary, for at most APPROX_MAX paths; (d) only after the estimate agrees with
the exact counter on this run's own paths; (e) never a union, and an estimated path stands in the worst-cell count
only as a group of one. Each estimate runs at confidence 1 - DELTA / k. The binary's driver passes the projection
set, multiplies free projected variables in, and a binary that miscounts fails the self-test.
"""
import os, stat, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
try:
    import count, bvcount
except SystemExit as e:                     # needs the counting interpreter
    print(f"SKIPPED: {e}")
    sys.exit(0)

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


tmp = tempfile.mkdtemp(prefix="vp_test_approx_criteria_")
SEEN = []                                   # (name, counter, delta, budget) of every fake count


def fake(exact, estimates, why=None):
    """ganak returns exact[name], or times out where the name is absent; approxmc returns estimates[name]."""
    def f(smt2, arrays, counter="ganak", cnf=None):
        name = os.path.basename(smt2)[:-len(".smt2")]
        SEEN.append((name, counter, count._APPROX_DELTA, count._APPROX_BUDGET))
        if counter == "approxmc":
            return (estimates[name], "approxmc") if name in estimates else (None, "approxmc gave none")
        if name in exact:
            return exact[name], "ganak"
        return None, (why or {}).get(name, "the counter did not return in time")
    return f


def run(paths, exact, estimates, domain, why=None, completeness="EXHAUSTIVE"):
    for n, _ in paths:
        open(os.path.join(tmp, n + ".smt2"), "w").close()
    del SEEN[:]
    count.count_path = fake(exact, estimates, why)
    handoff = {"verdict": {"verdict": "Complete fix and functionally equivalent", "completeness": completeness},
               "domain": domain, "paths": [{"ktest": n, "class": c} for n, c in paths]}
    out = count.impact(tmp, {}, handoff)
    return out, handoff


count.FALLBACK, count.EPSILON, count.DELTA = True, 0.1, 0.05
count.approx_ready = lambda: (True, "test")
count.APPROX_CALIBRATE, count.APPROX_MAX = 3, 16
P = [("rem", "crash_removed"), ("eq1", "effects_agree"), ("eq2", "effects_agree"), ("slow_eq", "effects_agree"),
     ("slow_div", "effects_differ")]

print("[the criteria met: two timed-out functionality paths are estimated]")
(per, fb, unknown, _, est), h = run(P, {"rem": 10, "eq1": 40, "eq2": 20}, {"eq1": 41, "eq2": 20, "slow_eq": 100, "slow_div": 30}, 200)
check("both are counted", per is not None and per["equivalent"] == 160 and per["divergent"] == 30 and unknown == 0,
      f"{per} unknown={unknown} fb={fb and fb.detail}")
check("and their cells are marked as estimates", est == {"equivalent", "divergent"}, str(est))
cal = [s for s in SEEN if s[1] == "approxmc" and s[0] in ("eq1", "eq2")]
check("(d) the estimate was first checked on the run's own exactly counted paths", len(cal) == 2
      and count.APPROX_LOG.get("calibrated") == [("eq1", 40, 41), ("eq2", 20, 20)], str(count.APPROX_LOG))
each = [s[2] for s in SEEN if s[1] == "approxmc" and s[0].startswith("slow")]
check("each of the k = 2 estimates runs at confidence 1 - DELTA / 2", each == [0.025, 0.025], str(each))
check("and within a time limit of its own", all(s[3] and s[3] >= 1 for s in SEEN if s[1] == "approxmc"), str(SEEN))
check("the verdict is the handoff's, untouched", h["verdict"]["verdict"] == "Complete fix and functionally equivalent")

print("[(a) a vulnerability cell is never estimated]")
PV = [("eq1", "effects_agree"), ("slow_removed", "crash_removed"), ("slow_remaining", "candidate_violates_bound")]
(per, fb, unknown, _, est), _h = run(PV, {"eq1": 40}, {"eq1": 40, "slow_removed": 7, "slow_remaining": 7}, 60)
check("removed and remaining paths that time out stay uncounted", unknown == 2 and not est
      and per["removed"] == 0 and per["remaining"] == 0, f"{per} {unknown} {est}")
check("and the approximate counter is never asked for them",
      not [s for s in SEEN if s[1] == "approxmc"], str(SEEN))

print("[(b) only the exact counter's time limit triggers it]")
(per, fb, unknown, _, est), _h = run(P[:4], {"rem": 10, "eq1": 40, "eq2": 20}, {"eq1": 40, "eq2": 20, "slow_eq": 100}, 170,
                                    why={"slow_eq": "Unsupported: a shape the counter will not take"})
check("a formula the exact counter refuses is not estimated", unknown == 1 and not est, f"{unknown} {est}")
(per, fb, unknown, _, est), _h = run(P[:4], {"rem": 10, "eq1": 40, "eq2": 20}, {"eq1": 40, "eq2": 20, "slow_eq": 100}, 170,
                                    why={"slow_eq": "CounterDied: the counting process ended with exit code -9"})
check("nor one on which it died", unknown == 1 and not est, f"{unknown} {est}")
real_budget = count.phase_budget
count.phase_budget = lambda: -1             # the phase's time is spent before any path
(per, fb, unknown, _, est), _h = run(P[:4], {"rem": 10, "eq1": 40, "eq2": 20}, {"slow_eq": 100}, 170)
check("a path the phase never reached is not estimated", not est and unknown == 4, f"{unknown} {est}")
count.phase_budget = real_budget

print("[(c) only a trusted binary, and only for a few paths]")
count.approx_ready = lambda: (False, "no approxmc binary")
(per, fb, unknown, _, est), _h = run(P, {"rem": 10, "eq1": 40, "eq2": 20}, {"slow_eq": 100, "slow_div": 30}, 200)
check("without a trusted counter the paths stay uncounted", unknown == 2 and not est, f"{unknown} {est}")
check("and the reason is reported", "not trusted" in (fb.detail if fb else ""), fb and fb.detail)
check("no approximate count was run", not [s for s in SEEN if s[1] == "approxmc"])
count.approx_ready = lambda: (True, "test")
count.APPROX_MAX = 1
(per, fb, unknown, _, est), _h = run(P, {"rem": 10, "eq1": 40, "eq2": 20}, {"eq1": 40, "eq2": 20, "slow_eq": 100, "slow_div": 30}, 200)
check("more timed-out paths than APPROX_MAX are left uncounted", unknown == 2 and not est, f"{unknown} {est}")
count.APPROX_MAX = 16

print("[(d) the calibration guards the estimate]")
(per, fb, unknown, _, est), _h = run(P, {"rem": 10, "eq1": 40, "eq2": 20}, {"eq1": 80, "eq2": 20, "slow_eq": 100, "slow_div": 30}, 200)
check("an estimate of 80 for an exact 40 refuses the fallback", unknown == 2 and not est
      and "calibration failed on eq1" in (count.APPROX_LOG.get("refused") or ""), str(count.APPROX_LOG))
check("and no timed-out path was then estimated", not [s for s in SEEN if s[1] == "approxmc" and s[0].startswith("slow")])
(per, fb, unknown, _, est), _h = run([("rem", "crash_removed"), ("slow_eq", "effects_agree")], {"rem": 10}, {"slow_eq": 100}, 110)
check("with no exactly counted functionality path to compare, the path stays uncounted", unknown == 1 and not est,
      f"{unknown} {est} {count.APPROX_LOG}")
check("the bound is two-sided and exact at zero", count.within_bound(110, 100) and count.within_bound(91, 100)
      and not count.within_bound(111, 100) and not count.within_bound(90, 100) and not count.within_bound(0, 5)
      and count.within_bound(0, 0))

print("[(e) a union is never estimated, and an estimated path stands only as a group of one]")
src = open(os.path.join(os.path.dirname(HERE), "patch_impact_analysis", "count.py")).read()
body = src[src.index("def worst_cells("):src.index("def split_by_spec(")]
check("worst_cells calls no approximate counter", '"approxmc"' not in body, "approxmc in worst_cells")
calls = []
count.components_fast = lambda paths, arrays, keep, deadline=None: ([[p] for p in paths if "solo" in p]
                                                                 + [[p for p in paths if "solo" not in p]], {})
count.count_union = lambda smt2s, arrays, counter="ganak": (calls.append(counter) or (None, "the counter did not return in time"))
by = {"equivalent": [os.path.join(tmp, "solo_est.smt2"), os.path.join(tmp, "g_est.smt2"), os.path.join(tmp, "g_eq.smt2")]}
single = {by["equivalent"][0]: 100, by["equivalent"][1]: 50, by["equivalent"][2]: 7}
per, why, w_est, failed = count.worst_cells(by, {}, "ganak", single=single, est={by["equivalent"][0], by["equivalent"][1]})
check("the estimated path that shares no input keeps its estimate", per["equivalent"] == 100 and w_est == {"equivalent"},
      f"{per} {w_est}")
check("the group that holds an estimated path beside another is left out, not estimated",
      len(failed) == 1 and failed[0]["paths"] == 2 and calls == ["ganak"], f"{failed} {calls}")
check("and only the standing estimate counts toward the error bound", count.WORST_LOG.get("approx") == 100, str(count.WORST_LOG))

print("[the binary's driver and its self-test]")
py = sys.executable
GOOD = os.path.join(tmp, "approxmc_good")
BAD = os.path.join(tmp, "approxmc_bad")
open(GOOD, "w").write(f"""#!{py}
import sys
sys.path.insert(0, {os.path.join(os.path.dirname(HERE), 'patch_impact_analysis')!r})
import pyganak
cl, show = [], []
for line in open(sys.argv[-1]):
    if line.startswith("c p show"): show = [int(x) for x in line.split()[3:] if x != "0"]
    elif line[:1] in "cp" or not line.strip(): continue
    else: cl.append([int(x) for x in line.split()][:-1])
assert show, "no projection set passed"
assert all(any(abs(l) == v for c in cl for l in c) for v in show), "a projected variable occurs in no clause"
c = pyganak.Counter(); c.set_sampling_set(show)
for x in cl: c.add_clause(x)
n = int(c.count())
print("s SATISFIABLE" if n else "s UNSATISFIABLE"); print("c s type pmc"); print(f"c s approx arb int {{n}}")
""")
open(BAD, "w").write("#!/bin/sh\necho 's mc 38624'\n")
for b in (GOOD, BAD):
    os.chmod(b, os.stat(b).st_mode | stat.S_IEXEC)
try:
    import pyganak                           # the stand-in binary counts with it
    have = True
except ImportError:
    have = False
if not have:
    print("  SKIPPED: the stand-in binary needs pyganak")
else:
    def cnf(nvars, clauses, show):
        p = os.path.join(tmp, f"t{len(os.listdir(tmp))}.cnf")
        open(p, "w").write(f"p cnf {nvars} {len(clauses)}\nc p show " + " ".join(map(str, show)) + " 0\n"
                           + "".join(" ".join(map(str, c)) + " 0\n" for c in clauses))
        return p
    bvcount.APPROXMC = GOOD
    n, log = bvcount.run_approxmc(cnf(22, [[21, 22]], list(range(1, 21))), 60, 0.1, 0.05, 1)
    check("twenty free projected variables count as 2^20, the binary never asked for them", n == 2 ** 20, f"{n}")
    n, log = bvcount.run_approxmc(cnf(40, [[i, 20 + i] for i in range(1, 21)], list(range(1, 21))), 60, 0.1, 0.05, 1)
    check("projected variables unconstrained inside clauses count as 2^20", n == 2 ** 20, f"{n}")
    n, log = bvcount.run_approxmc(cnf(3, [[1], [-1]], [1, 2, 3]), 60, 0.1, 0.05, 1)
    check("an unsatisfiable formula counts 0 whatever is free", n == 0, f"{n}")
    n, log = bvcount.run_approxmc(cnf(4, [[3, 4], [-3, -4]], [1, 2]), 60, 0.1, 0.05, 1)
    check("a satisfiable formula that constrains no projected variable counts 2^free", n == 4, f"{n}")
    n, log = bvcount.run_approxmc(cnf(4, [[3], [-3]], [1, 2]), 60, 0.1, 0.05, 1)
    check("and 0 when it is unsatisfiable", n == 0, f"{n}")
    bvcount._AMC_TRUST = None
    ok, how = bvcount.approxmc_trusted(0.1)
    check("a binary that counts right passes the self-test", ok, how)
    bvcount.APPROXMC, bvcount._AMC_TRUST = BAD, None
    ok, how = bvcount.approxmc_trusted(0.1)
    check("a binary that miscounts is refused", not ok and "self-test" in how, how)
    bvcount.APPROXMC, bvcount._AMC_TRUST = os.path.join(tmp, "absent"), None
    ok, how = bvcount.approxmc_trusted(0.1)
    check("and so is a missing one, with pyapproxmc never taken in its place", not ok and "no approxmc binary" in how, how)

import shutil
shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
