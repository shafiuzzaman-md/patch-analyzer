"""An estimate in divergent or equivalent is held to its error bound against the domain.

The fallback counts such a path with approxmc when its exact count fails, and split counts every
functionality path so, so the cells of a complete run can sum to an estimate while the domain is
exact. A complete run can have most of its equivalent paths
estimated so, and comparing their sum with the domain by equality would withdraw its verdict. A
violation cell is counted exactly, so the fallback leaves an introduced path uncounted and
split's estimate of one gets no bound. Nor does an estimate show that a partial exploration
covered its domain. The last checks count the suite's complete strntol run in split mode, and a
cut-short copy of it; run_tests.sh judges that run first.
"""
import contextlib, io, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
try:
    import count
except SystemExit as e:                     # needs the counting interpreter
    # run_tests.sh's pick, so that a plain python3 run checks rather than skips
    for py in (os.environ.get("VP_PYTHON"),
               os.path.join(os.path.dirname(HERE), ".venv-count", "bin", "python")):
        if py and os.path.exists(py) and subprocess.run(
                [py, "-c", "import z3"], capture_output=True).returncode == 0:
            if os.path.abspath(py) != os.path.abspath(sys.executable):
                os.execv(py, [py] + sys.argv)
            break
    print(f"SKIPPED: {e}")
    sys.exit(0)

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


HELD = {}                                   # what each path holds
def counted_by(estimates):
    """ganak counts every path but those `estimates` names, which approxmc estimates as given."""
    def fake(smt2, arrays, counter="ganak", cnf=None):
        name = os.path.basename(smt2)[:-len(".smt2")]
        if counter == "approxmc":
            return estimates[name], "approxmc"
        if name in estimates:
            return None, "the counter did not return in time"
        return HELD[name], "ganak"
    return fake


tmp = tempfile.mkdtemp(prefix="vp_test_count_estimate_")
FIXED = [("exact_removed", "crash_removed", False), ("slow_equiv", "effects_agree", False)]
UNSAFE = [("exact_removed", "crash_removed", False),
          ("slow_introduced", "candidate_violates_bound", True)]
for name, *_ in FIXED + UNSAFE[1:]:
    open(os.path.join(tmp, name + ".smt2"), "w").close()
real_count_path = count.count_path


def run(estimates, domain, completeness="EXHAUSTIVE", paths=FIXED, counter="ganak"):
    count.count_path = counted_by(estimates)
    handoff = {"verdict": {"completeness": completeness}, "domain": domain,
               "paths": [{"ktest": n, "class": c, "regression": r} for n, c, r in paths]}
    return count.impact(tmp, {}, handoff, counter)


def signal(fb):
    return fb.signal if fb is not None else None


def reported(per, domain, unknown, estimated):
    with contextlib.redirect_stdout(io.StringIO()):
        return count.report(per, domain, unknown, "ganak", estimated=estimated)


count.FALLBACK, count.EPSILON = True, 0.1
# The fallback's own criteria (a trusted binary, calibration) are tested in test_approx_criteria.py
count.approx_ready = lambda: (True, "test")
count.APPROX_CALIBRATE = 0
HELD.update(exact_removed=10, slow_equiv=100, slow_introduced=100)

print("[a complete run whose equivalent cell carries an estimate within its bound]")
for est in (96, 108):                       # below and above the 100 it stands for
    per, fb, unknown, _, estimated = run({"slow_equiv": est}, 110)
    check(f"an estimate of {est} for 100 inputs is a count, not COUNT_MISMATCH",
          per is not None and fb is None, f"{signal(fb)}: {fb and fb.detail}")
    check("and it is marked as an estimate", estimated == {"equivalent"}, str(estimated))
    check("and count.py exits as for a count",
          per is not None and reported(per, 110, unknown, estimated))

print("[what lies outside that bound still contradicts]")
per, fb, *_ = run({"slow_equiv": 50}, 110)
check("an estimate of half the inputs is COUNT_MISMATCH",
      per is None and signal(fb) == "COUNT_MISMATCH", str(fb))
per, fb, *_ = run({"slow_equiv": 200}, 110, "PARTIAL")
check("an overshoot past the bound is COUNT_MISMATCH after a partial exploration too",
      per is None and signal(fb) == "COUNT_MISMATCH", str(fb))
per, fb, *_ = run({}, 111)
check("exact cells one input short of a complete run's domain are COUNT_MISMATCH",
      per is None and signal(fb) == "COUNT_MISMATCH", str(fb))
per, fb, unknown, _, estimated = run({}, 110)
check("and exact cells that sum to it are a count",
      per is not None and fb is None and not estimated
      and reported(per, 110, unknown, estimated), str(fb))

print("[a partial exploration stays partial, whichever counter ran]")
# 10 removed and `true` equivalent inputs explored of 110; each estimate is within its bound
for true, est in ((95, 96), (95, 100), (95, 104), (90, 92)):
    HELD.update(slow_equiv=true)
    per, fb, *_ = run({"slow_equiv": est}, 110, "PARTIAL")
    check(f"{100 - true} of 110 inputs unexplored and the {true} equivalent ones estimated "
          f"as {est}: COUNT_INCOMPLETE", per is not None and signal(fb) == "COUNT_INCOMPLETE",
          str(fb))
    check("and the estimate is not called a lower bound",
          fb is not None and "equivalent estimated" in fb.detail
          and "every one of them" not in fb.detail, fb and fb.detail)
HELD.update(slow_equiv=95)
per, fb, *_ = run({}, 110, "PARTIAL")
check("the same shortfall counted exactly is COUNT_INCOMPLETE",
      per is not None and signal(fb) == "COUNT_INCOMPLETE", str(fb))
per, fb, *_ = run({"slow_equiv": 96}, 150, "PARTIAL")
check("and so is one past the bound",
      per is not None and signal(fb) == "COUNT_INCOMPLETE", str(fb))
HELD.update(slow_equiv=100)
per, fb, unknown, _, estimated = run({}, 110, "PARTIAL")
check("exact cells that sum to the domain show it covered, partial exploration or not",
      per is not None and fb is None and reported(per, 110, unknown, estimated), str(fb))

print("[a violation cell is counted exactly]")
# ganak cannot count the introduced path, which holds 100 inputs; approxmc would say 96
per, fb, unknown, _, estimated = run({"slow_introduced": 96}, 110, paths=UNSAFE)
check("the fallback leaves an introduced path uncounted rather than estimate it",
      per is not None and per["introduced"] == 0 and unknown == 1 and not estimated,
      f"{per} unknown={unknown} estimated={estimated}")
check("so the impact is partial at the counter's time limit, and the verdict stands",
      signal(fb) == "COUNT_INCOMPLETE" and ", 1 at the counter's time limit" in fb.detail,
      str(fb))
# split estimates `introduced` by design; the domain check takes that estimate as exact
per, fb, *_ = run({"slow_introduced": 96}, 110, paths=UNSAFE, counter="split")
check("split's estimate of introduced gets no error bound on a complete run",
      per is None and signal(fb) == "COUNT_MISMATCH", f"{signal(fb)}: {fb and fb.detail}")
check("and the signal says which violation cell was estimated",
      fb is not None and "introduced is estimated" in fb.detail, fb and fb.detail)
per, fb, *_ = run({"slow_introduced": 96}, 110, "PARTIAL", paths=UNSAFE, counter="split")
check("nor does it show a partial run covered", signal(fb) == "COUNT_INCOMPLETE", str(fb))

print("[a domain of 256^130 inputs, past what a float holds]")
half = 256 ** 130 // 2
HELD.update(exact_removed=half, slow_equiv=half)
try:
    per, fb, unknown, _, estimated = run({"slow_equiv": half // 100 * 95}, 2 * half)
    ok, why = per is not None and fb is None, f"{signal(fb)}"
except OverflowError as e:
    ok, why = False, f"OverflowError: {e}"
check("the bound is checked in exact arithmetic", ok, why)

shutil.rmtree(tmp)
count.count_path = real_count_path

print("[count.py on a complete run whose functionality cells are estimated]")
work = os.path.join(L.WORK, "work_strntol_patched_N2_zs")
if not os.path.exists(os.path.join(work, "handoff.json")):
    print("  SKIPPED: no zero-slack strntol run at N=2; run_tests.sh section 12 makes one")
else:
    env = dict(os.environ, VP_TARGET="strntol", VP_COUNTER="split")
    env.pop("VP_WORK", None)
    cmd = [sys.executable, os.path.join(L.PATCH_IMPACT_ANALYSIS, "count.py"), "patched", "2"]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    cells = re.search(r"^cells (.+)$", r.stdout, re.M)
    check("the impact is reported as an estimate, not withdrawn as COUNT_MISMATCH",
          r.returncode == 0 and "NO IMPACT" not in r.stdout and cells is not None
          and "counting=split" in cells.group(1), (r.stdout + r.stderr)[-500:])

    print("[count.py on a cut-short copy of it, the shortfall within the estimate's bound]")
    with open(os.path.join(work, "handoff.json")) as fh:
        h = json.load(fh)
    cut = tempfile.mkdtemp(prefix="vp_test_count_estimate_cut_")
    arrays = count.declared_arrays(os.path.join(work, "kleeout"))
    sizes = []
    for p in h["paths"]:
        if p["class"] == "effects_agree":
            n, _ = count.count_path(os.path.join(work, "kleeout", p["ktest"] + ".smt2"), arrays,
                                    "ganak", os.path.join(cut, "probe.cnf"))
            if n is not None:
                sizes.append((n, p["ktest"]))
    # the smallest equivalent paths, left out until they hold about 2% of the domain
    gap, drop = 0, set()
    for n, k in sorted(sizes):
        if gap + n > h["domain"] // 50:
            break
        gap, drop = gap + n, drop | {k}
    h["paths"] = [p for p in h["paths"] if p["ktest"] not in drop]
    h["verdict"]["completeness"] = "PARTIAL"
    with open(os.path.join(cut, "handoff.json"), "w") as fh:
        json.dump(h, fh)
    os.symlink(os.path.join(work, "kleeout"), os.path.join(cut, "kleeout"))
    check("the copy leaves inputs unexplored", gap > 0, f"{len(sizes)} equivalent path(s)")
    for counter in ("split", "ganak"):
        r = subprocess.run(cmd, env=dict(env, VP_WORK=cut, VP_COUNTER=counter),
                           capture_output=True, text=True)
        check(f"{gap} input(s) left out, counted with {counter}: the impact is partial",
              r.returncode == 0 and "NO IMPACT" not in r.stdout
              and re.search(r"^COUNT_INCOMPLETE: ", r.stdout, re.M) is not None,
              (r.stdout + r.stderr)[-500:])
    shutil.rmtree(cut)

print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
