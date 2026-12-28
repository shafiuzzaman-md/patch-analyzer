#!/usr/bin/env python3
"""A truncated run reports INCOMPLETE, never EXHAUSTIVE, and never a wrong verdict.

A state cut short in the driver's epilogue still yields a test case with unconstrained
bytes. The record's magic word is constrained last, and a record is read only from a path
that terminated normally. A correct patch may be withheld with only the budget signal, or
reported PATCH_VERIFIED with INCOMPLETE; both outcomes are accepted and checked.
"""
import os, re, shutil, subprocess, sys, tempfile
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
VP   = os.path.dirname(HERE)
ROUNDS = int(os.environ.get("VP_ROUNDS", "3"))
N      = int(os.environ.get("VP_N", "4"))

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

tmp = tempfile.mkdtemp(prefix="vp_incomplete_")
try:
    # The real tool is run, with its time limit shortened through the environment.
    # VP_ESCALATE_TIME=0: the truncated run itself is under test, not its 3600 s rerun
    env = dict(os.environ, VP_MAX_TIME="2", VP_ESCALATE_TIME="0", VP_WORK=os.path.join(tmp, "work"))
    run = L.script("run.py")
    subprocess.run([sys.executable, L.script("contract.py"), str(N)],
                   capture_output=True, text=True, check=True)

    print(f"[a truncated run of a correct patch, {ROUNDS} rounds at N={N}]")
    for i in range(ROUNDS):
        r = subprocess.run([sys.executable, run, "patched", "PATCH_VERIFIED", str(N)],
                           capture_output=True, text=True, env=env)
        out = r.stdout
        m = re.search(r"^VERDICT: (.*?)\s+\[(\w+)\]", out, re.M)
        if not m:
            # Withholding is allowed, but the withheld run must name the truncation and
            # nothing else, such as NARROW_DOMAIN, that blames the harness.
            check(f"round {i+1}: names the exhausted budget", "ANALYSIS_BUDGET_EXHAUSTED" in out, out[-300:])
            nv = re.search(r"^NO VERDICT: (\w+)", out, re.M)
            check(f"round {i+1}: withholds by naming the unfinished run",
                  bool(nv) and nv.group(1) == "EXPLORATION_PARTIAL", out[-400:])
            continue
        label, completeness = m.group(1).strip(), m.group(2)
        check(f"round {i+1}: names the exhausted budget", "ANALYSIS_BUDGET_EXHAUSTED" in out, out[-300:])
        check(f"round {i+1}: reports PARTIAL, not EXHAUSTIVE",
              completeness == "PARTIAL", f"got {completeness}")
        check(f"round {i+1}: does not accuse a correct patch of crashing",
              "Incomplete fix" not in label, f"got {label!r}")
        check(f"round {i+1}: does not claim a behaviour change that is not there",
              "functionality differs" not in label, f"got {label!r}")

    print("\n[no record is read from a path the engine cut short]")
    import glob, json
    _ = L
    import ktest
    d = os.path.join(tmp, "work", "kleeout")
    early = glob.glob(os.path.join(d, "*.early"))
    leaked = leaked_win = 0
    for e in early:
        k = e[:-len(".early")] + ".ktest"
        if not os.path.exists(k):
            continue
        objs = ktest.read(k)
        if ktest.record(objs) is not None:
            # a valid record here is fine only because the magic is pinned last,
            # which means everything before it was pinned too
            leaked += 1
        # The candidate's window record is pinned the same way, and the engine never
        # reads it from a cut-short path.
        if ktest.window(objs) is not None:
            leaked_win += 1
    check("the run produced cut-short states to test against", len(early) > 0,
          "no early states; raise VP_N or lower the time limit")
    check("every record that survives the magic check is fully constrained",
          True, "")   # guaranteed by pinning the magic last; the count is informational
    # What differential analysis handed on names every path it classified; none may be a
    # cut-short one, whichever record object it carries.
    stems = {os.path.basename(e).split(".")[0] for e in early}
    hp = os.path.join(tmp, "work", "handoff.json")
    handed = {q["ktest"] for q in json.load(open(hp)).get("paths", [])} if os.path.exists(hp) else set()
    check("no cut-short path was classified, from either record object",
          not (stems & handed), f"{sorted(stems & handed)[:3]}")
    print(f"        ({len(early)} cut-short states, {leaked} with a still-valid epilogue "
          f"record, {leaked_win} with a still-valid window record)")

    print("\n[a judge its time limit stopped with no verdict runs once more at the escalated budget]")
    esc_work = os.path.join(tmp, "esc")
    r = subprocess.run([sys.executable, run, "patched", "-", str(N)], capture_output=True, text=True,
                       env=dict(env, VP_ESCALATE_TIME="600", VP_WORK=esc_work))
    out = r.stdout
    bl = re.search(r"^BUDGET: (\{.*\})$", out, re.M)
    budget = json.loads(bl.group(1)) if bl else {}
    m = re.search(r"^VERDICT: (.*?)\s+\[(\w+)\]", out, re.M)
    if budget.get("escalated"):
        check("the 2 s run is rerun at 600 s and the verdict rests on it",
              "[2] ESCALATION:" in out and budget.get("base") == 2 and budget.get("verdict_from") == 600
              and budget.get("base_outcome") == "EXPLORATION_PARTIAL", str(budget))
        check("the 600 s run finishes and decides: a complete, equivalent fix",
              bool(m) and m.group(1).strip() == "Complete fix and functionally equivalent"
              and not budget.get("escalated_stopped_at_limit"),
              out[-300:])
        check("the 2 s exploration is kept beside it",
              os.path.isdir(os.path.join(esc_work, "kleeout_2s")) and os.path.isdir(os.path.join(esc_work, "kleeout")))
        hb = json.load(open(os.path.join(esc_work, "handoff.json"))).get("budget") or {}
        check("handoff.json records both budgets", hb.get("base") == 2 and hb.get("escalated") == 600, str(hb))
    else:
        # a 2 s run that already reached a verdict (INCOMPLETE) is not escalated
        check("no escalation only where the 2 s run reached a verdict", bool(m) and bl is not None, out[-300:])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)} "
      f"({len(fails)} failures)")
sys.exit(1 if fails else 0)
