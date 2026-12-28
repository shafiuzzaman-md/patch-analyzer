#!/usr/bin/env python3
"""KLEE's memory cap and solver in the escalated step.

A run that KLEE stopped at its --max-memory cap (states killed, "Memory limit exceeded") with
exploration unfinished is a budget stop like the time limit: kleefacts names it, escalation()
fires on it. The escalated run raises --max-memory to 16000 MB; a solver-blocked run (killed
past its limit, or no path finished) asks for STP with a per-query --max-solver-time, which
run_klee uses only where the KLEE binary builds STP, else it stays on Z3 and records why. Every
run records the limits it used (facts["budget_used"]).
Host: a fake KLEE records its command line. Image (if /opt/klee_build/bin/klee): the real one.
"""
import glob, json, os, shutil, sqlite3, stat, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("common", ""):
    sys.path.insert(0, os.path.join(HERE, "..", d))
import engine, kleefacts  # noqa: E402

fails = []
SCRATCH = os.environ.get("TMPDIR") or os.path.join(HERE, "..", "work")
os.makedirs(SCRATCH, exist_ok=True)


def check(cond, label, detail=""):
    print("  %-5s %s" % ("ok:" if cond else "FAIL:", label) + ("   " + str(detail) if detail and not cond else ""))
    if not cond:
        fails.append(label)


def kleeout(d, early_texts=(), warnings="", exit_paths=3, halted=False):
    """A KLEE output directory as KLEE leaves it."""
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "info"), "w").close()
    for i, t in enumerate(early_texts):
        with open(os.path.join(d, f"test{i:06d}.early"), "w") as fh:
            fh.write(t)
    with open(os.path.join(d, "warnings.txt"), "w") as fh:
        fh.write(warnings)
    with open(os.path.join(d, "messages.txt"), "w") as fh:
        fh.write("KLEE: HaltTimer invoked\n" if halted else "")
    con = sqlite3.connect(os.path.join(d, "run.stats"))
    con.execute("create table stats (TerminationExit int, TerminationProgramError int, TerminationEarly int, "
                "InhibitedForks int, Queries int)")
    con.execute("insert into stats values (?, 0, ?, 0, 10)", (exit_paths, len(early_texts)))
    con.commit()
    con.close()
    return d


T = tempfile.mkdtemp(prefix="vp_lim_", dir=SCRATCH)

print("[a run KLEE stopped at its memory cap: named, and escalated like the time limit]")
d = kleeout(os.path.join(T, "memcap"), ["Memory limit exceeded.\n"] * 3,
            "KLEE: WARNING ONCE: skipping fork (memory cap exceeded)\n"
            "KLEE: WARNING: killing 2 states (over memory cap: 3101MB)\n"
            "KLEE: WARNING: killing 1 states (over memory cap: 3101MB)\n")
f = kleefacts.facts(d)
check(f.get("mem_capped") and f.get("mem_capped_states") == 3 and not f["halted"],
      "kleefacts: 3 states killed at the memory cap, not the timer", {k: f.get(k) for k in ("mem_capped", "mem_capped_states", "halted")})
check(any("memory cap" in r for r in f["reasons"]), "and says so in its reasons", f["reasons"])
check(engine.escalation(f, 900, "NO_VIOLATION") == 3600, "NO_VIOLATION at the memory cap escalates",
      engine.escalation(f, 900, "NO_VIOLATION"))
check(engine.stopped_by(f) == ["memory"], "stopped by memory only", engine.stopped_by(f))
f36 = dict(f, budget_used={"time": 3600, "memory": 3000})
check(engine.escalation(f36, 3600, "NO_VIOLATION") == 3600,
      "a run already at 3600 s still gets the raised cap", engine.escalation(f36, 3600, "NO_VIOLATION"))
f16 = dict(f, budget_used={"time": 3600, "memory": 16000})
check(engine.escalation(f16, 3600, "NO_VIOLATION") is None, "but not past 16000 MB")
check(engine.escalation(f, 900, "POC_NOT_FOUND") is None, "a decided signal is not")
d = kleeout(os.path.join(T, "early"), ["Query timed out\n"], exit_paths=3)
f = kleefacts.facts(d)
check(not f.get("mem_capped") and engine.escalation(f, 900, "NO_VIOLATION") is None,
      "an early state that is not the memory cap does not escalate")
d = kleeout(os.path.join(T, "done"), [], exit_paths=5)
f = kleefacts.facts(d)
check(f["exploration_completed"] and engine.escalation(f, 900, "NO_VIOLATION") is None
      and engine.stopped_by(f) == [], "an exhaustive run: nothing stopped it, no escalation")
lim = engine.escalated_limits({"halted": True, "exploration_completed": False, "finished_paths": 4})
check(lim == {"memory": 16000}, "the time limit alone: the escalated run raises memory, solver unchanged", lim)
for name, ff in (("killed past its limit", {"halted": True, "killed": True, "finished_paths": 6}),
                 ("halted with no path finished", {"halted": True, "finished_paths": 0})):
    ff["exploration_completed"] = False
    lim = engine.escalated_limits(ff)
    check(lim == {"memory": 16000, "solver": "stp", "solver_time": 30} and "solver" in engine.stopped_by(ff),
          f"solver-blocked ({name}): STP with a 30 s per-query limit asked for", lim)

print("\n[the KLEE command line, base and escalated (a fake KLEE records it)]")


def fake_klee(has_stp):
    p = os.path.join(T, f"klee_{has_stp}")
    with open(p, "w") as fh:
        fh.write("#!/bin/sh\n"
                 f'echo "$@" >> {T}/argv_{has_stp}\n'
                 'case "$*" in *solver-backend=stp*) '
                 + ("" if has_stp else 'echo "KLEE: Not compiled with STP support" >&2; '
                    'echo "KLEE: ERROR: Failed to create core solver" >&2; exit 1')
                 + ";; esac\n"
                 'for a in "$@"; do case "$a" in --output-dir=*) mkdir -p "${a#--output-dir=}";; esac; done\n'
                 "exit 0\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    return p


def argv(has_stp):
    with open(os.path.join(T, f"argv_{has_stp}")) as fh:
        return [ln.split() for ln in fh.read().splitlines()]


bc = os.path.join(T, "linked.bc")
open(bc, "w").close()
saved = engine.KLEE
try:
    os.environ.pop("VP_MAX_MEMORY", None)
    engine.KLEE = fake_klee(True)
    facts, _, _ = engine.run_klee(bc, os.path.join(T, "o_base"), max_time=900)
    a = argv(True)[-1]
    check("--max-memory=3000" in a and not any("solver" in x for x in a), "base run: 3000 MB, Z3", a)
    check(facts.get("budget_used") == {"time": 900, "memory": 3000, "solver": "z3", "optimize_array": "all"},
          "and records it", facts.get("budget_used"))
    with engine.limits(engine.escalated_limits({"halted": True, "finished_paths": 3})):
        facts, _, _ = engine.run_klee(bc, os.path.join(T, "o_esc"), max_time=3600)
    a = argv(True)[-1]
    check("--max-memory=16000" in a and "--max-time=3600s" in a and not any("solver" in x for x in a),
          "escalated after the time limit: 3600 s, 16000 MB, Z3", a)
    with engine.limits(engine.escalated_limits({"halted": True, "killed": True, "finished_paths": 0})):
        facts, _, _ = engine.run_klee(bc, os.path.join(T, "o_stp"), max_time=3600)
    a = argv(True)[-1]
    check("--max-memory=16000" in a and "--solver-backend=stp" in a and "--max-solver-time=30s" in a,
          "escalated solver-blocked, KLEE with STP: --solver-backend=stp --max-solver-time=30s", a)
    check(facts["budget_used"].get("solver") == "stp" and facts["budget_used"].get("solver_time") == 30,
          "and records STP", facts["budget_used"])
    check(engine.KLEE_LIMITS is None, "the limits end with the block")
    engine.KLEE = fake_klee(False)
    with engine.limits(engine.escalated_limits({"halted": True, "killed": True, "finished_paths": 0})):
        facts, _, _ = engine.run_klee(bc, os.path.join(T, "o_nostp"), max_time=3600)
    a = argv(False)[-1]
    check("--max-memory=16000" in a and not any("solver" in x for x in a),
          "KLEE without STP: the run stays on Z3, no per-query limit", a)
    check(facts["budget_used"].get("solver") == "z3" and "Not compiled with STP" in facts["budget_used"].get("solver_note", ""),
          "and records why", facts["budget_used"])
finally:
    engine.KLEE = saved

print("\n[the budget record names the limits used and the one the verdict rests on]")
base = {"halted": True, "exploration_completed": False, "finished_paths": 2,
        "budget_used": {"time": 900, "memory": 3000, "solver": "z3"}}
esc = {"halted": False, "exploration_completed": False, "mem_capped": True, "finished_paths": 9,
       "budget_used": {"time": 3600, "memory": 16000, "solver": "z3"}}
rec = engine.budget(900, base)
engine.escalated_budget(rec, 3600, esc)
check(rec["base_limits"]["memory"] == 3000 and rec["escalated_limits"]["memory"] == 16000
      and rec["verdict_rests_on"] == esc["budget_used"] and rec["base_stopped_by"] == ["time"]
      and rec["escalated_stopped_by"] == ["memory"] and rec["escalated_stopped_at_limit"],
      "base 900 s/3000 MB stopped by time; escalated 3600 s/16000 MB stopped by memory", rec)
json.dumps(rec)

if os.path.exists("/opt/klee_build/bin/klee"):
    print("\n[image: the real KLEE's STP backend]")
    cl = (glob.glob("/usr/bin/clang-1*") + glob.glob("/usr/lib/llvm-*/bin/clang"))
    src = os.path.join(T, "t.c")
    with open(src, "w") as fh:
        fh.write('#include <klee/klee.h>\nint main(void){int x; klee_make_symbolic(&x, sizeof x, "x");'
                 " if (x * x == 49) return 1; return 0;}\n")
    rbc = os.path.join(T, "t.bc")
    r = subprocess.run([cl[0], "-emit-llvm", "-c", "-g", "-O0", "-I", engine.L.klee_include(), src, "-o", rbc],
                       capture_output=True, text=True)
    check(r.returncode == 0, "the probe module builds", r.stderr[-300:])
    engine._STP.clear()
    ok, why = engine.stp_available(rbc, os.path.join(T, "real"))
    print(f"  (this KLEE: STP {'available' if ok else 'absent: ' + why})")
    with engine.limits({"memory": 16000, "solver": "stp", "solver_time": 30}):
        facts, _, _ = engine.run_klee(rbc, os.path.join(T, "real_out"), max_time=60)
    check(facts["exploration_completed"] and facts["finished_paths"] == 2,
          "the escalated run completes either way (2 paths)", (facts.get("finished_paths"), facts.get("reasons")))
    check(facts["budget_used"]["solver"] == ("stp" if ok else "z3") and facts["budget_used"]["memory"] == 16000,
          "and records the solver it really used", facts["budget_used"])

shutil.rmtree(T, ignore_errors=True)
print()
if fails:
    for f in fails:
        print("FAILED: %s" % f)
    sys.exit(1)
print("ALL TESTS PASSED")
