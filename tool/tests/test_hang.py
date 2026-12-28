#!/usr/bin/env python3
"""KLEE is given --max-time, but a solver that hangs never reaches KLEE's own timer.
run_klee kills the engine KLEE_GRACE seconds past the limit, and the run then reads
as halted, so the driver reports ANALYSIS_BUDGET_EXHAUSTED instead of waiting forever.
"""
import os, stat, sys, tempfile, time, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import engine                                                                     # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[a KLEE that ignores its --max-time]")
tmp = tempfile.mkdtemp(prefix="vp_hang_")
try:
    fake = os.path.join(tmp, "klee")
    with open(fake, "w") as fh:     # makes its output directory like KLEE, then never returns
        fh.write('#!/bin/sh\nmkdir -p "${1#--output-dir=}"\nexec sleep 300\n')
    os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
    engine.KLEE, engine.KLEE_GRACE = fake, 1
    t0 = time.time()
    facts, paths, notes = engine.run_klee("/dev/null", os.path.join(tmp, "out"), max_time=1)
    took = time.time() - t0
    check("run_klee returned once the grace period passed", took < 10, f"{took:.1f}s")
    check("the run reads as halted", facts["halted"] is True, str(facts))
    check("and not as a completed exploration", facts["exploration_completed"] is False)
    check("the reason names the kill", any("was killed" in r for r in facts.get("reasons", [])), str(facts.get("reasons")))
    check("no path was read", paths == [])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
