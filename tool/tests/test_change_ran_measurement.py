#!/usr/bin/env python3
"""test_change_ran_measurement.py -- the tool's own measurement of whether a candidate's change ran is not skipped, and where it
cannot be made the verdict says so.

The tool, not the agent, confirms that the change's lines are covered.

own_harness.delta_reach is that measurement: the lines of f the change touches, less those the contract's own H
never reached, against the lines this run covered, read from the run's istats. run.py turns a miss into
CANDIDATE_DELTA_NOT_REACHED, which triggers the candidate-side agent, and the verdict carries
CHANGE_PARTLY_EXERCISED. The two native enumeration paths differ: the fallback one runs after a KLEE exploration
whose istats exist, so its coverage is read; the up-front one replaces that run, so there is nothing to read.

1. the measurement is attempted whatever decided the verdict.
2. where no run can be read, the run says so and names why, instead of passing over it in silence.
3. the basis is recorded, in the verdict's record and in the no-verdict handoff.
4. delta_reach returns None rather than raising where there are no istats, which is what the up-front path hands it.
5. the candidate-side agent's trigger and the undecided call keep their order and their window
   (tests/test_delta_trigger.py reads the 900 characters after the miss).
6. the concrete check of an agent-edited harness runs on the text that will be judged, the one carrying any
   symbolic variables the agent asked for, not on the text before them.
Ends with ALL TESTS PASSED.
"""
import inspect, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "differential_analysis"))
import own_harness, own_edit                                                   # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

RUN = open(os.path.join(os.path.dirname(L.CONTRACT_SYNTHESIS), "differential_analysis", "run.py")).read()

print("[1. the gate is off]")
check("the enumeration no longer skips the measurement",
      "if not ENUM and not A2_ABLATION:" not in RUN,
      [l.strip() for l in RUN.splitlines() if "not ENUM and not A2_ABLATION" in l])
i = RUN.index("DELTA = own_harness.delta_reach(")
seg = RUN[max(0, i - 900):i]
check("it is attempted under the ablation gate alone", "if not A2_ABLATION:" in seg, seg[-300:])
check("and the measurement is still the tool's, read off the run",
      "own_harness.delta_reach(target, CAND_C, out, contract, CAND)" in RUN)

print("[2. what cannot be confirmed is named]")
j = RUN.index("CHANGE_COVERED = None")
tail = RUN[j:j + 1400]
check("the up-front enumeration's absence is printed",
      "coverage not confirmed" in tail and "native " in tail, tail[:500])
check("and it says the verdict does not rest on seeing the change run",
      "does not rest on having seen the change run" in tail, tail[:700])
check("a read run sets it from the miss list", 'CHANGE_COVERED = not DELTA["missing"]' in tail, tail[:900])

print("[3. the basis is recorded]")
check("the verdict's record carries it", RUN.count('"change_covered": CHANGE_COVERED') == 2,
      RUN.count('"change_covered": CHANGE_COVERED'))
k = RUN.index('"feedback": v.to_dict()')
check("including the no-verdict handoff", '"change_covered": CHANGE_COVERED' in RUN[k:k + 900], RUN[k:k + 900])
check("the record says the measurement is the tool's and not an agent's",
      "not claimed by any agent" in RUN, [l.strip() for l in RUN.splitlines() if "claimed by any agent" in l])

print("[4. no istats, no exception]")
d = tempfile.mkdtemp()
check("_fn_lines returns None without run.istats", own_harness._fn_lines(d, "f") is None)
src = inspect.getsource(own_harness.delta_reach)
check("and delta_reach returns None on that, rather than raising",
      "if got is None:" in src and "return None" in src, src[:600])

print("[5. the trigger's order and window]")
m = RUN.index('if DELTA["missing"]:')
w = RUN[m:m + 900]
check("the agent's trigger is in the 900 characters after the miss",
      'g2_try("CANDIDATE_DELTA_NOT_REACHED"' in w, w[:400])
check("the candidate is no longer abandoned on a miss",
      'candidate_undecided("CANDIDATE_DELTA_NOT_REACHED"' not in w, w[:400])
check("the verdict carries the miss instead", "CHANGE_PARTLY_EXERCISED" in w, w[:400])

print("[6. the concrete check runs on the text that will be judged]")
vsrc = inspect.getsource(own_edit.validate_edit)
a = vsrc.index("widened")
check("the symbolic variables are emitted into the text C4 runs on",
      "widened, pv_wrote = with_patch_vars(" in vsrc, vsrc[a:a + 600])
p_at, c4_at = vsrc.index("with_patch_vars("), vsrc.index("harness_own_alone_agent.c")
check("they are emitted before that file is written", p_at < c4_at, (p_at, c4_at))
check("and C4 is the candidate's own PoC run, natively",
      "own_harness.check(ctx[\"ppoc\"], w)" in vsrc, vsrc[c4_at:c4_at + 500])
check("a plan that was refused emits nothing", 'out["patch_vars"] = pv_entries if not fails else []' in vsrc,
      [l.strip() for l in vsrc.splitlines() if 'out["patch_vars"]' in l])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
