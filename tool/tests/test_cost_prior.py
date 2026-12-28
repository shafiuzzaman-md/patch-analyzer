#!/usr/bin/env python3
"""The agent's cost in earlier attempts of a task (VP_L_COST_PRIOR, summed by the runner) counts toward the loop's
cost cap (VP_L_COST_CAP), so a task the account's rate limit stopped and the runner started again keeps one budget;
the loop writes what this attempt has spent so far (loop/usage_live.json); the synthesis record names the prior.
Host only. Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import synthesize as S, loop as LOOP                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def env(**kw):
    for k in ("VP_L_COST_PRIOR", "VP_L_COST_CAP"):
        os.environ.pop(k, None)
    os.environ.update({k: str(v) for k, v in kw.items()})


d = tempfile.mkdtemp(prefix="cost_prior_")
L4 = types.SimpleNamespace(dir=d)
agent = types.SimpleNamespace(edit=True)
U = [{"label": "c1", "cost_usd": 12.0}, {"label": "c2", "cost_usd": 3.5}]        # this attempt: $15.50

env()
check("no prior: $15.50 of $40 does not stop the loop", S.loop_stop(L4, agent, "COVERAGE_INCOMPLETE", U) is None)
check("prior 0 by default", LOOP.cost_prior() == 0.0)
live = json.load(open(os.path.join(d, "usage_live.json")))
check("usage_live.json holds this attempt's calls and cost", live.get("calls") == 2 and live.get("cost_usd") == 15.5
      and live.get("cost_prior") == 0.0, live)

env(VP_L_COST_PRIOR=24.5, VP_L_COST_CAP=40)
st = S.loop_stop(L4, agent, "COVERAGE_INCOMPLETE", U)
check("prior $24.50 + $15.50 = $40 reaches the cap: the loop stops with the cost cap",
      st and st["stopped_loop"].startswith("cost cap: $40.00 spent of $40.00") and "$24.50 in earlier attempts"
      in st["stopped_loop"], st)
check("the stop reads as the cost cap, so an undecided task's cause is the cost cap (loop_finish)",
      st and st["stopped_loop"].startswith("cost cap"))

env(VP_L_COST_PRIOR=93.83, VP_L_COST_CAP=40)
st = S.loop_stop(L4, agent, "HARNESS_CHECK_FAILED", [])
check("a prior already over the cap stops the loop after the first round, before any agent call of this attempt",
      st and "$93.83 spent of $40.00" in st["stopped_loop"], st)

env(VP_L_COST_PRIOR=10, VP_L_COST_CAP=80)
check("the cap stays VP_L_COST_CAP: $10 + $15.50 of $80 goes on", S.loop_stop(L4, agent, "COVERAGE_INCOMPLETE", U) is None)

env(VP_L_COST_PRIOR="x")
check("an unreadable prior is 0", LOOP.cost_prior() == 0.0)
env(VP_L_COST_PRIOR=-5)
check("a negative prior is 0", LOOP.cost_prior() == 0.0)

env(VP_L_COST_PRIOR=24.5)
rec = S._record(S.ClaudeProposer(None, 1, "r"), [], 11, 900, U)
check("the record names the prior and the total", rec.get("cost_prior") == 24.5 and rec.get("cost_total") == 40.0, rec)
env()
rec = S._record(S.ClaudeProposer(None, 1, "r"), [], 11, 900, U)
check("without a prior the record is as before", "cost_prior" not in rec and "cost_total" not in rec)
src = open(os.path.join(SRC, "vp")).read()
check("vp forwards VP_L_COST_PRIOR into the container", "VP_L_COST_PRIOR" in src)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
