#!/usr/bin/env python3
"""test_stuck_round_rerun.py -- a contract-synthesis round the driver had to kill with the solver stuck is run
again at the escalated budget even with the loop on, and a run that stopped at its limit does not
claim the domain holds no violating input.

A round killed with nearly all of its wall clock inside solver queries is not NO_VIOLATION, and the agent
cannot edit its way out of a stuck query. The escalation switches to STP with a per-query limit, for loop
tasks too. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import engine                                                                     # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


# the facts of a stuck round: killed by the driver, nothing finished, the solver named
STUCK = {"exploration_completed": False, "halted": True, "killed": True, "finished_paths": 0,
         "budget_used": {"time": 1800, "memory": 8000, "solver": "z3"},
         "reasons": ["the engine did not stop at its time limit and was killed"],
         "solver_s": 1658.7, "time_s": 1661.2}
# a round that merely ran its clock out: the agent's edits are the designed answer there
# a round that ran its clock out while making progress: paths finished, nothing stuck in the solver
CLOCK = dict(STUCK, killed=False, finished_paths=7, solver_s=12.0)

check("the solver is named among what stopped the killed run", "solver" in engine.stopped_by(STUCK),
      engine.stopped_by(STUCK))
check("escalation offers a longer budget for it", engine.escalation(STUCK, 1800, "NO_VIOLATION") == engine.escalated_time(),
      engine.escalation(STUCK, 1800, "NO_VIOLATION"))
lim = engine.escalated_limits(STUCK)
check("and the escalated run takes a per-query solver limit", lim.get("solver") == "stp" and lim.get("solver_time"),
      lim)
check("a clock-limited round that made progress needs no solver change",
      engine.escalated_limits(CLOCK).get("solver") is None, engine.escalated_limits(CLOCK))
check("and it is not treated as stuck", "solver" not in engine.stopped_by(CLOCK), engine.stopped_by(CLOCK))

src = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
i = src.find("stuck = bool(facts")
blk = src[i:i + 400] if i >= 0 else ""
check("the loop escalates a killed, solver-stuck round",
      i >= 0 and 'facts.get("killed")' in blk and '"solver" in engine.stopped_by(facts)' in blk
      and "L4 is None or stuck" in blk, blk[:300])
check("and the blanket gate is gone",
      "if err is None and L4 is None else None" not in src)

j = src.find('if bv.get("by") == "sanitizer" and not nviol:')
blk2 = src[j:j + 700] if j >= 0 else ""
check("an unfinished run is not reported as an empty vulnerability space",
      'if not facts["exploration_completed"]:' in blk2 and '"EXPLORATION_PARTIAL"' in blk2
      and ", which stopped at its limit before reaching one" not in blk2, blk2[:400])
check("a finished run still reports NO_VIOLATION", '"NO_VIOLATION", "M fails on no path of the symbolic run"' in blk2,
      blk2[:400])
check("both signals still escalate", set(engine.ESCALATE_SIGNALS) >= {"NO_VIOLATION", "EXPLORATION_PARTIAL"},
      engine.ESCALATE_SIGNALS)

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
