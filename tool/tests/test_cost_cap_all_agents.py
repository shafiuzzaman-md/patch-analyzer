#!/usr/bin/env python3
"""test_cost_cap_all_agents.py -- the cost cap counts every agent of a task, across its separate processes and containers, and the
gates a launcher sets reach the container.

The cap (VP_L_COST_CAP, 40 USD for one task) is checked in loop_stop against the synthesis proposer's own usage
list. ask_allocator is counted there, because CarveProposer aliases self.usage = agent.usage and synthesize()
hands that same list to loop_stop. Three sites build their own proposer with its own usage list:
own_edit.proposer_for, havoc.ask_summary and added_calls.ask_stub. The last two build a fresh proposer per
callee name.

They are not one process: verify.py spawns each phase as a subprocess, run.py re-execs itself after an accepted
candidate-side edit, and each `vp` command is its own container. So the total is kept in a log,
claude_cli.USAGE_LOG_ENV, whose record_usage appends one row per call for both backends.

1. spent() sums the log and survives what a log can contain: a missing file, a junk line, a missing or null cost.
2. over_cap() composes with the earlier-attempt prior and the cap, rather than replacing either.
3. agent_proposer points every proposer at one log per task, under the work root that every container mounts, and
   leaves an existing value alone.
4. the three sites ask the cap before building a proposer, inside the branch that builds one, so an injected test
   proposer is never short-circuited.
5. loop_stop folds the shared total into the comparison while its own dump and message stay as they were.
6. `vp` forwards the cap's log and the gates a launcher sets, and still does not forward what the tool sets for
   itself.
Ends with ALL TESTS PASSED.
"""
import inspect, json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "differential_analysis"))
import loop as LOOP, synthesize as SY, own_edit, havoc, added_calls            # noqa: E402
from agent import claude_cli as CC                                             # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

def with_env(**kw):
    old = {k: os.environ.get(k) for k in kw}
    for k, v in kw.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    return old

def restore(old):
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v

print("[1. spent() reads the log]")
d = tempfile.mkdtemp()
p = os.path.join(d, "u.jsonl")
with open(p, "w") as fh:
    fh.write(json.dumps({"cost_usd": 1.5}) + "\n")
    fh.write(json.dumps({"cost_usd": 2.25}) + "\n")
    fh.write(json.dumps({"cost_usd": None}) + "\n")      # a call that reported none
    fh.write(json.dumps({"calls": 1}) + "\n")            # a row without the key
    fh.write("not json\n")                               # a truncated write
    fh.write("\n")
check("it sums the costs and skips what it cannot read", round(LOOP.spent(p), 2) == 3.75, LOOP.spent(p))
check("a missing file is 0.0, not an error", LOOP.spent(os.path.join(d, "absent.jsonl")) == 0.0)
old = with_env(VP_USAGE_LOG=None)
check("no log at all is 0.0", LOOP.spent() == 0.0)
restore(old)
old = with_env(VP_USAGE_LOG=p)
check("it reads the log the environment names", round(LOOP.spent(), 2) == 3.75)

print("[2. over_cap composes with the cap and the prior]")
o2 = with_env(VP_L_COST_CAP="4", VP_L_COST_PRIOR=None)
check("under the cap it is false", not LOOP.over_cap())
check("and the extra a caller is about to spend counts", LOOP.over_cap(0.3))
with_env(VP_L_COST_CAP="3")          # set it; with_env returns the OLD values
check("over the cap it is true", LOOP.over_cap())
with_env(VP_L_COST_CAP="5", VP_L_COST_PRIOR="2")
check("an earlier attempt's spend counts toward the same budget", LOOP.over_cap(), (LOOP.spent(), LOOP.cost_prior()))
restore(o2)
restore(old)

print("[3. one log per task, under the shared work root]")
class T:
    name = "arvo9230"
path = SY.usage_log_path(T())
check("it is named for the task", os.path.basename(path) == "usage_arvo9230.jsonl", path)
check("and sits under the work root every container mounts", os.path.dirname(path) == L.WORK, path)
check("an awkward name is made safe",
      "/" not in os.path.basename(SY.usage_log_path(type("X", (), {"name": "a/b c"})())),
      SY.usage_log_path(type("X", (), {"name": "a/b c"})()))
o3 = with_env(VP_USAGE_LOG=None)
try:
    SY.agent_proposer(T(), 2, "r")
except Exception:
    pass
check("agent_proposer sets it for every proposer built anywhere",
      (os.environ.get("VP_USAGE_LOG") or "").endswith("usage_arvo9230.jsonl"), os.environ.get("VP_USAGE_LOG"))
with_env(VP_USAGE_LOG="/tmp/mine.jsonl")
try:
    SY.agent_proposer(T(), 2, "r")
except Exception:
    pass
check("and leaves a value a caller already chose", os.environ.get("VP_USAGE_LOG") == "/tmp/mine.jsonl",
      os.environ.get("VP_USAGE_LOG"))
restore(o3)
check("the writer both backends use is the same hook", CC.USAGE_LOG_ENV == "VP_USAGE_LOG")
check("and record_usage still writes a row to it", "USAGE_LOG_ENV" in inspect.getsource(CC.record_usage))

print("[4. the three sites ask before they spend]")
for mod, fn, label in ((own_edit, "edit", "the candidate's harness edit"),
                       (havoc, "ask_summary", "a havoc stub's summary"),
                       (added_calls, "ask_stub", "an added call's stub")):
    src = inspect.getsource(getattr(mod, fn))
    i = src.find("if proposer is None:")
    check("%s asks the cap" % label, "over_cap()" in src, src[i:i + 400] if i >= 0 else src[:200])
    j, k = src.find("over_cap()"), src.find("agent_proposer(") if mod is not own_edit else src.find("proposer_for(")
    check("%s asks before it builds one" % label, 0 <= j < k, (j, k))
    check("%s asks inside the branch that builds one, so an injected proposer is untouched" % label,
          0 <= i < j, (i, j))
    check("%s says what the cap was" % label, "cost cap is reached" in src)

print("[5. loop_stop keeps its own numbers and message]")
ls = inspect.getsource(SY.loop_stop)
check("the shared total is what the comparison uses", "shared + prior >= LOOP.cost_cap()" in ls, ls)
check("and the proposer's own total still stands where there is no log", "max(cost, LOOP.spent())" in ls, ls)
check("the dump is unchanged", '"cost_usd": round(cost, 4)' in ls, ls)
check("the message is unchanged in its shape",
      'f"cost cap: ${shared + prior:.2f} spent of ${LOOP.cost_cap():.2f}"' in ls, ls)
check("and a bigger shared total is named, so the run says where the money went",
      "spent on this task by every agent" in ls, ls)

print("[6. the gates reach the container]")
vp = open(os.path.join(os.path.dirname(L.CONTRACT_SYNTHESIS), "vp")).read()
fwd = vp[vp.index("for v in "):vp.index("; do", vp.index("for v in "))]
for name in ("VP_USAGE_LOG", "VP_SESSION", "VP_SYNTH_PATCHES", "VP_PATCH_VARS", "VP_DISCHARGE",
             "VP_RELAX_STEPWISE", "VP_RELAX_STEPS", "VP_SUBMIT_ROUNDS", "VP_ENCODE_ROUNDS", "VP_NO_AGENT",
             "VP_AGENT_DRAFTS", "VP_CANDIDATES"):
    check("forwarded: %s" % name, name in fwd)
for name in ("VP_L_PHASE", "VP_L_ROUND", "VP_L_DRAFT", "VP_G2_CTX", "VP_G2_EDITED", "VP_HOST"):
    check("still not forwarded, the tool sets it itself: %s" % name, name not in fwd)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
