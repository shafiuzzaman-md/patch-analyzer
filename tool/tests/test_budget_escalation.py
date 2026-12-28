#!/usr/bin/env python3
"""KLEE budget escalation: a step its time limit stopped undecided runs once more at 3600 s.

A contract-derivation round that ends NO_VIOLATION or EXPLORATION_PARTIAL with KLEE halted at
its limit is derived again at the escalated budget, and the record keeps both budgets and which
one the outcome rests on. A run that finished on its own (exhaustive), one cut short by
something other than the clock, a decided signal, or a verdict is never escalated. The same
round inputs already run at the escalated budget are not run again (later rounds, a later
synthesis in the same tree). A candidate judge escalates only EXPLORATION_PARTIAL feedback.
Host only: the derivation is faked, the loop is synthesize.synthesize itself.
"""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("common", "contract_synthesis", ""):
    sys.path.insert(0, os.path.join(HERE, "..", d))
import synthesize, engine, classify as C  # noqa: E402
import record_run  # noqa: E402

fails = []
# the tree's own work directory, not the system's temporary one
SCRATCH = os.environ.get("TMPDIR") or os.path.join(HERE, "..", "work")
os.makedirs(SCRATCH, exist_ok=True)


def check(cond, label, detail=""):
    print("  %-5s %s" % ("ok:" if cond else "FAIL:", label) + ("   " + str(detail) if detail and not cond else ""))
    if not cond:
        fails.append(label)


HALTED = {"halted": True, "exploration_completed": False}
DONE = {"halted": False, "exploration_completed": True}
CUT = {"halted": False, "exploration_completed": False}      # cut short by a concretization, not the clock
MEMCAP = {"halted": False, "exploration_completed": False, "mem_capped": True}   # states killed at the memory cap
LIMITS = []      # engine.KLEE_LIMITS at each derive


class Target:
    def __init__(self, d):
        self.name, self.function, self.directory, self.source = "tgt", "f", d, None
        self.vulnerable, self.headers = "vul.c", []

    def path(self, f):
        return os.path.join(self.directory, f)


class Fixed(synthesize.Proposer):
    """The carve proposer's shape: the same harness every round."""
    def propose(self, rnd, signal, detail, workdir):
        self.last = "int main(void){return 0;}\n"
        p = os.path.join(workdir, "harness_agent.c")
        with open(p, "w") as fh:
            fh.write(self.last)
        return p


def run(script, rounds=3, root=None, tdir=None):
    """synthesize() with derive answering from `script`: {max_time: (signal, facts)}."""
    tdir = tdir or tempfile.mkdtemp(prefix="vp_esc_", dir=SCRATCH)
    with open(os.path.join(tdir, "vul.c"), "w") as fh:
        fh.write("int f(void){return 0;}\n")
    root = root or os.path.join(tdir, "synth")
    calls = []

    def derive(target, harness, n, work, max_time=900, **kw):
        os.makedirs(work, exist_ok=True)
        open(os.path.join(work, "marker"), "w").close()
        calls.append((max_time, os.path.basename(work)))
        LIMITS.append(engine.KLEE_LIMITS)
        sig, facts = script[max_time]
        c = {"admitted": sig is None, "harness": {"name": "h"}, "sig": sig}
        return c, dict(facts), [object()] * 3, {}

    saved = (synthesize.contract_mod.derive, synthesize.diagnose, synthesize.round_leak,
             synthesize.blind.exposed, synthesize.blind.runtime_confiner, synthesize.L.WORK,
             synthesize.contract_mod.contract_path, synthesize.contract_mod.write_contract)
    synthesize.contract_mod.derive = derive
    synthesize.diagnose = lambda c, facts, paths, notes: (c["sig"], "M fails on no path" if c["sig"] else "")
    synthesize.round_leak = lambda *a: None
    synthesize.blind.exposed = lambda *a: None
    synthesize.blind.runtime_confiner = lambda t: None
    synthesize.L.WORK = tdir
    synthesize.contract_mod.contract_path = lambda t, n: os.path.join(tdir, "contract.json")
    synthesize.contract_mod.write_contract = lambda c, p: json.dump(c, open(p, "w"))
    try:
        c, hist = synthesize.synthesize(Target(tdir), 2, Fixed(), rounds, root, max_time=900, verbose=False)
    finally:
        (synthesize.contract_mod.derive, synthesize.diagnose, synthesize.round_leak,
         synthesize.blind.exposed, synthesize.blind.runtime_confiner, synthesize.L.WORK,
         synthesize.contract_mod.contract_path, synthesize.contract_mod.write_contract) = saved
    return c, hist, calls, root, tdir


print("[a derivation round stopped at its time limit with NO_VIOLATION runs again at 3600 s]")
c, hist, calls, root, tdir = run({900: ("NO_VIOLATION", HALTED), 3600: (None, DONE)})
check(calls == [(900, "round1"), (3600, "round1")], "derived at 900 s, then once at 3600 s", calls)
check(c is not None and c.get("admitted"), "the escalated run admits the contract")
b = hist[0].get("budget") or {}
check(b.get("base") == 900 and b.get("escalated") == 3600 and b.get("verdict_from") == 3600
      and b.get("base_outcome") == "NO_VIOLATION", "the round records both budgets and the one it rests on", b)
check((c or {}).get("exploration_budget", {}).get("verdict_from") == 3600, "and so does the contract")
check(os.path.exists(os.path.join(root, "round1_900s", "marker")) and os.path.exists(os.path.join(root, "round1", "marker")),
      "the 900 s run is kept beside the escalated one")
shutil.rmtree(tdir, ignore_errors=True)

print("\n[a round KLEE stopped at its memory cap escalates too, with --max-memory raised to 16000 MB]")
del LIMITS[:]
c, hist, calls, root, tdir = run({900: ("NO_VIOLATION", MEMCAP), 3600: (None, DONE)})
check(calls == [(900, "round1"), (3600, "round1")], "memory cap at 900 s: derived again at 3600 s", calls)
check(LIMITS == [None, {"memory": 16000}], "the escalated derive runs KLEE at 16000 MB, the base one at the default", LIMITS)
b = hist[0].get("budget") or {}
check(b.get("base_stopped_by") == ["memory"] and b.get("escalated") == 3600, "the record says the memory cap stopped it", b)
shutil.rmtree(tdir, ignore_errors=True)

print("\n[EXPLORATION_PARTIAL at the limit escalates; the 3600 s outcome stands and is not rerun]")
c, hist, calls, root, tdir = run({900: ("EXPLORATION_PARTIAL", HALTED), 3600: ("EXPLORATION_PARTIAL", HALTED)})
check(calls == [(900, "round1"), (3600, "round1")],
      "rounds 2 and 3 rerun the same inputs, so the escalated outcome is reused, not run again", calls)
check(c is None and [h["signal"] for h in hist] == ["EXPLORATION_PARTIAL"] * 3, "three rounds, no contract")
check(hist[1].get("budget", {}).get("reused_from_round") == 1 and hist[0]["budget"].get("escalated_stopped_at_limit"),
      "the reused rounds name the round they take it from", hist[1].get("budget"))
rec = json.load(open(os.path.join(root, "synthesis.json")))
check(rec["history"][0]["budget"]["escalated"] == 3600, "synthesis.json records the escalation")
c2, hist2, calls2, _, _ = run({900: ("EXPLORATION_PARTIAL", HALTED), 3600: ("EXPLORATION_PARTIAL", HALTED)},
                              rounds=1, root=root, tdir=tdir)
check(calls2 == [] and hist2 and hist2[-1]["budget"].get("reused_from_round") == 1,
      "a later synthesis in the same tree (a candidate's re-derive) reuses it too", calls2)
_, hist4, calls4, _, _ = run({900: ("EXPLORATION_PARTIAL", HALTED), 3600: ("EXPLORATION_PARTIAL", HALTED)},
                            rounds=1, root=root, tdir=tdir)
check(calls4 == [] and hist4[-1]["budget"].get("reused_from_round") == 1,
      "and a re-derive after that one, whose synthesis.json holds only the reused round", calls4)
with open(os.path.join(tdir, "carve.json"), "w") as fh:
    fh.write("{}")
_, _, calls3, _, _ = run({900: ("EXPLORATION_PARTIAL", HALTED), 3600: ("EXPLORATION_PARTIAL", HALTED)},
                         rounds=1, root=root, tdir=tdir)
check(calls3 == [(900, "round1"), (3600, "round1")], "a changed carve is new inputs: run and escalated again", calls3)
shutil.rmtree(tdir, ignore_errors=True)

print("\n[never on an exhaustive run, a cut not made by the clock, or a decided signal]")
_, hist, calls, _, tdir = run({900: ("NO_VIOLATION", DONE)})
check(calls == [(900, "round1"), (900, "round2"), (900, "round3")] and hist[0]["budget"]["escalated"] is None,
      "exhaustive NO_VIOLATION: three rounds at 900 s, no escalation", calls)
shutil.rmtree(tdir, ignore_errors=True)
_, _, calls, _, tdir = run({900: ("NO_VIOLATION", CUT)})
check(all(t == 900 for t, _ in calls), "stopped by a concretization, not the time limit: no escalation", calls)
shutil.rmtree(tdir, ignore_errors=True)
_, _, calls, _, tdir = run({900: ("POC_NOT_FOUND", HALTED)})
check(all(t == 900 for t, _ in calls), "POC_NOT_FOUND at the limit: not an exploration signal", calls)
shutil.rmtree(tdir, ignore_errors=True)
c, _, calls, _, tdir = run({900: (None, HALTED)})
check(calls == [(900, "round1")] and c is not None, "an admitted contract at the limit stands", calls)
shutil.rmtree(tdir, ignore_errors=True)
os.environ["VP_ESCALATE_TIME"] = "0"
_, _, calls, _, tdir = run({900: ("NO_VIOLATION", HALTED)})
del os.environ["VP_ESCALATE_TIME"]
check(all(t == 900 for t, _ in calls), "VP_ESCALATE_TIME=0 turns it off", calls)
shutil.rmtree(tdir, ignore_errors=True)

print("\n[the candidate judge escalates EXPLORATION_PARTIAL feedback only]")
part = C.Feedback("EXPLORATION_PARTIAL", "", {}, "", C.INCOMPLETE)
jb = engine.judge_budget(part, HALTED, 900)
check({k: jb.get(k) for k in ("base", "escalated", "verdict_from", "base_outcome")}
      == {"base": 900, "escalated": 3600, "verdict_from": 3600, "base_outcome": "EXPLORATION_PARTIAL"},
      "feedback at the time limit: rerun at 3600 s", jb)
check(engine.judge_budget(part, DONE, 900)["escalated"] is None, "an exhaustive run is not rerun")
check(engine.judge_budget(part, HALTED, 3600)["escalated"] is None, "nor one already at 3600 s")
sc = C.Verdict(C.STILL_CRASHES, C.INCOMPLETE, "", {}, "", [])
check(engine.judge_budget(sc, HALTED, 900)["escalated"] is None, "a verdict, even INCOMPLETE, stands")
other = C.Feedback("MEASUREMENT_INCONSISTENT", "", {}, "", C.INCOMPLETE)
check(engine.judge_budget(other, HALTED, 900)["escalated"] is None, "other feedback is not a budget matter")

print("\n[the run record files both budgets, and the escalated run's own status]")
tr = ("ANALYSIS_BUDGET_EXHAUSTED: the exploration stopped\n\n[2] ESCALATION: again at 3600s\n"
      'BUDGET: {"base": 900, "escalated": 3600, "verdict_from": 3600}\n'
      "VERDICT: Complete fix and functionally equivalent   [EXHAUSTIVE]\n")
vl = record_run.verdict_line(tr)
check(vl.get("budget", {}).get("verdict_from") == 3600 and "status" not in vl,
      "budget filed; the base run's ANALYSIS_BUDGET_EXHAUSTED is not the verdict's", vl)
vl = record_run.verdict_line('BUDGET: {"base": 900, "escalated": 3600, "verdict_from": 3600}\n'
                             "NO VERDICT: EXPLORATION_PARTIAL   [PARTIAL]\n")
check(vl.get("status") == "EXPLORATION_PARTIAL" and vl.get("budget", {}).get("escalated") == 3600,
      "an undecided judge files its budgets too", vl)

print()
if fails:
    for f in fails:
        print("FAILED: %s" % f)
    sys.exit(1)
print("ALL TESTS PASSED")
