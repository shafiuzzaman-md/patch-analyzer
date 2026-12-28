"""test_undo_capacity_spec_run.py -- the undo log's capacity does not refuse the specification run.

engine.build_spec links the vulnerable program alone, so nothing restores a pre-state on that run and
the undo log is bookkeeping no criterion reads. A capacity reason the restore alone
reads is recorded on the run and the paths stand, rather than the task ending undecided; every other reason keeps
its routing. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import engine, synthesize                                                          # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def contract():
    """A contract the run leaves standing, so the only signal a case can produce is the unsound one."""
    return {"function": "f", "violation": {"present": True, "paths": 2},
            "domain": {"inputs": 65536, "space": 65536, "paths": 3},
            "observation": {"bytes": [4]}, "coverage": {"reached": 1},
            "bound_validation": {"checked": True, "missed": 0, "spurious": 0, "by": "paths"}}


def facts():
    return {"queries": 7, "exploration_completed": True, "path_loss": False, "reasons": []}


def run(why):
    f, n = facts(), {"unsound": bool(why), "unsound_why": why}
    sig, det = synthesize.diagnose(contract(), f, [object(), object()], n)
    return sig, det, f


check("the undo log is the reason the restore alone reads",
      engine.RESTORE_ONLY_REASONS == frozenset({"undo log overflow"}), engine.RESTORE_ONLY_REASONS)
check("and it stays a capacity reason",
      engine.RESTORE_ONLY_REASONS <= engine.CAPACITY_REASONS, engine.CAPACITY_REASONS)

sig, det, f = run({"undo log overflow": (2, [])})
check("an undo log overflow no longer refuses the run", sig is None, (sig, det))
check("the run records the limit it hit", any("undo log overflow" in r for r in f["reasons"]), f["reasons"])
check("and says why it decides nothing", any("specification run" in r for r in f["reasons"]), f["reasons"])

sig, det, _f = run({"call log overflow": (1, [])})
check("another capacity limit is still ENGINE_CAPACITY", sig == "ENGINE_CAPACITY", (sig, det))

sig, det, _f = run({"store outside the registered pre-state": (3, [])})
check("an escaping store still reaches the agent", sig == "HARNESS_UNSOUND", (sig, det))

sig, det, _f = run({"undo log overflow": (2, []), "store outside the registered pre-state": (1, [])})
check("an escaping store beside it still reaches the agent", sig == "HARNESS_UNSOUND", (sig, det))

sig, det, _f = run({"undo log overflow": (2, []), "observation table full": (1, [])})
check("a comparison table that filled is still ENGINE_CAPACITY", sig == "ENGINE_CAPACITY", (sig, det))

# the same rule on a contract read back from disk, whose record carries the reason beside the flag
def on_disk(why=None):
    c = contract()
    c["harness_unsound"] = True
    if why is not None:
        c["harness_unsound_why"] = why
    c["domain"] = dict(c["domain"], queries=7, exploration_completed=True)
    return synthesize.diagnose_contract(c)


sig, det = on_disk({"undo log overflow": 2})
check("a contract whose recorded reason is the undo log is not refused on disk", sig is None, (sig, det))
sig, det = on_disk({"store outside the registered pre-state": 3})
check("a contract whose recorded reason is an escaping store still is", sig == "HARNESS_UNSOUND", (sig, det))
sig, det = on_disk({"undo log overflow": 2, "call log overflow": 1})
check("another capacity reason beside it is still ENGINE_CAPACITY", sig == "ENGINE_CAPACITY", (sig, det))
sig, det = on_disk()
check("a contract with no reason recorded still names HARNESS_UNSOUND", sig == "HARNESS_UNSOUND", (sig, det))

src = open(os.path.join(SRC, "contract_synthesis", "contract.py")).read()
check("the derivation records the reasons on the contract", "harness_unsound_why" in src)

sig, det, _f = run({})
check("a sound run is untouched", sig is None, (sig, det))

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
