"""Did the exploration cover the domain? EXHAUSTIVE rests on this answer."""
import sys, os, shutil, sqlite3, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import kleefacts

# The columns KLEE actually writes, read off a real run.stats. Building the table
# from the module's own view of it instead would make a mismatch uncatchable.
SCHEMA = ['Allocations', 'ArrayHashTime', 'BranchesAlloc', 'BranchesCall', 'BranchesConditional', 'BranchesFree', 'BranchesGetVal', 'BranchesIndirect', 'BranchesMemOp', 'BranchesRealloc', 'BranchesResolvePointer', 'BranchesSwitch', 'CexCacheTime', 'CoveredInstructions', 'ExternalCalls', 'ForkTime', 'FullBranches', 'InhibitedForks', 'Instructions', 'MallocUsage', 'NumBranches', 'NumQueryConstructs', 'NumStates', 'PartialBranches', 'Queries', 'QueryCacheHits', 'QueryCacheMisses', 'QueryCexCacheHits', 'QueryCexCacheMisses', 'QueryTime', 'ResolveTime', 'SolverQueries', 'SolverTime', 'States', 'TerminationEarly', 'TerminationEarlyAlgorithm', 'TerminationEarlyUser', 'TerminationExecutionError', 'TerminationExit', 'TerminationProgramError', 'TerminationSolverError', 'TerminationUserError', 'UncoveredInstructions', 'UserTime', 'WallTime']

fails = []
def check(cond, name, detail=""):
    print(("  ok:   " if cond else "  FAIL: ") + name + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

# Build the output directory KLEE leaves behind: an info file, a run.stats table,
# and whatever .early files the run produced.
def outdir(stats=None, info=True, early=0, messages="", schema_drop=None, no_stats=False,
           corrupt=False, model=0):
    d = tempfile.mkdtemp(prefix="kf_")
    if info:
        open(os.path.join(d, "info"), "w").write("klee\n")
    if messages:
        open(os.path.join(d, "messages.txt"), "w").write(messages)
    for i in range(early):
        open(os.path.join(d, f"test{i:06d}.early"), "w").write("")
    for i in range(model):
        open(os.path.join(d, f"test{i:06d}.model.err"), "w").write("Error: concretized symbolic size\n")
    cols = {c: 0 for c in SCHEMA}                 # the real schema, not the list under test
    cols["Queries"] = 100
    cols.update(stats or {})
    if no_stats:
        return d
    if corrupt:
        open(os.path.join(d, "run.stats"), "wb").write(b"not a database")
        return d
    if schema_drop:
        cols.pop(schema_drop, None)
    con = sqlite3.connect(os.path.join(d, "run.stats"))
    con.execute(f"create table stats ({','.join(k + ' INTEGER' for k in cols)})")
    con.execute(f"insert into stats values ({','.join('?' * len(cols))})", tuple(cols.values()))
    con.commit(); con.close()
    return d

def exploration_completed(**kw):
    d = outdir(**{k: v for k, v in kw.items()
                  if k in ("stats", "info", "early", "messages", "schema_drop", "model",
                           "no_stats", "corrupt")})
    try:
        return kleefacts.facts(d, kw.get("stderr", ""), kw.get("exit_code", 0))
    finally:
        shutil.rmtree(d, ignore_errors=True)

print("[a clean run exploration_completed]")
f = exploration_completed()
check(f["exploration_completed"] and not f["path_loss"] and not f["reasons"],
      "info present, nothing lost, exit 0")

print("\n[every way a state can go missing is a reason not to claim the domain]")
check(not exploration_completed(early=3)["exploration_completed"], "states that terminated early")
# KLEE files a concretized allocation size under TerminationProgramError beside the
# real memory errors, so the stats column cannot tell it apart; the file suffix does.
f = exploration_completed(model=1, stats={"TerminationProgramError": 1})
check(not f["exploration_completed"], "a model.err beside a clean run.stats makes the run incomplete")
check(f["path_loss"], "...and is path loss, so no verdict is EXHAUSTIVE over it")
check(kleefacts.ENGINE_LIMIT[0] == "model"
      and kleefacts.ENGINE_LIMIT[1:] == kleefacts.CAP_LIMIT + kleefacts.REQUEST_FAILS,
      "the kind the engine skips is the one KLEE writes, then the allocation model's own (vpcap, vpoom, vpabort)")
check(exploration_completed(early=3)["path_loss"], "...and they are path loss even when run.stats reports none")
check(not exploration_completed(stats={"TerminationSolverError": 1})["exploration_completed"], "a solver error")
check(not exploration_completed(stats={"InhibitedForks": 2})["exploration_completed"], "forks the engine declined to take")
check(not exploration_completed(info=False)["exploration_completed"], "no info file, so the run never started cleanly")
check(not exploration_completed(exit_code=9)["exploration_completed"], "the engine was killed, which the output does not record")

print("\n[the halt notice is not written where the obvious check looks]")
# KLEE writes it to messages.txt and to stderr, never to info.
check(not exploration_completed(messages="HaltTimer invoked")["exploration_completed"], "found in messages.txt")
check(not exploration_completed(stderr="halting execution, dumping remaining states")["exploration_completed"],
      "and in stderr, where a killed run leaves it")

print("\n[loss is read from the schema, so a class KLEE adds is not lost silently]")
row = {c: 0 for c in SCHEMA}
term = [c for c in SCHEMA if c.startswith("Termination")]
check(set(kleefacts.loss_columns(row)) == set(term) - set(kleefacts.NOT_LOSS),
      "every termination class counts as loss but the two that are not",
      f"got {sorted(kleefacts.loss_columns(row))}")
missed = [c for c in term if c not in kleefacts.NOT_LOSS and exploration_completed(stats={c: 1})["exploration_completed"]]
check(not missed, "one state under any of them makes the run incomplete", f"missed {missed}")
check(kleefacts.loss_columns({"TerminationSomethingNew": 0}) == ["TerminationSomethingNew"],
      "a class this KLEE does not have yet is counted the moment it appears")
check(not exploration_completed(schema_drop="TerminationExit")["exploration_completed"],
      "a schema without the columns this reader knows is not one it can judge")

print("\n[statistics that cannot be read are not statistics reporting nothing]")
check(not exploration_completed(no_stats=True)["exploration_completed"], "no run.stats at all")
check(not exploration_completed(corrupt=True)["exploration_completed"], "a run.stats that will not open")

print("\n[a memory error is a finding, not a gap]")
# Such a path wrote its test case and is attributed to whichever version faulted.
# Counting it as loss would call every run that found something incomplete.
check("TerminationProgramError" in kleefacts.NOT_LOSS,
      "a path that ends on a memory error does not make the run incomplete")
check(exploration_completed(stats={"TerminationProgramError": 5})["exploration_completed"],
      "so a run that found five of them still exploration_completed")
check(not exploration_completed(stats={"TerminationProgramError": 5, "TerminationSolverError": 1})["exploration_completed"],
      "while a loss column in the same row does flip it, so the row is really read")

print("\n[queries, not paths, say whether the run did symbolic work]")
# A function with no data-dependent branch has one path and is fully symbolic; a
# harness that made nothing symbolic issues no queries.
check(exploration_completed(stats={"Queries": 0})["queries"] == 0, "no queries is the reportable state")
check(exploration_completed()["queries"] == 100, "and the count is passed through")

print("\n[an error the harness itself raised is named, with the line]")
import tempfile as _tf, shutil as _sh
_d = _tf.mkdtemp(prefix="vp_kf_")
try:
    open(os.path.join(_d, "test000001.ptr.err"), "w").write(
        "Error: memory error: invalid pointer: make_symbolic\nStack:\n"
        "\t#000002704 in vp_make_symbolic(1, 2, 3)\n"
        "\t#100000112 in vp_harness_setup() at work/s/agent/harness_agent.c:22\n"
        "\t#200000621 in main() at work/s/spec/wrapper_spec.c:194\n")
    open(os.path.join(_d, "test000002.ptr.err"), "w").write(
        "Error: memory error: out of bound pointer\nStack:\n\t#0 in get_next_item() at vul.c:122\n")
    _e = kleefacts.harness_errors(_d)
    check(len(_e) == 1, f"the program's own error is not claimed as the harness's ({len(_e)} found)")
    check(_e[0]["file"] == "harness_agent.c" and _e[0]["line"] == 22
          and "invalid pointer" in _e[0]["message"] and _e[0]["function"] == "vp_harness_setup",
          f"and the one that is carries its message, file and line ({_e[0]})")
    _f = kleefacts.facts(_d)
    check(_f["harness_errors"] == _e, "facts carries them")
    check(_f["reasons"] and "harness_agent.c:22" in _f["reasons"][0],
          "and names it first among the reasons, since it explains the rest")
    check(kleefacts.harness_errors(_tf.mkdtemp()) == [], "a clean run reports none")
finally:
    _sh.rmtree(_d, ignore_errors=True)

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)} "
      f"({len(fails)} failures)")
sys.exit(1 if fails else 0)
