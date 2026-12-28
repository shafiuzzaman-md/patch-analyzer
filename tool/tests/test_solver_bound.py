#!/usr/bin/env python3
"""A run that spends its KLEE budget in the solver on one path, with no completed path, is a budget fact,
not the domain property DOMAIN_ALL_CRASHING.

  (A) a run its limit stopped before any clean path completed, with every decided path failing M, is
      EXPLORATION_PARTIAL (a budget fact); the detail carries the path counts, the solver's share, the costly
      program lines and the large symbolic arrays, and names what can move each kind of line.
  (B) with a clean path completed, or no KLEE output on record, the reading stands; the completed-exploration
      branch is untouched.
Ends with ALL TESTS PASSED.
"""
import json, os, sqlite3, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import synthesize                                                   # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + ("" if ok else f"   {str(detail)[:700]}"))
    if not ok:
        fails.append(name)


ISTATS = """version: 1
creator: klee
positions: instr line
events: Icov Forks Ireal Itime I UCdist Rtime States Iuncov Q Qiv Qv Qtime
ob=assembly.ll
fl=src-vul/ghostpdl/pdf/pdf_deref.c
fn=pdfi_deref_compressed_vul
100 593 1 0 0 0 14 0 0 0 0 113 0 113 1072090000
cfn=vp_bound_check_w
calls=1 0
101 593 0 0 0 0 1 0 0 0 0 1 0 1 46919000
fl=src-vul/ghostpdl/pdf/pdf_stack.h
fn=pdfi_countup_impl
200 36 1 0 0 0 11 0 0 0 0 28 0 28 502053000
fl=
fn=vp__gate
300 0 1 0 0 0 76442 0 0 0 0 27612 0 27612 173463000
"""
WARN = ("KLEE: WARNING ONCE: Symbolic memory access will send the following array of 65600 bytes to the constraint "
        "solver -- large symbolic arrays may cause significant performance issues: MO25389[65600] allocated at "
        "vp_sink_object():  %46 = call noalias i8* @malloc(i64 noundef %45) #9\n")


def kleeout(d, completed, partial=10, killed=False, ktests=(), errs=()):
    ko = os.path.join(d, "kleeout"); os.makedirs(ko, exist_ok=True)
    with open(os.path.join(ko, "run.istats"), "w") as fh:
        fh.write(ISTATS)
    with open(os.path.join(ko, "info"), "w") as fh:
        fh.write("/opt/klee_build/bin/klee --max-time=1800s linked.bc\nStarted: now\n")
        if not killed:
            fh.write(f"KLEE: done: explored paths = {completed + partial}\nKLEE: done: total queries = 343\n"
                     f"KLEE: done: completed paths = {completed}\nKLEE: done: partially completed paths = {partial}\n")
    with open(os.path.join(ko, "messages.txt"), "w") as fh:
        fh.write("KLEE: Using Z3 solver backend\n" + ("" if killed else "KLEE: HaltTimer invoked\n"
                                                      "KLEE: halting execution, dumping remaining states\n"))
    with open(os.path.join(ko, "warnings.txt"), "w") as fh:
        fh.write(WARN)
    with open(os.path.join(ko, "stderr.txt"), "w") as fh:
        fh.write("")
    with open(os.path.join(ko, "run.json"), "w") as fh:
        json.dump({"exit_code": 0, "killed": killed, "cmd": ["klee"]}, fh)
    con = sqlite3.connect(os.path.join(ko, "run.stats"))
    con.execute("create table stats (Instructions int, WallTime int, SolverTime int, SolverQueries int, MallocUsage int)")
    con.execute("insert into stats values (1962930, 1806200000, 1799100000, 343, 1770000000)")
    con.commit(); con.close()
    for t in ktests:
        open(os.path.join(ko, f"{t}.ktest"), "w").close()
    for t, kind in errs:
        open(os.path.join(ko, f"{t}.{kind}.err"), "w").write("Error: x\n")
    return ko


def contract(npaths=1, nviol=1):
    return {"sink_object": {}, "function": "pdfi_deref_compressed",
            "poc": {"in_domain": True, "declared": True, "faulted": True, "bytes": [0xfa, 0x02], "line_ok": True},
            "bound_validation": {"by": "sanitizer", "full": False, "checked": True, "missed": 0, "spurious": 0, "replayed": 1, "fires_on": 1},
            "violation": {"present": True, "paths": nviol},
            "domain": {"paths": npaths, "space": 65536, "inputs": 65536, "input_bytes": 2},
            "coverage": {"reached": 1}, "observation": {"bytes": [1, 2]}}


def NOTES(ko):
    n = {"unsound": False, "unsound_why": {}, "unattributed": 0}
    if ko:
        n["kleeout"] = ko
    return n


FACTS_LIMIT = {"queries": 343, "exploration_completed": False, "finished_paths": 5, "halted": True, "killed": False,
               "reasons": ["the run hit its limit and dumped remaining states", "5 state(s) terminated early"]}
FACTS_DONE = {"queries": 105, "exploration_completed": True, "finished_paths": 47, "halted": False, "killed": False,
              "reasons": []}

d = tempfile.mkdtemp(prefix="vp_solver_bound_", dir=os.environ.get("TMPDIR"))

print("[A: a solver-bound run with no completed path is a budget fact]")
ko0 = kleeout(os.path.join(d, "r1"), completed=0)
sb = synthesize.solver_bound({"kleeout": ko0})
check("solver_bound reads the run: 0 completed, 10 partial, 1799.1 s in the solver over 343 queries",
      sb and sb["completed"] == 0 and sb["partial"] == 10 and sb["solver_s"] == 1799.1 and sb["queries"] == 343, sb)
check("the hottest program lines come first, runtime functions left out",
      sb and [x["at"] for x in sb["lines"]] == ["pdf_deref.c:593", "pdf_stack.h:36"], sb and sb["lines"])
check("line 593's time counts the bound check made there", sb and sb["lines"][0]["total_s"] > 1100, sb and sb["lines"][0])
check("the large symbolic array is read with its size and site",
      sb and sb["arrays"] and sb["arrays"][0][0] == 65600 and sb["arrays"][0][1].startswith("vp_sink_object"), sb and sb["arrays"])
sig, det = synthesize.diagnose(contract(), dict(FACTS_LIMIT), ["p1"], NOTES(ko0))
check("diagnose: EXPLORATION_PARTIAL, not DOMAIN_ALL_CRASHING", sig == "EXPLORATION_PARTIAL", (sig, det))
check("the detail opens with the path counts and the solver's share",
      "1 path(s) decided" in det and "0 completed and 10 partial" in det and "1799.1 s in the solver over 343 queries" in det, det)
check("the detail names the costly lines with their functions and seconds",
      "pdf_deref.c:593 in pdfi_deref_compressed (" in det and "pdf_stack.h:36 in pdfi_countup_impl (" in det, det)
check("the detail names the array behind them", "65600 bytes at vp_sink_object()" in det, det)
check("the detail says what moves a callee's line and what moves F's own",
      "inside a callee of F can be summarized" in det and "klee_assume on the index that cites program source" in det, det)
check("the detail states the budget reading: V on the violating paths, R without a denominator",
      "budget fact" in det and "R has no denominator" in det, det)
check("the counts fit the earlier-rounds excerpt (first 220 characters)", "0 completed" in det[:220], det[:220])
check("the signal is a budget class", sig in ("EXPLORATION_PARTIAL", "SYNTHESIS_BUDGET_EXHAUSTED", "COUNT_BUDGET_EXHAUSTED"))

print("\n[A: a killed run counts its clean tests as completed paths]")
kok = kleeout(os.path.join(d, "r2"), completed=0, killed=True, ktests=("test000001", "test000002"),
              errs=(("test000001", "vpm"), ("test000002", "ptr")))
sb = synthesize.solver_bound({"kleeout": kok})
check("killed, every test an error: 0 completed", sb and sb["completed"] == 0 and sb["stopped_by"] == "killed", sb)
sig, det = synthesize.diagnose(contract(), dict(FACTS_LIMIT, killed=True), ["p1"], NOTES(kok))
check("killed run: EXPLORATION_PARTIAL naming the kill", sig == "EXPLORATION_PARTIAL" and "killed" in det, (sig, det[:200]))
kok2 = kleeout(os.path.join(d, "r3"), completed=0, killed=True, ktests=("test000001", "test000002"), errs=(("test000001", "vpm"),))
sb = synthesize.solver_bound({"kleeout": kok2})
check("killed, one clean test: 1 completed", sb and sb["completed"] == 1, sb)

print("\n[B: the reading stands where a clean path completed or no output is on record]")
ko2 = kleeout(os.path.join(d, "r4"), completed=2)
sig, det = synthesize.diagnose(contract(npaths=3, nviol=3), dict(FACTS_LIMIT), ["p1", "p2", "p3"], NOTES(ko2))
check("a clean path completed: DOMAIN_ALL_CRASHING with the text",
      sig == "DOMAIN_ALL_CRASHING" and "that is a lower bound" in det, (sig, det[:160]))
sig, det = synthesize.diagnose(contract(), dict(FACTS_LIMIT), ["p1"], NOTES(None))
check("no KLEE output on record: DOMAIN_ALL_CRASHING with the text",
      sig == "DOMAIN_ALL_CRASHING" and "that is a lower bound" in det, (sig, det[:160]))
check("solver_bound without an output directory is None", synthesize.solver_bound({}) is None
      and synthesize.solver_bound({"kleeout": os.path.join(d, "none")}) is None)
sig, det = synthesize.diagnose(contract(), dict(FACTS_DONE), ["p1"], NOTES(ko0))
check("exploration completed on one path: DOMAIN_ALL_CRASHING with the single-path note",
      sig == "DOMAIN_ALL_CRASHING" and "the run has one path" in det, (sig, det[:200]))
sig, det = synthesize.diagnose(contract(npaths=24559, nviol=24559), dict(FACTS_DONE), ["p"] * 3, NOTES(ko0))
check("exploration completed on every path: DOMAIN_ALL_CRASHING",
      sig == "DOMAIN_ALL_CRASHING" and "24559 paths of the domain" in det, (sig, det[:160]))
sig, det = synthesize.diagnose(contract(npaths=3, nviol=1), dict(FACTS_LIMIT), ["p1", "p2", "p3"], NOTES(ko0))
check("a clean decided path beside the violating one: the contract stands (no refusal)", sig is None, (sig, det))

print()
if fails:
    print("FAILURES:", "; ".join(fails))
    sys.exit(1)
print("ALL TESTS PASSED")
