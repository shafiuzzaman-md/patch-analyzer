#!/usr/bin/env python3
"""A path on which the undo log overflowed is read by what the overflow leaves measured, not voided with
the run (engine.capacity_read, differential_analysis/capacity.py, count.CAP). Host only, no engine.

Checked here: the per-path rules (the candidate's own violation kept, with the vulnerable version unmeasured where its
window overflowed; the vulnerable version's violation kept where the candidate's window closed with the log
intact, else sent to the native confirmation; everything else set aside); the run reader over a fabricated
output directory (an overflow-only run keeps its sound paths and voids nothing, a run with another unsound reason
is still HARNESS_UNSOUND, an escaping store is never the engine's capacity); the confirmation on a mocked
replay; the refusal where every violation overflowed; the transcript lines; the count's cell. Ends with ALL TESTS
PASSED."""
import contextlib, io, os, struct, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "differential_analysis"),
                os.path.join(SRC, "patch_impact_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ["VP_SINK_OBJECT"] = "1"
import classify as C                                                             # noqa: E402
import engine                                                                    # noqa: E402
import ktest                                                                     # noqa: E402
import capacity                                                                  # noqa: E402
try:
    with contextlib.redirect_stdout(io.StringIO()):
        import count                                                             # noqa: E402
except SystemExit:                                   # the host lacks z3: the count's cell is checked in the image
    count = None

fails = []


def check(name, cond, detail=""):
    print(("  ok:   " if cond else "  FAIL: ") + name + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def rec(hit, viol_v, viol_p, eq, unsound, magic=ktest.VP_MAGIC):
    return struct.pack("<I8B", magic, hit, viol_v, viol_p, eq, unsound, 48, 1, 1)


def write_ktest(path, objs):
    b = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", 0) + struct.pack(">II", 0, 0) + struct.pack(">I", len(objs))
    for nm, data in objs:
        b += struct.pack(">I", len(nm)) + nm.encode() + struct.pack(">I", len(data)) + data
    with open(path, "wb") as fh:
        fh.write(b)


def notes0():
    return {"capacity": {"paths": 0, "kept": 0, "confirm": [], "aside": [], "candidate_window": 0}}


print("[the per-path rules]")
win_ok, win_over = {"unsound": False, "viol_p": False}, {"unsound": True, "viol_p": False}
n = notes0()
how, p = engine.capacity_read({"hit": 1, "viol_v": 0, "viol_p": 1, "eq": 0}, win_over, "t1", n)
check("the candidate's violation is kept; its window ran first, so it is measured",
      how == "keep" and p.viol_p and not p.v_ran and not p.viol_v and C.classify(p) == C.CANDIDATE_VIOLATES_BOUND, (how, p))
how, p = engine.capacity_read({"hit": 1, "viol_v": 0, "viol_p": 1, "eq": 0}, win_ok, "t2", n)
check("...with the vulnerable version's run measured where the overflow came in its own window",
      how == "keep" and p.viol_p and p.v_ran and not p.viol_v and p.regression, (how, p))
how, p = engine.capacity_read({"hit": 1, "viol_v": 1, "viol_p": 0, "eq": 1}, win_ok, "t3", n)
check("the vulnerable version's violation is kept where the candidate's window closed with the log intact",
      how == "keep" and C.classify(p) == C.CRASH_REMOVED and p.v_ran, (how, p))
how, p = engine.capacity_read({"hit": 1, "viol_v": 1, "viol_p": 0, "eq": 1}, win_over, "t4", n)
check("...and goes to the native confirmation where that window overflowed",
      how == "confirm" and p is None and n["capacity"]["confirm"] == [{"ktest": "t4", "cov": ""}], (how, n))
how, p = engine.capacity_read({"hit": 0, "viol_v": 1, "viol_p": 0, "eq": 1}, win_over, "t5", n)
check("a violation on a path that ran no changed block, after an incomplete restore, is set aside",
      how == "aside" and "t5" in n["capacity"]["aside"], (how, n))
how, p = engine.capacity_read({"hit": 0, "viol_v": 1, "viol_p": 0, "eq": 1}, win_ok, "t6", n)
check("...and kept, as the inconsistency it is, where the measurement was complete",
      how == "keep" and C.classify(p) == C.UNEXPLAINED_DIFFERENCE, (how, p))
how, p = engine.capacity_read({"hit": 1, "viol_v": 0, "viol_p": 0, "eq": 1}, win_ok, "t7", n)
check("a clean path's effects comparison is what the overflow voids: set aside",
      how == "aside" and "t7" in n["capacity"]["aside"], (how, n))
how, p = engine.capacity_read({"hit": 1, "viol_v": 0, "viol_p": 0, "eq": 0}, None, "t8", n)
check("...also where the candidate's window never closed", how == "aside", (how, n))
check("the tally", n["capacity"]["paths"] == 8 and n["capacity"]["kept"] == 4 and n["capacity"]["candidate_window"] == 3
      and n["capacity"]["aside"] == ["t5", "t7", "t8"], n["capacity"])
check("capacity_only reads the run's reasons",
      engine.capacity_only({"undo log overflow": (2, [])}) and not engine.capacity_only({})
      and not engine.capacity_only({"undo log overflow": (1, []), "store outside the registered pre-state": (1, [])}))

print("\n[the run reader over an output directory]")
RZ = 16


def fake_run(outdir, tests, warnings):
    """engine.run_klee's reading over `tests` ({stem: objs}) and warnings.txt, with the engine itself stubbed."""
    os.makedirs(outdir, exist_ok=True)
    for stem, objs in tests.items():
        write_ktest(os.path.join(outdir, stem + ".ktest"), objs)
    with open(os.path.join(outdir, "warnings.txt"), "w") as fh:
        fh.write("".join(f"KLEE: WARNING: vp__mark_unsound_at: {w}\n" for w in warnings))
    with open(os.path.join(outdir, "info"), "w") as fh:
        fh.write("KLEE: done: completed paths = %d\n" % len(tests))
    saved = (engine.shutil.rmtree, engine.run_caps, engine.with_caps, engine.klee_limits, engine.subprocess.run)
    engine.shutil.rmtree = lambda *a, **k: None
    engine.run_caps = lambda: {"block": 0, "target": 0}
    engine.with_caps = lambda linked, caps: linked
    engine.klee_limits = lambda linked, outdir, t: ([], {})
    engine.subprocess.run = lambda *a, **k: types.SimpleNamespace(stderr="", returncode=0)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            return engine.run_klee("linked.bc", outdir, max_time=1, fn="f")
    finally:
        (engine.shutil.rmtree, engine.run_caps, engine.with_caps, engine.klee_limits, engine.subprocess.run) = saved


inp = bytes(RZ) + bytes(12)
WIN = lambda unsound, viol_p=0: struct.pack("<I8B", ktest.VP_WIN_MAGIC, 1, 0, viol_p, 1, unsound, 48, 1, 1)
tests = {
    "test000001": [("vp_input", inp), ("vp_win", WIN(0)), ("vp_rec", rec(0, 0, 0, 1, 0)), ("vp_cut", b"\0")],
    "test000002": [("vp_input", inp), ("vp_reached", b"\1"), ("vp_win", WIN(1)), ("vp_mfail", b"\1"),
                   ("vp_rec", rec(1, 1, 0, 1, 1)), ("vp_cut", b"\0")],
    "test000003": [("vp_input", inp), ("vp_win", WIN(1)), ("vp_rec", rec(0, 0, 0, 1, 1)), ("vp_cut", b"\0")],
    "test000004": [("vp_input", inp), ("vp_win", WIN(1, 1)), ("vp_mfail", b"\2"), ("vp_rec", rec(0, 0, 1, 1, 1)),
                   ("vp_cut", b"\0")],                                                     # the noop's
}
d = tempfile.mkdtemp(prefix="vp_test_capacity_aside_")
facts, paths, notes = fake_run(os.path.join(d, "over"), tests, ["undo log overflow"] * 2)
cls = {p.ktest: C.CLASS_NAME[C.classify(p)] for p in paths}
check("an overflow-only run keeps its sound path and the candidate's own violation",
      cls == {"test000001": "patch_not_reached", "test000004": "candidate_violates_bound"}, cls)
check("...sends the violating path with the overflowed candidate window to the confirmation",
      [c["ktest"] for c in notes["capacity"]["confirm"]] == ["test000002"], notes["capacity"])
check("...sets the clean overflowing path aside", notes["capacity"]["aside"] == ["test000003"], notes["capacity"])
check("...and voids nothing", notes["unsound"] is False and notes["capacity"]["paths"] == 3, notes["unsound"])
check("the kept violation leaves the vulnerable version unmeasured, for the replay",
      [p for p in paths if p.ktest == "test000004"][0].v_ran is False)

facts, paths, notes = fake_run(os.path.join(d, "mixed"), tests, ["undo log overflow", "store outside the registered pre-state"])
check("a run with another unsound reason is read as before: HARNESS_UNSOUND, nothing set aside",
      notes["unsound"] is True and notes["capacity"]["paths"] == 0 and len(paths) == 4, (notes["unsound"], notes["capacity"]))
t2 = dict(tests)
t2["test000003"] = t2["test000003"][:2] + [("vp_unsound_addr", struct.pack("<Q", 0x1000)), ("vp_unsound_size", struct.pack("<I", 8))] + t2["test000003"][2:]
facts, paths, notes = fake_run(os.path.join(d, "addr"), t2, ["undo log overflow"])
check("a path naming an escaping store is never the engine's capacity",
      notes["unsound"] is True and "test000003" not in notes["capacity"]["aside"], (notes["unsound"], notes["capacity"]))
facts, paths, notes = fake_run(os.path.join(d, "sound"), {"test000001": tests["test000001"]}, [])
check("a sound run is untouched", notes["unsound"] is False and notes["capacity"]["paths"] == 0 and len(paths) == 1)

print("\n[the confirmation on the witness]")
facts, paths, notes = fake_run(os.path.join(d, "over2"), tests, ["undo log overflow"] * 2)
seen = {}
def replay_fails(inputs):
    seen["inputs"] = inputs
    return {w: {"ran": True, "violates": True, "declared": True, "faulted": False, "excluded": False} for w in inputs}
new = capacity.confirm(paths, notes, replay_fails, lambda stem: bytes(12))
check("the vulnerable version fails M on the witness: the path joins as a removed crash",
      [p.ktest for p in new if C.classify(p) == C.CRASH_REMOVED] == ["test000002"] and seen["inputs"] == [bytes(12)]
      and notes["capacity"]["confirmed"] == ["test000002"] and notes["capacity"]["kept"] == 2, notes["capacity"])
v = C.decide([p for p in new if p.ktest != "test000004"], violation_present=True, exploration_completed=True)
check("...and the cell decides (the one path reaching the change is the removed crash)",
      isinstance(v, C.Verdict) and v.label == C.PATCH_VERIFIED and "UNCOVERED" in v.flags, v)
v = C.decide(new, violation_present=True, exploration_completed=True)
check("the kept candidate violation keeps the semantics: unmeasured until its witness is replayed",
      isinstance(v, C.Feedback) and v.signal == "VIOLATION_NOT_ATTRIBUTABLE", v)
lines = capacity.report(notes, 2048)
check("the transcript names the overflow, the kept, the set-aside and the confirmation",
      len(lines) == 2 and "undo log overflow on 3 path(s)" in lines[0] and "VP_LOG_CAP=2048" in lines[0]
      and "2 kept" in lines[0] and "1 set aside" in lines[0] and "fails M on 1" in lines[1], lines)
check("the set-aside paths for the handoff", capacity.aside(notes) == ["test000003"])
check("the violation is not lost: a path with it remains", not capacity.violation_lost(new, notes))

facts, paths, notes = fake_run(os.path.join(d, "over3"), tests, ["undo log overflow"] * 2)
new = capacity.confirm(paths, notes, lambda inputs: {w: {"ran": True, "violates": False, "excluded": False} for w in inputs},
                       lambda stem: bytes(12))
check("M holds natively on the witness: the path is set aside, not a removed crash",
      notes["capacity"]["unconfirmed"] == ["test000002"] and capacity.aside(notes) == ["test000002", "test000003"]
      and not any(C.classify(p) == C.CRASH_REMOVED for p in new), notes["capacity"])
check("every violation of the vulnerable version overflowed: the run is refused as before",
      capacity.violation_lost(new, notes))
v = C.decide(new, violation_present=True, exploration_completed=True, blocked=[("HARNESS_UNSOUND", "x")])
check("...while a kept candidate violation still convicts, as a candidate's violation always has",
      isinstance(v, C.Verdict) and v.label == C.STILL_CRASHES, v)
v = C.decide([p for p in new if p.ktest != "test000004"], violation_present=True, exploration_completed=True,
             blocked=[("HARNESS_UNSOUND", "x")])
check("...and without one the refusal stands", isinstance(v, C.Feedback) and v.signal == "HARNESS_UNSOUND", v)
facts, paths, notes = fake_run(os.path.join(d, "over4"), tests, ["undo log overflow"] * 2)
new = capacity.confirm(paths, notes, lambda inputs: (_ for _ in ()).throw(RuntimeError("no image")), lambda stem: bytes(12))
check("an unbuildable replay sets the paths aside", notes["capacity"]["unconfirmed"] == ["test000002"])
check("a run without the record is left alone", capacity.confirm([], {"unsound": False}, None, None) == [])

print("\n[the count's cell]")
if count is None:
    print("  SKIPPED: no z3 on this host (the gate runs this under the counting interpreter)")
dd = tempfile.mkdtemp(prefix="vp_test_capacity_aside_count_")
HEAD = "(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
for stem in ("test000001", "test000002", "test000003"):
    open(os.path.join(dd, stem + ".smt2"), "w").write(HEAD + "(assert true)\n(check-sat)\n(exit)\n")
if count is None:
    print("\n%s" % ("ALL TESTS PASSED" if not fails else f"TESTS FAILED ({len(fails)}): {fails}"))
    sys.exit(1 if fails else 0)
count.PATH_DEPENDENT = set()
saved = count.count_path
count.count_path = lambda smt2, arrays, counter="ganak", cnf=None: ({"test000001": 200, "test000002": 8, "test000003": 48}[os.path.basename(smt2)[:-5]], "")
try:
    per, fb, unk, _u, _e = count.impact(dd, {"vp_input": 1}, {"verdict": {"completeness": "PARTIAL"}, "domain": 256,
                                                             "paths": [{"ktest": "test000001", "class": "patch_not_reached"},
                                                                       {"ktest": "test000002", "class": "crash_removed"}],
                                                             "capacity_aside_paths": ["test000003"]})
finally:
    count.count_path = saved
check("the set-aside paths are counted into their own cell", per and per.get(count.CAP) == 48 and fb is None, (per, fb))
check("the cells partition the domain", per and sum(per.values()) == 256, per)
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    count.report(per, 256, 0, "ganak")
out = buf.getvalue()
check("R leaves them out: of the 200 that do not crash and were measured, 100% behave as before",
      "of the 200 input(s) that do not crash" in out and "100.0%" in out, out[-700:])
check("the machine line names the cell", "capacity_set_aside=48" in out, out[-500:])
check("the cell is in the worst-cell order, after removed (a measured removed crash outranks an unmeasured path)",
      count.WORST_ORDER.index(count.CAP) == count.WORST_ORDER.index("removed") + 1)

print("\n%s" % ("ALL TESTS PASSED" if not fails else f"TESTS FAILED ({len(fails)}): {fails}"))
sys.exit(1 if fails else 0)
