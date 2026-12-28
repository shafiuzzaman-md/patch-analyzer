#!/usr/bin/env python3
"""test_declared_width_deciding_bytes.py -- the declared width N and the plan's deciding bytes are one number, not two.

The draft guards each placement by the part's position, `if (vp_input_size() > k)` for k = 0..len(parts)-1,
while it declares `#define VP_N <plan["n"]>` and the engine runs at the task's N. Where len(parts) > N the
guards past N never run, harness_check.dead_input_reads reports them, and the harness agent cannot repair
them because they sit in an elided region.

1. domain_gate.plan_for reconciles the two: N may be raised above the location count, never left below it.
2. materialize.emit_harness refuses a plan whose parts outrun its declared width, and every draft it does
   emit is clean under harness_check.dead_input_reads at the plan's own width.
3. CarveProposer.domain_step's marked branch, taken when the relaxation stops on the environment, ends the
   run DOMAIN_WIDTH at the marked width instead of drafting dead guards; the record it leaves is not a gated
   plan any run may freeze.
Hostile shapes throughout: empty, None, malformed. Stand-in runs, no KLEE. Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, SRC)
import materialize, domain_gate as DG, harness_check as hc, synthesize      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_declared_width_deciding_bytes_")
CARVE = {"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
         "crash": {"line": 3, "kind": "heap-buffer-overflow", "object_size": 64},
         "args": [{"index": 0, "name": "p", "kind": "ptr", "to_region": 0, "to_off": 0},
                  {"index": 1, "name": "n", "kind": "int", "value": 26}],
         "regions": [{"id": 0, "size": 64, "role": "target", "base_addr": 4096, "alloc_size": 64,
                      "alloc_kind": "heap", "bytes_inline": "5a" * 64, "pointers": [], "functions": []}]}
cv = materialize.Carve(CARVE, "/nonexistent")
SIG = {"ret": "int", "params": [["char *", "p"], ["int", "n"]]}


class T:
    function, ret, params = "f", "int", [["char *", "p"], ["int", "n"]]
    report = {"frame": [0, "f", "v.c", 3], "kind": "heap-buffer-overflow", "access": "READ of size 4"}
    poc, name, vulnerable, directory = {}, "t", "vul.c", d

    def path(self, n):
        return os.path.join(d, n)


print("[1. plan_for reconciles the width with the locations]")
L48 = [(0, o) for o in range(48)]
pl = DG.plan_for(cv, L48, 2)
check("a width below the location count is raised to it", pl["n"] == 48 and len(pl["parts"]) == 48, pl["n"])
check("the PoC's values are still one per location", len(pl["poc"]) == 48, len(pl["poc"]))
pl2 = DG.plan_for(cv, L48, 48)
check("a matching width is unchanged", pl2["n"] == 48, pl2["n"])
pl3 = DG.plan_for(cv, [(0, 0), (0, 1)], 8)
check("a width above the count is left alone, since it only raises N", pl3["n"] == 8 and len(pl3["parts"]) == 2,
      pl3["n"])
check("mixed kinds count once each",
      DG.plan_for(cv, [("arg", 1, 0), (0, 5)], 1)["n"] == 2,
      DG.plan_for(cv, [("arg", 1, 0), (0, 5)], 1)["n"])
check("no location: the given width stands and there is nothing to place",
      DG.plan_for(cv, [], 4)["n"] == 4 and DG.plan_for(cv, [], 4)["parts"] == [])
check("no location and no width", DG.plan_for(cv, [], 0)["n"] == 0)
check("a width given as digits is still an int", DG.plan_for(cv, [(0, 0)], "3")["n"] == 3)
for bad in (None, "x", object()):
    try:
        DG.plan_for(cv, [(0, 0)], bad)
        check(f"a width of {bad!r} is refused, not silently 0", False, "no exception")
    except (TypeError, ValueError):
        check(f"a width of {bad!r} is refused, not silently 0", True)
try:
    DG.plan_for(cv, None, 2)
    check("no location list at all is refused", False, "no exception")
except TypeError:
    check("no location list at all is refused", True)

print("[2. emit_harness refuses what its own dead-code check would reject]")
try:
    materialize.emit_harness(cv, dict(pl, n=2), "", SIG, blob_dir=d)
    check("48 parts against n=2 is refused", False, "a harness came back")
except ValueError as e:
    check("48 parts against n=2 is refused, and the message names both numbers",
          "48" in str(e) and "n=2" in str(e), e)
except Exception as e:
    check("48 parts against n=2 is refused with a ValueError", False, f"{type(e).__name__}: {e}")
try:
    materialize.emit_harness(cv, dict(pl, n=47), "", SIG, blob_dir=d)
    check("one part past the width is refused too", False, "a harness came back")
except ValueError as e:
    check("one part past the width is refused too", "48" in str(e) and "n=47" in str(e), e)

h48 = materialize.emit_harness(cv, pl, "", SIG, blob_dir=d)
check("the reconciled plan does emit a harness", "vp_harness_setup" in h48 and "vp_input()" in h48, h48[:120])
check("it declares the reconciled width", "#define VP_N 48" in h48, [x for x in h48.splitlines() if "VP_N" in x])
check("no dead input read at the plan's width", hc.dead_input_reads(h48, pl["n"]) == [],
      hc.dead_input_reads(h48, pl["n"]))
check("the same text IS dead at the old declared width, which is the defect",
      len(hc.dead_input_reads(h48, 2)) == 1 and "46 such place(s)" in hc.dead_input_reads(h48, 2)[0],
      hc.dead_input_reads(h48, 2))
for n in (1, 2, 8, 48):
    p = DG.plan_for(cv, [(0, o) for o in range(n)], n)
    t = materialize.emit_harness(cv, p, "", SIG, blob_dir=d)
    check(f"a plan of {n} byte(s) emits a draft with no dead input read", hc.dead_input_reads(t, n) == [],
          hc.dead_input_reads(t, n))
pa = DG.plan_for(cv, [("arg", 1, 0), ("arg", 1, 1), (0, 9)], 3)
ta = materialize.emit_harness(cv, pa, "", SIG, blob_dir=d)
check("argument bytes are guarded by position too, and none is dead", hc.dead_input_reads(ta, 3) == [],
      hc.dead_input_reads(ta, 3))
try:
    materialize.emit_harness(cv, dict(pa, n=2), "", SIG, blob_dir=d)
    check("an argument part past the width is refused", False, "a harness came back")
except ValueError as e:
    check("an argument part past the width is refused", "3" in str(e) and "n=2" in str(e), e)
no_parts = dict(pl, parts=None, n=4, decide_region=0, decide_off=0, decide_len=4)
try:
    t = materialize.emit_harness(cv, no_parts, "", SIG, blob_dir=d)
    check("a plan with no parts is not touched by the refusal", "memcpy" in t, t[:80])
except Exception as e:
    check("a plan with no parts is not touched by the refusal", False, f"{type(e).__name__}: {e}")
try:
    t = materialize.emit_harness(cv, dict(pl, parts=[], n=0, decide_region=0, decide_off=0, decide_len=0),
                                 "", SIG, blob_dir=d)
    check("an empty parts list is not refused", isinstance(t, str))
except Exception as e:
    check("an empty parts list is not refused", False, f"{type(e).__name__}: {e}")

print("[3. the marked branch takes the marked width]")
import widen as WD                                                           # noqa: E402
os.environ["VP_DOMAIN_WIDEN"] = "1"
os.environ.pop("VP_DOMAIN_AGENT", None)


def proposer():
    cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
    cp.target, cp.agent, cp.edit, cp.loop, cp.last_plan = T(), None, False, None, None
    cp.domain_rec, cp.domain_reruns = None, 0
    cp.domain_note, cp.domain_marked = None, None
    return cp


def marked(bs, stop="the environment, not the domain"):
    return lambda *a, **k: {"ok": False, "environment": True, "stop": stop,
                            "groups": [{"kind": "captured", "line": 7, "bytes": bs}], "steps": []}


real_relax = WD.relax
wd = os.path.join(d, "agent")
os.makedirs(wd, exist_ok=True)
try:
    WD.relax = marked([[0, o] for o in range(48)])
    try:
        synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None)
        check("48 marked bytes against a 2-byte input ends the run DOMAIN_WIDTH", False, "no signal")
    except synthesize.RoundSignal as e:
        check("48 marked bytes against a 2-byte input ends the run DOMAIN_WIDTH",
              e.signal == "DOMAIN_WIDTH" and "N=48" in e.detail and "48" in e.detail and "2" in e.detail, e.detail)
    check("the marked width is recorded beside the target", DG.width_of(T()) == 48, DG.width_of(T()))
    check("the record is not a gated plan the run at that width may freeze", DG.load_width(T(), 48) is None)
    check("nor at any other width", DG.load_width(T(), 2) is None)

    WD.relax = marked([[0, 0], [0, 1]])
    got = synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None)
    check("a marked list that already matches N returns the plan", got is not None and got["n"] == 2
          and len(got["parts"]) == 2, got and got.get("n"))
    check("and that plan emits a draft with no dead input read",
          hc.dead_input_reads(materialize.emit_harness(cv, got, "", SIG, blob_dir=d), 2) == [])

    WD.relax = marked([[0, 0]])
    try:
        synthesize.CarveProposer.domain_step(proposer(), cv, None, 4, "", wd, None, None)
        check("a marked list narrower than N also ends the run, it is not quietly padded", False, "no signal")
    except synthesize.RoundSignal as e:
        check("a marked list narrower than N also ends the run, it is not quietly padded",
              e.signal == "DOMAIN_WIDTH" and "N=1" in e.detail, e.detail)

    WD.relax = lambda *a, **k: {"ok": False, "environment": True, "stop": "x", "groups": [], "steps": []}
    check("no group at all: no marked plan, the analysis's plan stands",
          synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None) is None)
    WD.relax = lambda *a, **k: {"ok": False, "environment": True, "stop": "x",
                                "groups": [{"kind": "captured", "bytes": []}], "steps": []}
    check("a group with no byte is no marked plan, neither a width of 0 nor an empty plan at N",
          synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None) is None)
    WD.relax = lambda *a, **k: {"ok": False, "environment": True, "stop": None, "groups": None, "steps": []}
    check("groups None is no marked plan, not a crash",
          synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None) is None)

    # the width file is one slot per target, and its readers (DG.width_of for the re-exec's width among them)
    # take its "n" without consulting rec["ok"]. So the marked branch must not overwrite a gate-admitted
    # record of another width.
    print("[3b. a gated record of another width is not overwritten]")
    DG.save_width(T(), 2, {"ok": True, "locs": [[0, o] for o in range(5)], "source": "a gated plan"})
    check("the gated record is in place", DG.width_of(T()) == 5 and DG.load_width(T(), 5) is not None,
          (DG.width_of(T()), DG.load_width(T(), 5)))
    WD.relax = marked([[0, o] for o in range(48)])
    try:
        got = synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None)
        check("with a gated plan of another width recorded, the marked branch raises nothing", True)
        check("and it declines the marked plan so the analysis's plan stands", got is None, got)
    except synthesize.RoundSignal as e:
        check("with a gated plan of another width recorded, the marked branch raises nothing",
              False, f"{e.signal}: {e.detail}")
    check("the gated record SURVIVES, which is the defect this guards",
          DG.width_of(T()) == 5 and DG.load_width(T(), 5) is not None,
          (DG.width_of(T()), DG.load_width(T(), 5)))
    # and the guard is specific: a gated record at the marked width is no obstacle
    DG.save_width(T(), 2, {"ok": True, "locs": [[0, o] for o in range(48)], "source": "a gated plan"})
    try:
        synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None)
        check("a gated record AT the marked width still ends the run DOMAIN_WIDTH", False, "no signal")
    except synthesize.RoundSignal as e:
        check("a gated record AT the marked width still ends the run DOMAIN_WIDTH",
              e.signal == "DOMAIN_WIDTH" and "N=48" in e.detail, e.detail)
finally:
    WD.relax = real_relax

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
