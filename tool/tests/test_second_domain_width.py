#!/usr/bin/env python3
"""test_second_domain_width.py -- a second DOMAIN_WIDTH does not end the run at round 1.

The marked branch raises DOMAIN_WIDTH so main re-execs synthesis at the marked width. main re-execs at most once
(it guards on VP_DOMAIN_REEXEC, which its own execve sets), and the marked width is not a fixed point (it can
go 2 -> 36 -> 28), so a second raise would end the task before a single edit round.

In the re-exec'd process the branch must not raise. Which fallback is correct depends on the direction,
because domain_gate.plan_for's floor is n = max(n, len(locs)):
  marked < N: take the plan at the run's own N; the floor declares it at N and every part sits below it.
  marked > N: the floor would declare the plan above the engine's N and the guards between would be dead,
              so the marked plan is declined and the analysis's plan stands.
These pin all three paths, and that the FIRST raise is untouched.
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


d = tempfile.mkdtemp(prefix="vp_test_second_domain_width_")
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

real_relax = WD.relax
try:
    print("[1. without the re-exec marker, the first raise is untouched]")
    os.environ.pop("VP_DOMAIN_REEXEC", None)
    WD.relax = marked([[0, o] for o in range(48)])
    try:
        synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None)
        check("48 marked against N=2 still ends the run DOMAIN_WIDTH", False, "no signal")
    except synthesize.RoundSignal as e:
        check("48 marked against N=2 still ends the run DOMAIN_WIDTH",
              e.signal == "DOMAIN_WIDTH" and "N=48" in e.detail, e.detail)
    WD.relax = marked([[0, 0]])
    try:
        synthesize.CarveProposer.domain_step(proposer(), cv, None, 4, "", wd, None, None)
        check("1 marked against N=4 still ends the run DOMAIN_WIDTH", False, "no signal")
    except synthesize.RoundSignal as e:
        check("1 marked against N=4 still ends the run DOMAIN_WIDTH", e.signal == "DOMAIN_WIDTH", e.detail)

    print("[2. in the re-exec, a NARROWER marked plan is taken at the run's own N]")
    os.environ["VP_DOMAIN_REEXEC"] = "1"
    # 28 marked locations against a 36-byte run
    WD.relax = marked([[0, o] for o in range(28)])
    try:
        got = synthesize.CarveProposer.domain_step(proposer(), cv, None, 36, "", wd, None, None)
        check("it does NOT raise", True)
    except synthesize.RoundSignal as e:
        check("it does NOT raise", False, f"{e.signal}: {e.detail}")
        got = None
    check("a plan comes back", got is not None, got)
    if got:
        check("declared at the run's N, not the marked width", got["n"] == 36, got.get("n"))
        check("and it carries the 28 marked parts", len(got["parts"]) == 28, len(got["parts"]))
        h = materialize.emit_harness(cv, got, "", SIG, blob_dir=d)
        check("the draft declares VP_N 36", "#define VP_N 36" in h,
              [x for x in h.splitlines() if "VP_N" in x])
        check("and has NO dead input read at the run's N, which is the whole point",
              hc.dead_input_reads(h, 36) == [], hc.dead_input_reads(h, 36))

    print("[3. after the last re-run, a WIDER marked plan is declined, never drafted]")
    os.environ["VP_DOMAIN_REEXEC"] = str(synthesize.WIDTH_RERUNS)
    WD.relax = marked([[0, o] for o in range(50)])
    try:
        got2 = synthesize.CarveProposer.domain_step(proposer(), cv, None, 36, "", wd, None, None)
        check("it does NOT raise", True)
    except synthesize.RoundSignal as e:
        check("it does NOT raise", False, f"{e.signal}: {e.detail}")
        got2 = "raised"
    check("the marked plan is declined so the analysis's plan stands", got2 is None, got2)
    # the reason it must be declined: taking it at N=36 would declare 50 and leave 14 guards dead
    bad = DG.plan_for(cv, [(0, o) for o in range(50)], 36)
    check("taking it would have declared 50 against a 36-byte run", bad["n"] == 50, bad.get("n"))
    hb = materialize.emit_harness(cv, bad, "", SIG, blob_dir=d)
    check("and that draft IS dead at the run's N, which is why it is refused",
          len(hc.dead_input_reads(hb, 36)) == 1, hc.dead_input_reads(hb, 36))

    print("[4. equal widths are unaffected in either mode]")
    for mode in ("1", None):
        if mode:
            os.environ["VP_DOMAIN_REEXEC"] = mode
        else:
            os.environ.pop("VP_DOMAIN_REEXEC", None)
        WD.relax = marked([[0, 0], [0, 1]])
        g = synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None)
        check("marked == N returns the plan (VP_DOMAIN_REEXEC=%s)" % mode,
              g is not None and g["n"] == 2 and len(g["parts"]) == 2, g and g.get("n"))

    print("[5. the hostile shapes still do not raise or crash, in the re-exec]")
    os.environ["VP_DOMAIN_REEXEC"] = "1"
    for name, rl in (("no groups", lambda *a, **k: {"ok": False, "environment": True, "stop": "x",
                                                    "groups": [], "steps": []}),
                     ("a group with no byte", lambda *a, **k: {"ok": False, "environment": True, "stop": "x",
                                                               "groups": [{"kind": "captured", "bytes": []}],
                                                               "steps": []}),
                     ("groups None", lambda *a, **k: {"ok": False, "environment": True, "stop": None,
                                                      "groups": None, "steps": []})):
        WD.relax = rl
        try:
            r = synthesize.CarveProposer.domain_step(proposer(), cv, None, 2, "", wd, None, None)
            check("survives: " + name, r is None, r)
        except Exception as e:
            check("survives: " + name, False, f"{type(e).__name__}: {e}")
finally:
    WD.relax = real_relax
    os.environ.pop("VP_DOMAIN_REEXEC", None)

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
