#!/usr/bin/env python3
"""test_vul_measured_after_candidate_fault.py -- the vulnerable version is measured where the candidate's fault ended the path first,
for the verdict only, the count splitting such a path by the vulnerable version's own run,
and a compiler crash's retry waits out the host's other builds.

A candidate's memcpy may write before the target object, so KLEE ends the state inside the candidate's window
and the vulnerable version never runs there. The vulnerable version is replayed alone on each such path's
witness, and the run does not stop at VIOLATION_NOT_ATTRIBUTABLE. A compiler that crashes under load may build
cleanly on a quiet machine, so a retry first waits. Ends with ALL TESTS PASSED."""
import dataclasses, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import classify as C, capture, contract                                          # noqa: E402
sys.path.insert(0, os.path.join(SRC, "patch_impact_analysis"))

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[the decision once the vulnerable version is measured on the witness]")
removed = [C.Path(hit=True, viol_v=True, viol_p=False, eq=False, ktest=f"t{i}") for i in range(44)]
fault = C.Path(hit=True, viol_v=False, viol_p=True, eq=False, v_ran=False, ktest="t44")
check("the paths classify as a task's did",
      {C.CLASS_NAME[C.classify(p)] for p in removed} == {"crash_removed"}
      and C.CLASS_NAME[C.classify(fault)] == "candidate_violates_bound")
args = dict(violation_present=True, exploration_completed=False)
v = C.decide(removed + [fault], **args)
check("unmeasured, it stays VIOLATION_NOT_ATTRIBUTABLE",
      isinstance(v, C.Feedback) and v.signal == "VIOLATION_NOT_ATTRIBUTABLE", v)
both = dataclasses.replace(fault, viol_w=True)
check("the witness's answer leaves the path as measured: the vulnerable version did not run there",
      not both.v_ran and not both.viol_v and not both.regression)
v = C.decide(removed + [both], **args)
check("the vulnerable version also fails M on the witness: the crash remains",
      isinstance(v, C.Verdict) and v.label == C.STILL_CRASHES and "VULNERABLE_ON_WITNESS" in v.flags
      and "VULNERABLE_NOT_RUN" in v.flags and v.witness == "t44", v)
new = dataclasses.replace(fault, viol_w=False)
v = C.decide(removed + [new], **args)
check("it passes there: the verdict reads the violation as the candidate's own, from the witness",
      isinstance(v, C.Verdict) and v.label == C.FIXES_BUT_CHANGES and "VULNERABLE_ON_WITNESS" in v.flags
      and "REGRESSION" in v.flags and v.counts.get("regression") == 1, v)
v = C.decide(removed + [dataclasses.replace(fault, v_ran=True, viol_v=True)], **args)
check("a violation measured in the run itself carries no flag",
      isinstance(v, C.Verdict) and v.label == C.STILL_CRASHES and "VULNERABLE_ON_WITNESS" not in v.flags, v)

print("\n[the replay of the vulnerable program on each witness]")
N = 4
recs = {b"\x01" * N: (1, 0, 0, 1, 2, 0, [], 1, 0),      # the declared bound fires
        b"\x02" * N: (0, 1, 0, 1, -1, 1, [], 1, 0),     # a fault on the object's guard page
        b"\x03" * N: (0, 1, 0, 1, -1, 0, [], 0, 1),     # a fault elsewhere: an environment boundary
        b"\x04" * N: (0, 0, 1, 1, 0, 0, [], 0, 0),      # outside the domain
        b"\x05" * N: None}                              # the driver skipped it
built = []
contract._build_replay_sink = lambda target, harness, n, work, extra=(): (built.append(n), ("bin", 0))[1]
contract._replay_lines_full = lambda binary, lines, work: iter([recs[bytes.fromhex(x)] for x in lines])
got = contract.vulnerable_replay(None, N, "/nonexistent", "h.c", list(recs) + [b"\x01" * N, b"\x09"])
check("built once for every witness", built == [N], built)
check("the bound firing is M failing", got[b"\x01" * N] == {"ran": True, "declared": True, "faulted": False,
                                                            "excluded": False, "violates": True}, got)
check("a fault at the object is M failing", got[b"\x02" * N]["violates"])
check("a fault elsewhere is not", got[b"\x03" * N]["ran"] and not got[b"\x03" * N]["violates"])
check("an input outside the domain says so", got[b"\x04" * N]["excluded"])
check("a skipped input did not run", got[b"\x05" * N] == {"ran": False})
check("a short input is not replayed", b"\x09" not in got)

src = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
klee = src.index("facts, paths, notes = engine.run_klee(linked, out")
check("run.py measures the symbolic run's paths before anything reads them",
      "paths = vulnerable_on_witness(paths)" in src[klee:klee + 400])
helper = src[src.index("def vulnerable_on_witness"):src.index("def explore(")]
check("it decides only what M's own check saw: the gate's leaving report or the candidate's redzone marker",
      "def m_observed" in src and '".vpm.err"' in src and "1 in ktest.m_failed(" in src
      and "if m_observed(paths[i].ktest)" in helper)
import ktest                                                                      # noqa: E402
check("the marker names the candidate as variant 1 (vp_mfail = variant + 1)",
      ktest.m_failed([("vp_mfail", b"\x02")]) == {1} and ktest.m_failed([("vp_input", b"\x02")]) == set())
check("it replays under H, the vulnerable version's harness in the product, and marks what it measured",
      "contract_mod.vulnerable_replay(" in helper and '"vul_witness"), HARNESS,' in helper
      and "HARNESS_ALONE" not in helper
      and 'dataclasses.replace(paths[i], viol_w=bool(r["violates"]))' in helper
      and "v_ran=True" not in helper and 'r.get("excluded")' in helper)
check("the handoff carries v_ran as measured and the witness's answer beside it",
      '"v_ran": p.v_ran, "viol_w": p.viol_w' in src)

print("\n[the count still splits such a path by the vulnerable version's own run]")
csrc = open(os.path.join(SRC, "patch_impact_analysis", "count.py")).read()
try:
    import count                                                                  # noqa: E402
except (ImportError, SystemExit):
    count = None                                     # count.py needs z3, which a bare host lacks
check("a path the vulnerable version never ran goes to the split, as before",
      'rec["class"] == "candidate_violates_bound" and not rec.get("v_ran", True)' in csrc
      and "split_by_spec(smt2, n, split, arrays)" in csrc)
check("unsplit, it is filed under remaining whatever the witness says",
      count.cell_of("candidate_violates_bound", False, False) == "remaining" if count else
      'if not v_ran:\n            return "remaining"' in csrc)
check("and the report says where the witness reads such inputs as introduced",
      "UNSPLIT_WITNESS[k] = UNSPLIT_WITNESS.get(k, 0) + n" in csrc
      and "which the verdict reads as introduced" in csrc)

print("\n[a crashed build's retry waits out the host's other builds]")
class Clock:
    def __init__(self): self.t, self.slept = 0.0, []
    def time(self): return self.t
    def sleep(self, s): self.slept.append(s); self.t += s
CRASH = {"status": "no-build", "reason": "PLEASE submit a bug report to https://bugs.llvm.org/\nStack dump:"}
def builds(n_crash):
    seen = []
    def run(*a, cpus="0-43", **k):
        seen.append((cpus, clock.t))
        return dict(CRASH) if len(seen) <= n_crash else {"status": "ok", "crashed": False}
    return run, seen
def ps(names_per_call):
    calls = []
    def dk(remote, args, **kw):
        calls.append(args)
        names = names_per_call[min(len(calls), len(names_per_call)) - 1]
        return subprocess.CompletedProcess(args, 0, "\n".join(names), "")
    return dk, calls
busy = ["vp_cap_go01_1_patched", "vp_cap_go02_2_patched",
        "vp_cap_go03_3_own", "vp_go04_x_patched", "another_container"]
quiet = ["vp_cap_go01_1_patched", "another_container"]
os.environ.pop("VP_CRASH_BACKOFF", None)
clock = Clock(); capture.time = clock
capture._patched_poc, seen = builds(1)
capture.dk, calls = ps([busy, busy, quiet])
r = capture.patched_poc("arvo1", "")
check("the first build runs at once", seen[0] == ("0-43", 0.0), seen)
check("the retry waits its delay, then while three capture builds still run",
      clock.slept == [capture.CRASH_WAIT[0], 30, 30] and seen[1][1] == capture.CRASH_WAIT[0] + 60, (clock.slept, seen))
check("the record names the wait", r.get("status") == "ok" and r.get("crash_waits") == [capture.CRASH_WAIT[0] + 60], r)
clock = Clock(); capture.time = clock
capture._patched_poc, seen = builds(99)
capture.dk, calls = ps([busy])
r = capture.patched_poc("arvo1", "")
waits = r.get("crash_waits") or []
check("a host that stays busy is waited out to CRASH_WAIT_MAX per retry, never longer",
      len(waits) == capture.CRASH_BUILDS - 1 and all(w <= capture.CRASH_WAIT_MAX + 30 for w in waits)
      and r.get("crash_builds") == capture.CRASH_BUILDS, (waits, r))
os.environ["VP_CRASH_BACKOFF"] = "0"
clock = Clock(); capture.time = clock
capture._patched_poc, seen = builds(2)
capture.dk, calls = ps([busy])
r = capture.patched_poc("arvo1", "")
check("VP_CRASH_BACKOFF=0: no wait and no docker ps", clock.slept == [] and calls == [] and r.get("status") == "ok",
      (clock.slept, calls, r))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
