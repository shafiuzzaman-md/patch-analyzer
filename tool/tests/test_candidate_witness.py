#!/usr/bin/env python3
"""test_candidate_witness.py -- a candidate fault only the engine's pointer check saw is decided on its witness:
the candidate replayed alone there, natively under the guard page and bound, then the vulnerable version.

Such a path ends in the candidate's out-of-bound pointer with M's own check silent.
The native replays are mocked here. Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import classify as C, contract, engine                                           # noqa: E402
import cand_witness as W                                                         # noqa: E402

W.CLEAN = "undecided"                   # the reading first; the below
fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def fault(k):
    return C.Path(hit=True, viol_v=False, viol_p=True, eq=False, v_ran=False, ktest=f"test{k:06d}")


N = 18
paths = [fault(221), fault(346), fault(512), fault(780),
         C.Path(hit=True, viol_v=True, viol_p=False, eq=False, ktest="test000001")]
wit = {i: bytes([i + 1]) * N for i in range(4)}
hit = {"ran": True, "declared": False, "faulted": True, "excluded": False, "at_object": True, "violates": True}
declared = {"ran": True, "declared": True, "faulted": False, "excluded": False, "at_object": False, "violates": True}
other = {"ran": True, "declared": False, "faulted": True, "excluded": False, "at_object": False, "violates": False}
quiet = {"ran": True, "declared": False, "faulted": False, "excluded": False, "at_object": False, "violates": False}

print("[the decision on the four witnesses]")
cand = {wit[0]: hit, wit[1]: declared, wit[2]: other, wit[3]: quiet}
vul = {wit[0]: {"ran": True, "violates": True, "excluded": False},
       wit[1]: {"ran": True, "violates": False, "excluded": False}}
new, outcome = W.decide(paths, wit, cand, vul)
check("a target-object fault of the candidate and a vulnerable version that fails M on the witness: remaining",
      new[0].viol_w is True and outcome[0] == ("remaining", None, True), outcome.get(0))
check("the declared bound firing counts as the candidate failing M; the vulnerable version clean: introduced",
      new[1].viol_w is False and outcome[1] == ("introduced", None, True), outcome.get(1))
check("a fault at another object leaves the path undecided and says so",
      new[2].viol_w is None and outcome[2] == ("undecided", "another object", False), outcome.get(2))
check("no fault and no bound leaves the path undecided: no report",
      new[3].viol_w is None and outcome[3] == ("undecided", "no report", False), outcome.get(3))
check("a path outside wit is untouched", new[4] is paths[4])
check("the paths keep their class", {C.CLASS_NAME[C.classify(p)] for p in new[:4]} == {"candidate_violates_bound"})
check("the introduced path reads as a regression on the witness",
      (not new[1].v_ran and new[1].viol_p and new[1].viol_w is False) and new[0].viol_w is True)
check("unmeasured violations fall from four to the two undecided",
      sum(1 for p in new[:4] if not p.v_ran and p.viol_w is None) == 2)
t = W.tally(outcome)
check("the tally: fails_m 2, remaining 1, introduced 1, undecided 2",
      t == {"fails_m": 2, "remaining": 1, "introduced": 1, "off_object": 0, "undecided": 2}, t)
check("the record of the decision names each path",
      W.DECIDED["test000221"] == "remaining" and W.DECIDED["test000346"] == "introduced"
      and W.DECIDED["test000512"] == "undecided: another object" and W.DECIDED["test000780"] == "undecided: no report",
      W.DECIDED)

print("[the replays that do not decide]")
new2, out2 = W.decide(paths, {0: wit[0]}, {wit[0]: hit}, {wit[0]: {"ran": False}})
check("the candidate fails M but the vulnerable version's replay did not run: undecided, the candidate's fault kept",
      new2[0].viol_w is None and out2[0] == ("undecided", "the vulnerable version's replay did not run", True), out2)
new3, out3 = W.decide(paths, {0: wit[0]}, {wit[0]: dict(hit, excluded=True)}, {})
check("an input the candidate's replay excludes is outside the domain",
      new3[0].viol_w is None and out3[0] == ("undecided", "outside the domain", False), out3)
new4, out4 = W.decide(paths, {0: wit[0]}, {}, {})
check("a replay that did not run leaves the path undecided: not run",
      new4[0].viol_w is None and out4[0] == ("undecided", "not run", False), out4)
check("reason() reads a result as decide() does",
      W.reason(hit) is None and W.reason(declared) is None and W.reason(other) == "another object"
      and W.reason(quiet) == "no report" and W.reason(None) == "not run" and W.reason({"ran": False}) == "not run")

print("[the witnesses and the cap]")
seen = []


def fake_witness(outdir, stem, n, name=None):
    seen.append(stem)
    if stem == "test000512":
        raise KeyError(stem)
    return list(range(n))


engine.witness, _real = fake_witness, engine.witness
got = W.witnesses("/nowhere", paths, [0, 1, 2, 3], N, cap=2)
check("the cap holds: two of four witnesses read", sorted(got) == [0, 1] and seen == ["test000221", "test000346"], (got, seen))
seen.clear()
got = W.witnesses("/nowhere", paths, [0, 1, 2, 3], N)
check("without a cap the module's own applies and an unreadable ktest is skipped",
      sorted(got) == [0, 1, 3] and len(got[0]) == N and W.CAND_WITNESS_MAX >= 4, (sorted(got), W.CAND_WITNESS_MAX))
engine.witness = _real

print("[the candidate's replay, built as crash_witness builds it]")
calls = {}


def fake_build(target, harness_c, n, work, extra_sources, module=None):
    calls["build"] = {"harness": harness_c, "n": n, "work": work, "module": module}
    return "bin", None


def fake_lines(binary, lines, work, apart=False):
    calls["lines"] = list(lines)
    recs = {bytes([1]) * N: (0, 1, 0, 0, 2, 1, [], 3, 0),       # faults at the object: M fails
            bytes([2]) * N: (1, 0, 0, 0, 60, 0, [], 3, 0),      # the declared bound fires
            bytes([3]) * N: (0, 1, 0, 0, -1, 0, [], 0, 1),      # faults elsewhere
            bytes([4]) * N: None,                                # the driver skipped it
            bytes([5]) * N: (0, 0, 1, 1, 0, 0, [], 0, 0)}       # a klee_assume was false
    for ln in lines:
        yield recs[bytes.fromhex(ln)]


contract._build_replay_sink, _b = fake_build, contract._build_replay_sink
contract._replay_lines_full, _l = fake_lines, contract._replay_lines_full
res = W.candidate_replay("tgt", "/t/patched.c", N, "/w/cand_witness", "/t/own_alone.c",
                         [bytes([k]) * N for k in (1, 2, 3, 4, 5)] + [b"\x01" * 3, None])
contract._build_replay_sink, contract._replay_lines_full = _b, _l
check("the candidate's module is the one built, with the harness the candidate runs from",
      calls["build"] == {"harness": "/t/own_alone.c", "n": N, "work": "/w/cand_witness", "module": "/t/patched.c"}, calls)
check("short and missing inputs are dropped, the rest replayed once each in order",
      calls["lines"] == [(bytes([k]) * N).hex() for k in (1, 2, 3, 4, 5)], calls.get("lines"))
check("a fault at the target object fails M", res[bytes([1]) * N]["violates"] and res[bytes([1]) * N]["at_object"])
check("the declared bound fails M", res[bytes([2]) * N]["violates"] and res[bytes([2]) * N]["declared"])
check("a fault elsewhere does not", not res[bytes([3]) * N]["violates"] and res[bytes([3]) * N]["faulted"])
check("a skipped input did not run", res[bytes([4]) * N] == {"ran": False})
check("an excluded input is marked", res[bytes([5]) * N]["excluded"] and not res[bytes([5]) * N]["violates"])

print("[the site, the transcript lines and the record]")
tmp = tempfile.mkdtemp(prefix="candidate_witness_")
for k in (221, 346, 512, 780):
    with open(os.path.join(tmp, f"test{k:06d}.ptr.err"), "w") as fh:
        fh.write("Error: memory error: out of bound pointer\nFile: src-vul/libwebsockets/lib/misc/upng-gzip.c\n"
                 "Line: 287\nassembly.ll line: 16777\n")
check("the fault site is file:line from the path's .ptr.err", W.fault_site(tmp, "test000221") == "upng-gzip.c:287")
check("no .ptr.err, no site", W.fault_site(tmp, "test000999") == "")
lines = W.report(tmp, paths, [0, 1, 2, 3], wit, outcome)
check("one transcript line for the site, with the tally",
      len(lines) == 1 and lines[0].startswith("[2] the candidate's pointer error at upng-gzip.c:287 on 4 path(s): replayed "
                                              "natively under the guard page and bound, the candidate fails M on 2 "
                                              "(target object), remaining 1, introduced 1, undecided 2"), lines)
check("the undecided reasons are named", "another object 1" in lines[0] and "no report 1" in lines[0], lines)
lines2 = W.report(tmp, paths, [0, 1, 2, 3], {0: wit[0]}, {0: outcome[0]})
check("paths past the cap are reported as left undecided",
      len(lines2) == 2 and lines2[1].startswith("[2] 3 of the 4 such path(s) had no witness replayed"), lines2)
work = os.path.join(tmp, "work")
W.record(work, tmp, paths, wit, cand, vul, outcome)
rec = json.load(open(os.path.join(work, "cand_witness.json")))
check("the record holds the tally and each replayed path's site, input, replays and decision",
      rec["tally"] == t and set(rec["paths"]) == {"test000221", "test000346", "test000512", "test000780"}
      and rec["paths"]["test000221"] == {"site": "upng-gzip.c:287", "input": wit[0].hex(), "candidate": hit,
                                         "vulnerable": vul[wit[0]], "decided": "remaining", "why": None}, rec)

print("[a clean native run of the candidate is a fault off the target object]")
W.CLEAN = "off_object"
W.OFF_OBJECT.clear()
newb, outb = W.decide(paths, wit, cand, vul)
check("a fault at another object: off the target object, the reason kept",
      newb[2].viol_w is None and outb[2] == ("off_object", "another object", False), outb.get(2))
check("no report: off the target object", newb[3].viol_w is None and outb[3] == ("off_object", "no report", False), outb.get(3))
check("a target-object report keeps the decision",
      outb[0] == ("remaining", None, True) and outb[1] == ("introduced", None, True) and newb[0].viol_w is True
      and newb[1].viol_w is False)
tb = W.tally(outb)
check("the tally counts them apart", tb == {"fails_m": 2, "remaining": 1, "introduced": 1, "off_object": 2, "undecided": 0}, tb)
check("the record names them", W.DECIDED["test000512"] == "off_object: another object"
      and W.DECIDED["test000780"] == "off_object: no report", W.DECIDED)
left = W.set_aside(newb, outb)
check("set_aside drops the off-object paths and keeps the rest in order",
      [p.ktest for p in left] == ["test000221", "test000346", "test000001"], [p.ktest for p in left])
check("their ktests go to the handoff list", W.OFF_OBJECT == ["test000512", "test000780"], W.OFF_OBJECT)
check("the unmeasured violations are gone from the classes",
      sum(1 for p in left if not p.v_ran and p.viol_w is None) == 0)
linesb = W.report(tmp, paths, [0, 1, 2, 3], wit, outb)
check("the off-object transcript line",
      any(l == "[2] the candidate's pointer error at upng-gzip.c:287 on 2 path(s) is off the target object: M holds "
          "natively on the witness; counted outside V and R" for l in linesb), linesb)
check("the decided ones keep the line, over the two that remain",
      any(l.startswith("[2] the candidate's pointer error at upng-gzip.c:287 on 2 path(s): replayed natively under the "
                       "guard page and bound, the candidate fails M on 2 (target object), remaining 1, introduced 1, "
                       "undecided 0") for l in linesb), linesb)
newc, outc = W.decide(paths, {0: wit[0], 3: wit[3]}, {wit[0]: dict(hit, excluded=True), wit[3]: {"ran": False}}, {})
check("an excluded input and a replay that did not run stay undecided",
      outc[0] == ("undecided", "outside the domain", False) and outc[3] == ("undecided", "not run", False), outc)
W.CLEAN = "undecided"
newd, outd = W.decide(paths, {2: wit[2], 3: wit[3]}, cand, vul)
check("VP_CAND_WITNESS_CLEAN=undecided restores the earlier reading: the clean runs stay undecided",
      outd[2] == ("undecided", "another object", False) and outd[3] == ("undecided", "no report", False)
      and len(W.set_aside(newd, outd)) == len(paths), outd)
W.CLEAN = "off_object"
run_src = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
count_src = open(os.path.join(SRC, "patch_impact_analysis", "count.py")).read()
check("run.py sets the off-object paths aside after deciding and hands their ktests over",
      "new = cand_witness.set_aside(new, outcome)" in run_src
      and '"cand_off_paths": sorted(cand_witness.OFF_OBJECT)' in run_src)
check("count.py counts them in their own cell, outside V and R",
      'OFF = "candidate_off_object"' in count_src and 'handoff.get("cand_off_paths")' in count_src
      and "per.get(ENV, 0) - per.get(OFF, 0)" in count_src and '"candidate_off_object", "removed"' in count_src
      and "{OFF}={per.get(OFF, 0)}" in count_src)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
