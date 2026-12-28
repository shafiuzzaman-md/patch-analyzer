#!/usr/bin/env python3
"""A PoC run where the declared bound fires past the object's end and the guard page is not reached.

  (A) contract.reproduce_poc: M firing outside the object's extent with no guard-page fault is the native
      reproduction (reproduced_by_declared); poc_reproduced is the one gate (derive, admission, the search, C4).
  (B) C4's text places a declared firing inside the object, and the symbolic branch's texts carry the native fact.
  (C) widen.run returns the engine's reasons and outcome_of names them instead of the time limit.
  (D) poc_path_error names what the run finished and KLEE's last message where no path ended in an error.
Ends with ALL TESTS PASSED.
"""
import os, re, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import contract, synthesize, widen                                   # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + ("" if ok else f"   {str(detail)[:600]}"))
    if not ok:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_declared_poc_", dir=os.environ.get("TMPDIR"))

# ---------------------------------------------------------------- (A) the reproduction rule
print("[A: M firing past the object's end with no guard-page fault reproduces the PoC]")
check("declared_past_end: 4560 lies outside a 4552-byte object", contract.declared_past_end(4560, 4552))
check("declared_past_end: -8 lies before it", contract.declared_past_end(-8, 4552))
check("declared_past_end: 100 lies inside it", not contract.declared_past_end(100, 4552))
check("declared_past_end: no extent on record, no claim", not contract.declared_past_end(4560, 0)
      and not contract.declared_past_end(None, 4552))
check("poc_reproduced: declared and faulted", contract.poc_reproduced({"in_domain": True, "declared": True, "faulted": True}))
check("poc_reproduced: declared past the end, no fault",
      contract.poc_reproduced({"in_domain": True, "declared": True, "faulted": False, "reproduced_by_declared": True}))
check("poc_reproduced: declared alone is not", not contract.poc_reproduced({"in_domain": True, "declared": True, "faulted": False}))
check("poc_reproduced: a fault alone is not", not contract.poc_reproduced({"in_domain": True, "declared": False, "faulted": True}))
check("poc_reproduced: outside the domain is not",
      not contract.poc_reproduced({"in_domain": False, "declared": True, "faulted": True}))
check("poc_reproduced: an empty record is not", not contract.poc_reproduced({}) and not contract.poc_reproduced(None))


class FakeTarget:
    function = "_bfd_ecoff_slurp_symbol_table"
    source_file = "bfd/ecoff.c"
    report = {"frame": ["", "_bfd_ecoff_slurp_symbol_table", "", 946]}
    directory = d

    def __init__(self):
        self.poc = {48: bytes(48)}

    def poc_for(self, n):
        return self.poc.get(n)


def fake_full(declared, faulted, first_off, at_obj):
    return contract.FullRec(declared, faulted, 0, 0, first_off, at_obj, [], 2280, 279291)


saved = {k: getattr(contract, k) for k in ("sink_mode", "_build_replay_sink", "_replay_lines_full", "target_extent")}
contract.sink_mode = lambda: True
contract._build_replay_sink = lambda *a, **k: ("replay", 3)
contract.target_extent = lambda t: 4552
try:
    # The record `1 0 4560 2280 279291 0 0 0`
    contract._replay_lines_full = lambda b, lines, w: [fake_full(1, 0, 4560, 0)]
    out = contract.reproduce_poc(FakeTarget(), 48, os.path.join(d, "r1"), 8, "harness.c")
    check("the record: declared, no fault, first offset 4560 of a 4552-byte object",
          out["declared"] and not out["faulted"] and out["first_off"] == 4560 and out["object_bytes"] == 4552, out)
    check("reproduced_by_declared set, poc_reproduced true", out.get("reproduced_by_declared") and out["reproduced"]
          and contract.poc_reproduced(out), out)
    check("the fault bit stays the hardware's", out["faulted"] is False)
    # the declared bound firing inside the object: not the reported access
    contract._replay_lines_full = lambda b, lines, w: [fake_full(1, 0, 100, 0)]
    out2 = contract.reproduce_poc(FakeTarget(), 48, os.path.join(d, "r2"), 8, "harness.c")
    check("a firing inside the object does not reproduce", not out2.get("reproduced_by_declared") and not out2["reproduced"]
          and out2["first_off"] == 100 and out2["object_bytes"] == 4552, out2)
    # a fault on the object's guard span with no declared firing still reproduces
    contract._replay_lines_full = lambda b, lines, w: [fake_full(0, 1, -1, 1)]
    out3 = contract.reproduce_poc(FakeTarget(), 48, os.path.join(d, "r3"), 8, "harness.c")
    check("declared_by_guard unchanged, reproduced", out3.get("declared_by_guard") and out3["reproduced"], out3)
    # no extent on record: the declared firing cannot be placed, not reproduced
    contract.target_extent = lambda t: 0
    contract._replay_lines_full = lambda b, lines, w: [fake_full(1, 0, 4560, 0)]
    out4 = contract.reproduce_poc(FakeTarget(), 48, os.path.join(d, "r4"), 8, "harness.c")
    check("without the extent nothing is claimed", not out4.get("reproduced_by_declared") and not out4["reproduced"]
          and out4["object_bytes"] == 0, out4)
finally:
    for k, v in saved.items():
        setattr(contract, k, v)

src_c = open(os.path.join(L.CONTRACT_SYNTHESIS, "contract.py")).read()
check("derive, admission and the search gate on poc_reproduced, not on the fault bit",
      src_c.count("poc_reproduced(poc)") >= 4 and 'poc["in_domain"] and poc["faulted"] and poc["declared"]' not in src_c)

# ---------------------------------------------------------------- (B) C4's texts
print("\n[B: C4 places the firing, and the symbolic branch carries the native fact]")
base_c = {"function": "_bfd_ecoff_slurp_symbol_table", "domain": {"input_bytes": 48},
          "violation": {"present": True, "paths": 0},
          "bound_validation": {"checked": True, "replayed": 1, "fires_on": 1, "missed": 0, "spurious": 0},
          "coverage": {"reached": 3}, "observation": {"bytes": [1, 2]}}
poc_ok = {"input": "00" * 48, "bytes": [0] * 48, "in_domain": True, "declared": True, "faulted": False,
          "reproduced_by_declared": True, "reproduced": True, "first_off": 4560, "object_bytes": 4552, "at_obj": False,
          "searched": None, "off_object": None, "excluded_by_assume": False, "excluded_unvalued": False,
          "checks_in_function": 3, "fault_line": None}
facts_notrun = {"queries": 0, "exploration_completed": False, "path_loss": False,
                "reasons": ["not run: the reported crashing input was not reproduced"], "finished_paths": 0}
sig, det = synthesize.diagnose(dict(base_c, poc=poc_ok), facts_notrun, [], {"unsound": False})
check("the native branch does not refuse the reproduced PoC", not (sig == "POC_NOT_REPRODUCED" and "no M failure" in det),
      (sig, det))
poc_in = dict(poc_ok, reproduced_by_declared=False, reproduced=False, first_off=100)
sig, det = synthesize.diagnose(dict(base_c, poc=poc_in), facts_notrun, [], {"unsound": False})
check("a firing inside the object is refused and placed", sig == "POC_NOT_REPRODUCED"
      and "fired at offset 100 inside the 4552-byte object" in det and "narrower than the object" in det, (sig, det))
poc_none = dict(poc_ok, declared=False, reproduced_by_declared=False, reproduced=False, first_off=-1)
sig, det = synthesize.diagnose(dict(base_c, poc=poc_none), facts_notrun, [], {"unsound": False})
check("no firing and no fault keeps the plain text", sig == "POC_NOT_REPRODUCED" and det.endswith("(no M failure and no fault)"), det)
poc_noext = dict(poc_in, object_bytes=0)
check("no extent on record: the text says the firing cannot be placed",
      "extent is not on record" in contract.not_reproduced_text(poc_noext), contract.not_reproduced_text(poc_noext))
note = contract.native_note(poc_ok)
check("native_note: offset, distance past the end, the object, no guard page",
      "offset 4560" in note and "8 byte(s) past the end of the 4552-byte object" in note and "no guard-page fault" in note, note)
check("native_note is empty for a guard-page reproduction", contract.native_note(dict(poc_ok, reproduced_by_declared=False)) == "")
facts_done = {"queries": 12, "exploration_completed": True, "undefined": [], "reasons": [], "finished_paths": 3}
sig, det = synthesize.diagnose(dict(base_c, poc=poc_ok), facts_done, [], {"unsound": False})
check("the bare symbolic refusal carries the native note", sig == "POC_NOT_REPRODUCED"
      and "excludes the crash" in det and "offset 4560" in det, det)
sig, det = synthesize.diagnose(dict(base_c, poc=poc_ok), facts_done, [], {"unsound": False, "replay_mismatch": 2})
check("the vp_rr_arg refusal carries it too", "vp_rr_arg" in det and "offset 4560" in det, det)

# ---------------------------------------------------------------- (C) the relaxation step's reasons
print("\n[C: a step that did not complete names the engine's reasons]")
check("completed: no violation, the exploration completed", widen.outcome_of({"completed": True}) == widen.NO_VIOLATION)
check("not completed, no reasons: the time limit", widen.outcome_of({"completed": False}) == widen.OUT_OF_TIME)
o = widen.outcome_of({"completed": False, "reasons": ["not run: the reported crashing input was not reproduced"]})
check("not completed, the derive gate: named", o.startswith(widen.NOT_COMPLETED) and "not run: the reported" in o, o)
check("not completed at the limit: the time limit",
      widen.outcome_of({"completed": False, "reasons": ["the run hit its limit and dumped remaining states"]}) == widen.OUT_OF_TIME
      and widen.outcome_of({"completed": False, "reasons": ["the engine did not stop at its time limit and was killed"]}) == widen.OUT_OF_TIME)
o = widen.outcome_of({"completed": False, "reasons": ["3 state(s) killed at the engine's memory cap"]})
check("not completed at the memory cap: named", o.startswith(widen.NOT_COMPLETED) and "memory cap" in o, o)
check("violating and error outcomes unchanged", widen.outcome_of({"violating": 2}) == widen.VIOLATING
      and widen.outcome_of({"error": "x"}).startswith("the run did not happen"))
src_w = open(os.path.join(L.CONTRACT_SYNTHESIS, "widen.py")).read()
m = re.search(r"def run\(target, text, n, poc, work, seconds\):(.*?)\ndef path_counts", src_w, re.S)
check("widen.run returns the engine's reasons beside completed", m is not None and '"reasons":' in m.group(1)
      and 'facts.get("reasons")' in m.group(1))

# ---------------------------------------------------------------- (D) the no-error case
print("\n[D: no path ended in an error: the run's finish and KLEE's last message]")
ko = os.path.join(d, "kleeout"); os.makedirs(ko)
open(os.path.join(ko, "messages.txt"), "w").write("KLEE: output directory is \"kleeout\"\nKLEE: Using STP solver backend\n"
                                                   "KLEE: done: total instructions = 1234\nKLEE: done: generated tests = 3\n")
open(os.path.join(ko, "info"), "w").write("Elapsed: 00:00:12\n")
msg = synthesize.poc_path_error(dict(base_c, poc=poc_ok), {"kleeout": ko}, facts_done, ["p1", "p2", "p3"])
check("no .err: the message names the finished paths, the reasons and the last message", msg is not None
      and "no path ended in an engine error" in msg and "3 path(s) finished" in msg and "none recorded" in msg
      and "generated tests = 3" in msg, msg)
check("no output directory: still None", synthesize.poc_path_error(dict(base_c, poc=poc_ok), {"kleeout": os.path.join(d, "none")}) is None)
sig, det = synthesize.diagnose(dict(base_c, poc=poc_ok), facts_done, ["p1"], {"unsound": False, "kleeout": ko})
check("diagnose uses it with the native note", sig == "POC_NOT_REPRODUCED" and "1 path(s) finished" in det
      and "offset 4560" in det, det)
open(os.path.join(ko, "test000001.ptr.err"), "w").write(
    "Error: memory error: out of bound pointer\nFile: x.c\nLine: 5\nassembly.ll line: 9\nState: 1\nStack: \n"
    "\t#000000009 in g(1) at x.c:5\n\t#100000020 in _bfd_ecoff_slurp_symbol_table(1) at bfd/ecoff.c:900\n"
    "Info: \n\taddress: 100\n\tnext: object at 0 of size 50\n")
msg = synthesize.poc_path_error(dict(base_c, poc=poc_ok), {"kleeout": ko}, facts_done, ["p1"])
check("with an .err the named-error message stands", msg is not None and "out of bound pointer" in msg
      and "x.c:5 in g" in msg, msg)

shutil.rmtree(d, ignore_errors=True)
print("\nFAILED: %s" % fails if fails else "\nALL TESTS PASSED")
sys.exit(1 if fails else 0)
