#!/usr/bin/env python3
"""test_poc.py -- a contract is admitted only if the harness reproduces the crash.

Contract synthesis runs the reported crashing input through the harness under a guard
page before any symbolic work. It admits a contract only if the input is in the declared
domain, faults natively, and fires the declared bound. A harness whose checks miss the
reported read is refused with SINK_NOT_INSTRUMENTED.
"""
from __future__ import annotations
import copy, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import targetspec, contract, synthesize                       # noqa: E402
import signals as SIG                                       # noqa: E402

# outside the tree, so diagnose.py finds no stray work directory
SCR = os.environ.get("VP_WORK") or tempfile.mkdtemp(prefix="vp_test_poc_")
fails = []


def check(ok, msg):
    print(("  ok:   " if ok else "  FAIL: ") + msg)
    if not ok:
        fails.append(msg)


def signal_for(target, N, tag, harness=None):
    """Derive with this target's harness (or the one given) and report the phase's
    one signal."""
    harness = harness or (os.path.join(L.CONTRACT_SYNTHESIS, "harness_reference.c") if target.name == "strntol"
                          else target.path("harness_reference.c"))
    work = os.path.join(SCR, tag)
    try:
        c, facts, paths, notes = contract.derive(target, harness, N, work, max_time=120)
    except SystemExit as e:
        return "REFUSED_TO_RUN", str(e), None
    sig, why = synthesize.diagnose(c, facts, paths, notes)
    return sig, why, c


strntol = targetspec.TARGETS["strntol"]

print("[the real target, with its real crashing input]")
sig, why, c = signal_for(strntol, 2, "ok")
check(sig is None and c["admitted"], f"strntol at N=2 is admitted (signal: {sig})")
check(c and c["poc"]["faulted"] and c["poc"]["declared"],
      "the crashing input faults on the hardware and the declared bound fires on it")
check(c and c["violation"]["witness"] == c["poc"]["bytes"],
      "the violation IS the reported crashing input, not something a symbolic run found")
check(c and c["violation"]["paths"] > 0,
      f"and the symbolic run reaches the same crash ({c['violation']['paths'] if c else 0} paths)")

print("\n[a crashing input the declared domain does not contain]")
odd = copy.deepcopy(strntol); odd.poc = {3: b"  -"}
sig, why, c = signal_for(odd, 2, "outside")
check(sig == "POC_OUTSIDE_DOMAIN", f"a 3-byte crash against a 2-byte domain: {sig}")
check(c is not None and not c["admitted"] and c["domain"]["queries"] == 0,
      "refused, and the symbolic run was never made")

print("\n[an input that does not crash]")
benign = copy.deepcopy(strntol); benign.poc = {2: b"00"}
sig, why, c = signal_for(benign, 2, "benign")
check(sig == "POC_NOT_REPRODUCED", f"a non-crashing input as the PoC: {sig}")
check(c is not None and c["domain"]["queries"] == 0, "refused before any symbolic work")
check(SIG.agent_visible("POC_NOT_REPRODUCED") and SIG.agent_visible("POC_OUTSIDE_DOMAIN"),
      "both are harness facts the agent may see")

print("\n[no crashing input at all]")
none = copy.deepcopy(strntol); none.poc = {}
sig, why, c = signal_for(none, 2, "none")
check(sig == "REFUSED_TO_RUN", "the tool refuses to run: the input is required")

print("\n[the read lives in a helper: the hardware faults, the bound never fires]")
callee = targetspec.TARGETS["callee"]
sig, why, c = signal_for(callee, 2, "callee")
check(c is not None and c["poc"]["faulted"] and not c["poc"]["declared"],
      "hardware faults on the crashing input, the declared bound does not fire")
check(sig in ("SINK_NOT_INSTRUMENTED", "BOUND_TOO_LOOSE") and not c["admitted"],
      f"refused rather than given a violation on a check that never saw the read: {sig} "
      f"({c['poc']['checks_in_function'] if c else '?'} checks inside the function)")
check(sig != "SINK_NOT_INSTRUMENTED" or SIG.agent_visible(sig),
      "an unchecked read is reported to the harness agent, which can declare the bound on the object it goes through")

# The domain is what the harness declares only if nothing narrows it silently.
# Three harnesses, each the reference plus one line (contract_synthesis/harnesses/).
print("\n[a harness that stores into the input after making it symbolic]")
pin = os.path.join(L.CONTRACT_SYNTHESIS, "harnesses", "harness_pin.c")
sig, why, c = signal_for(strntol, 2, "pin", pin)
check(sig == "INPUT_PINNED", f"h_buf[0] = '\\t' after klee_make_symbolic: {sig} ({why})")
pf = (c or {}).get("domain", {}).get("pinned") or {}
check(c is not None and not c["admitted"] and pf.get("byte") == 0 and pf.get("of") == 2,
      f"refused, and the contract records which byte ({pf})")
check(SIG.agent_visible("INPUT_PINNED") and "INPUT_PINNED" in SIG.RECHECKABLE,
      "a harness fact the agent may see, re-derivable without a candidate")

print("\n[a harness that narrows the domain with klee_assume]")
assume = os.path.join(L.CONTRACT_SYNTHESIS, "harnesses", "harness_assume.c")
sig, why, c = signal_for(strntol, 2, "assume", assume)
check(sig is None and c["admitted"], f"klee_assume(h_buf[0] != ' ') is admitted (signal: {sig})")
d = (c or {}).get("domain", {})
check(d.get("space") == 65536 and d.get("inputs") == 65280 and d.get("excluded") == 256,
      f"and the contract records 65280 of 65536 inputs, 256 excluded "
      f"({d.get('inputs')} of {d.get('space')}, {d.get('excluded')} excluded)")
check(d.get("counted") and d.get("excluded_listed") == 256 and bool(d.get("excluded_file")),
      "every excluded input was counted natively and listed")

print("\n[an assume that excludes the reported crashing input]")
poc_out = os.path.join(L.CONTRACT_SYNTHESIS, "harnesses", "harness_assume_poc.c")
sig, why, c = signal_for(strntol, 2, "assume_poc", poc_out)
check(sig == "POC_OUTSIDE_DOMAIN", f"klee_assume(h_buf[0] != '\\t') against b'\\t+': {sig}")
check(c is not None and c["poc"].get("excluded_by_assume") and c["domain"]["queries"] == 0,
      "refused for the assume, before any symbolic work")

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + '; '.join(fails)}")
sys.exit(1 if fails else 0)
