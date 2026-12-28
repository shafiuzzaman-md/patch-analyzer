#!/usr/bin/env python3
"""A name nothing defines gives SYMBOL_UNDEFINED, not NO_SYMBOLIC_WORK.

The engine stops while initialising globals, before any path runs, so the query count
alone looks like a harness that made nothing symbolic.
"""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("..", "../common", "../contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, p))
import kleefacts  # noqa: E402
import synthesize  # noqa: E402
import signals as SIG  # noqa: E402

WARNINGS = """KLEE: WARNING: undefined reference to variable: bcf_float_missing
KLEE: WARNING: undefined reference to variable: bcf_float_vector_end
KLEE: ERROR: Unable to load symbol(bcf_float_missing) while initializing globals
"""


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []

    print("[the undefined name is read off the engine's own warnings]")
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "warnings.txt"), "w").write(WARNINGS)
        f = kleefacts.facts(d)
        check("names the symbol", f.get("undefined"), ["bcf_float_missing"], fails)
        check("says so in the reasons",
              any("could not initialise globals" in r for r in f["reasons"]), True, fails)

    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "warnings.txt"), "w").write("KLEE: WARNING: something else\n")
        check("silent when nothing is undefined", kleefacts.facts(d).get("undefined"), [], fails)

    print("\n[the signal names the cause, not the query count]")
    base = {"queries": 0, "reasons": [], "exploration_completed": True,
            "harness_errors": [], "path_loss": False}
    c = {"function": "f", "domain": {"input_bytes": 2}, "poc": {}, "sink_object": {}}
    notes = {"obs": [], "unsound": False, "not_called": 0}

    sig, detail = synthesize.diagnose(c, dict(base, undefined=["bcf_float_missing"]), [], notes)
    check("undefined symbol gives SYMBOL_UNDEFINED", sig, "SYMBOL_UNDEFINED", fails)
    check("and names it", "bcf_float_missing" in detail, True, fails)
    check("and says no instruction ran", "before any instruction ran" in detail, True, fails)

    sig2, _ = synthesize.diagnose(c, dict(base, undefined=[]), [], notes)
    check("no undefined name still gives NO_SYMBOLIC_WORK", sig2, "NO_SYMBOLIC_WORK", fails)
    # The engine hung in one solver query and was killed, leaving no statistics
    sig3, d3 = synthesize.diagnose(c, dict(base, undefined=[], reasons=[
        "the engine did not stop at its time limit and was killed",
        "run.stats could not be read, so nothing is known about loss"]), [], notes)
    check("a killed engine with no statistics is a partial exploration, not NO_SYMBOLIC_WORK",
          sig3, "EXPLORATION_PARTIAL", fails)
    check("and says it was killed", "killed" in d3, True, fails)

    print("\n[the agent is allowed to see it, and told what to do]")
    check("SYMBOL_UNDEFINED is in the agent's vocabulary",
          SIG.agent_visible("SYMBOL_UNDEFINED"), True, fails)
    text = SIG.text("SYMBOL_UNDEFINED")
    check("tells it to declare the symbol", "closure.h" in text, True, fails)
    check("warns the input may already be symbolic",
          "may well be symbolic already" in text, True, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
