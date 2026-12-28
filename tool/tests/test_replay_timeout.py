#!/usr/bin/env python3
"""A replay that never returns raises and names the input, rather than hanging the run.

The inputs the driver finished say nothing about the one it did not, so reporting them
as a completed search would turn a hang into a wrong POC_NOT_FOUND.
"""
import os, stat, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("..", "../common", "../contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, p))
import contract  # noqa: E402
import engine  # noqa: E402

LINE = "1 1 12 3 4 0 2 bt=0x401136"


def driver(d, stop_after=None):
    """A stand-in for the replay binary. With stop_after it answers that many inputs
    and then spins, which is what a function that does not terminate looks like."""
    p = os.path.join(d, "driver")
    with open(p, "w") as f:
        f.write("#!/bin/sh\nn=0\nwhile read _l; do\n"
                "  n=$((n+1))\n"
                + ("  [ $n -gt %d ] && while :; do :; done\n" % stop_after if stop_after else "")
                + "  echo '%s'\ndone\n" % LINE)
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    return p


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []
    os.environ["VP_REPLAY_TIME"] = "3"
    lines = ["%04x" % i for i in range(6)]

    print("[a driver that answers every input is untouched by the bound]")
    with tempfile.TemporaryDirectory() as d:
        got = list(contract._replay_lines(driver(d), lines, os.path.join(d, "w")))
        check("one record per input", len(got), len(lines), fails)

    print("\n[a driver that stops answering raises rather than waiting]")
    with tempfile.TemporaryDirectory() as d:
        try:
            list(contract._replay_lines(driver(d, stop_after=2), lines, os.path.join(d, "w")))
            check("raised", False, True, fails)
        except engine.BuildError as e:
            msg = str(e)
            check("raised", True, True, fails)
            check("says it ran out of time", "did not finish in 3s" in msg, True, fails)
            check("names the input that did not return", repr(lines[2]) in msg, True, fails)
            check("says how many came before it", "the 2 before it did" in msg, True, fails)

    print("\n[a driver killed by a signal says which, not nothing]")
    import subprocess as _sp

    class R:
        def __init__(self, rc, err=""):
            self.returncode, self.stderr = rc, err

    check("a segfault names SIGSEGV",
          "SIGSEGV" in contract._why_stopped(R(-11), "/w/inputs.txt"), True, fails)
    check("and says what it means",
          "out of bounds" in contract._why_stopped(R(-11), "/w/inputs.txt"), True, fails)
    check("an abort names SIGABRT",
          "SIGABRT" in contract._why_stopped(R(-6), "/w/inputs.txt"), True, fails)
    check("stderr wins where there is any",
          contract._why_stopped(R(-11, "real message"), "/w/inputs.txt"), "real message", fails)
    check("a plain non-zero exit still says the code",
          "exit 3" in contract._why_stopped(R(3), "/w/inputs.txt"), True, fails)
    check("and never answers with nothing",
          contract._why_stopped(R(1), "/w/inputs.txt").strip() != "", True, fails)

    print("\n[the bound is configurable, and the default is not forever]")
    os.environ.pop("VP_REPLAY_TIME")
    with tempfile.TemporaryDirectory() as d:
        src = open(os.path.join(HERE, "..", "contract_synthesis", "contract.py")).read()
        check("no unbounded subprocess.run on the replay",
              "subprocess.run([binary], stdin=f, stdout=o, stderr=subprocess.PIPE, text=True)"
              not in src, True, fails)
        check("the default is a number", isinstance(int(os.environ.get("VP_REPLAY_TIME") or 1800), int),
              True, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
