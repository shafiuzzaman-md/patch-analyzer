"""The agent's prompt shows the input find_poc found to reach the access."""
import os, sys, types

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import synthesize                                                          # noqa: E402


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    said = synthesize.poc_facts(types.SimpleNamespace(poc={1: b"\0", 99: b"\x20" * 99}), 99)

    check("the bytes are given, not just the width", "  1 byte(s): 00" in said, True, fails)
    check("and again as bytes where they are short enough",
          r"as bytes: b'\x00'" in said, True, fails)
    check("a long input is given as hex without a second copy",
          "as bytes" not in said.split("99 byte(s)")[1], True, fails)
    check("the call that found it is described, since a harness must keep it reaching",
          "every other" in said and "zeroed block" in said, True, fails)
    check("a domain the recorded input fits is said to fit",
          "the 99-byte input above is in it" in said, True, fails)

    narrow = synthesize.poc_facts(types.SimpleNamespace(poc={8: b"ABCDEFGH"}), 4)
    check("a domain narrower than every recorded input says so",
          "no input was recorded at that width" in narrow, True, fails)
    check("and names the widths there are", "the widths recorded are 8" in narrow, True, fails)

    check("no recorded input adds nothing to the prompt",
          synthesize.poc_facts(types.SimpleNamespace(poc={}), 4), "", fails)
    check("a target without the field adds nothing either",
          synthesize.poc_facts(types.SimpleNamespace(), 4), "", fails)

    src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis",
                            "synthesize.py")).read()
    check("and the prompt has a place for it, ahead of the module, before the module",
          src.index("{poc}") < src.index("THE MODULE"), True, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
