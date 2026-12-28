"""The agent's prompt shows the reference harness from_task already wrote for the function."""
import os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import synthesize                                                          # noqa: E402

REF = """#include "vp_harness.h"
int f(const char *, unsigned);
void vp_harness_setup(void) { vp_bound_set(h_buf, h_buf + VP_S); }
int vp_harness_call(void) { return f(h_buf, VP_N); }
"""


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    with tempfile.TemporaryDirectory() as d:
        t = types.SimpleNamespace(directory=d)
        check("no file written means nothing is added", synthesize.skeleton_block(t), "", fails)

        with open(os.path.join(d, "harness_reference.c"), "w") as fh:
            fh.write(REF)
        block = synthesize.skeleton_block(t)
        check("the harness itself is carried", "vp_harness_call" in block, True, fails)
        check("in a code fence, so it reads as source", block.count("```"), 2, fails)
        check("it is named as the tool's, not the agent's",
              "A HARNESS THE TOOL ALREADY WROTE" in block, True, fails)
        check("and what it does not do is stated, so it is a start not an answer",
              "zeroed block behind every pointer" in block, True, fails)
        check("the agent is told to repair rather than restart",
              "rather than starting" in block, True, fails)

        with open(os.path.join(d, "harness_reference.c"), "w") as fh:
            fh.write("   \n\n")
        check("an empty file adds nothing either", synthesize.skeleton_block(t), "", fails)

    check("a target with no directory is not an error",
          synthesize.skeleton_block(types.SimpleNamespace()), "", fails)

    src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis",
                            "synthesize.py")).read()
    check("and the prompt has a place for it",
          "{poc}{witness}{skeleton}THE MODULE" in src, True, fails)
    check("which prompt_for fills", "skeleton=skeleton_block(target)," in src, True, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
