#!/usr/bin/env python3
"""test_input_own.py -- the native replay places the input where the symbolic run put it.

Under VP_SINK_OBJECT=1 with VP_IN_OWN=1 the input is memory of its own. A bare line
carries the domain bytes alone; a witness names the symbolic run's object, redzones
included. Both spellings of the same input must drive the function to the same place, also where
the object is as long as the input and the harness fills it before reading the input.
"""
import os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
VP = os.path.dirname(HERE)
sys.path[:0] = [VP, os.path.join(VP, "common"), os.path.join(VP, "contract_synthesis")]
os.environ["VP_SINK_OBJECT"] = "1"
import targetspec, engine                                     # noqa: E402
import contract as C                                          # noqa: E402

N, RZ = 2, engine.RZ

VUL = """int own(const unsigned char *a_in, unsigned char *a_out)
{
	unsigned n = a_in[0];
	for (unsigned i = 0; i < n; i++) a_out[i] = (unsigned char)i;
	return (int)n;
}
"""

HARNESS = """#include "vp_harness.h"
#include <string.h>
#define VP_INPUT_LAYOUT VP_INPUT_OWN
int own(const unsigned char *a_in, unsigned char *a_out);
static unsigned char *o;
void vp_harness_setup(void) { o = vp_sink_object(); memset(o, 0x7f, VP_S); vp_bound_set(o, o + VP_S); }
int  vp_harness_call(void)  { return own((const unsigned char *)vp_input(), o); }
"""


def check(SPAN):
    fail = 0
    with tempfile.TemporaryDirectory() as tmp:
        tdir = os.path.join(tmp, "inown")
        os.makedirs(tdir)
        open(os.path.join(tdir, "vul.c"), "w").write(VUL)
        harness = os.path.join(tdir, "harness_reference.c")
        open(harness, "w").write(HARNESS)
        target = targetspec._from_dict({
            "name": "inown", "function": "own", "ret": "int",
            "params": [["const unsigned char *", "a_in"], ["unsigned char *", "a_out"]],
            "sink_arg": 1, "dir": "inown", "headers": [], "vulnerable": "vul.c",
            "runtime": "object-gated",
            "environment": {"domain": {"sink_is_input": False}, "sink": {"size": SPAN}},
        }, tmp)

        defines = engine.sink_defines(target, N, harness)
        if "VP_IN_OWN=1" not in defines:
            print(f"FAIL: the target is not the caller-owned shape: {defines}")
            return 1
        binary, _ = C._build_replay_sink(target, harness, N, os.path.join(tmp, "work"))

        # The first byte says how many bytes the call writes, so an input the driver
        # places wrong writes a different number of them and the gate bit moves.
        for first in (2, SPAN, SPAN + 1, 255):
            raw = bytes([first, 0])
            bare = raw.hex()
            # the object the symbolic run makes: a redzone, the input, a redzone, with
            # the redzones pinned to zero
            witness = "vp_input=" + (bytes(RZ) + raw + bytes(RZ)).hex()
            got = list(C._replay_lines(binary, [bare, witness], os.path.join(tmp, "r")))
            if len(got) != 2:
                print(f"FAIL: the driver skipped a line for first={first}: {got}")
                fail += 1
                continue
            (db, fb, *_), (dw, fw, *_) = got
            want = 1 if first > SPAN else 0
            if (db, fb) != (want, want):
                print(f"FAIL: bare line, first={first}: declared/faulted {db}/{fb}, wanted {want}")
                fail += 1
            if (dw, fw) != (db, fb):
                print(f"FAIL: first={first}: the witness replays as {dw}/{fw}, the same "
                      f"input written bare as {db}/{fb}")
                fail += 1
    print(f"object of {SPAN}: " + ("the named witness and the bare line drive the same input"
                                   if not fail else f"{fail} check(s) failed"))
    return fail


def main():
    # an object longer than the input, and one as long as it
    return 1 if check(4) + check(N) else 0


if __name__ == "__main__":
    sys.exit(main())
