#!/usr/bin/env python3
"""test_exclusion_reasons.py -- the domain record names the check that excluded each input, and flags a thin domain.

A harness with two assumes, one naming a domain rule and one naming none, is enumerated; each
excluded input is attributed to the assume that was false on it first. Ends with ALL TESTS PASSED."""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
VP = os.path.dirname(HERE)
sys.path[:0] = [VP, os.path.join(VP, "common"), os.path.join(VP, "contract_synthesis")]
import targetspec, engine                                     # noqa: E402
import contract as C                                          # noqa: E402

fails = 0


def check(what, ok, detail=""):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what + (f"   {detail}" if detail and not ok else ""))
    fails += not ok


N = 1
VUL = "int peek(const unsigned char *a_in) { return a_in[0]; }\n"
HARNESS = r"""#include "vp_harness.h"
int peek(const unsigned char *a_in);
static unsigned char h[VP_N + 8];
void vp_harness_setup(void)
{
	klee_make_symbolic(h, sizeof h, "in");
	vp_bound_set(h, h + VP_N);
	klee_assume(h[0] <= 9); /* vp_domain_rule: count bound */
	klee_assume(h[0] != 3);
}
int vp_harness_call(void) { return peek(h); }
"""


def write(path, text):
    with open(path, "w") as fh:
        fh.write(text)
    return path


tmp = tempfile.mkdtemp(prefix="vp_exclwhy_")
tdir = os.path.join(tmp, "peek")
os.makedirs(tdir)
write(os.path.join(tdir, "vul.c"), VUL)
spec = {"name": "peek", "function": "peek", "ret": "int",
        "params": [["const unsigned char *", "a_in"]], "sink_arg": 0, "dir": "peek",
        "headers": [], "vulnerable": "vul.c", "runtime": "object-gated",
        "replay_call": "{ vp_obs = peek_vul(VPBUF); }"}
target = targetspec._from_dict(spec, tmp)
harness = write(os.path.join(tdir, "harness.c"), HARNESS)
work = os.path.join(tmp, "admit")
admit = C._build_admit(target, harness, N, work)
adm = C.admission(admit, N, work, bytes(N))
check("the enumeration admits 9 of 256 inputs", adm["inputs"] == 9 and adm["excluded"] == 247, str(adm)[:300])
why = C.exclusion_reasons(target, harness, N, adm, os.path.join(tmp, "why"))
by = {e["rule"]: e for e in why}
check("246 excluded by the count bound", by.get("count bound", {}).get("excluded") == 246, why)
check("one excluded by an assume that names no rule", by.get(C.NO_RULE, {}).get("excluded") == 1, why)
check("each reason names its harness line", all(e.get("line") for e in why), why)
check("the reasons account for every excluded input", sum(e["excluded"] for e in why) == adm["excluded"], why)
check("no reasons when nothing is excluded",
      C.exclusion_reasons(target, harness, N, {"excluded": 0, "excluded_file": ""}, tmp) == [])
print("ALL TESTS PASSED" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
