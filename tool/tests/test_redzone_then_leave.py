#!/usr/bin/env python3
"""A violation of M inside the redzone that the path follows with an access past the allocation is
reported at the statement where M failed first, not where the path ended.

The gate records the failure (vp_mfail) and lets the path go on; a later access that leaves the
allocation ends the path in a .vpm.err. klee_feedback.violations files such a path at the first failure.

The toy: F's loop advances i by 5 over an 8-byte heap buffer (redzone 8) while i < 16. Line 9 reads
s->buf[i]; once i >= 8 line 10 reads s->buf[i + 16], past the allocation. Every violating input fails M
first at line 9 inside the redzone and ends at line 10. Each must be reported at line 9, the reported
access. A path whose error carries no vp_mfail is still filed at its error.

Needs the image (clang-14, KLEE). Ends with ALL TESTS PASSED.
"""
import os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_rzleave_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC,
                os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

VUL = """#include "shim.h"
long helper(long x);
int F(struct S *s)
{
    long i = s->len;
    int r = (int)helper(i);
    while (i < 16) {
        /* the index advances past the 8-byte buffer */
        r += s->buf[i];
        if (i >= 8) r += s->buf[i + 16];
        i += 5;
    }
    return r;
}
"""
assert VUL.splitlines()[gtoy.LINE - 1].strip() == "r += s->buf[i];"
PATCHED = VUL.replace("while (i < 16)", "while (i < 8)")
td, T = gtoy.make(TMP, extra_files={"vul.c": VUL, "patched.c": PATCHED, "noop.c": VUL})
os.environ.update(VP_TARGETS=td, VP_TARGET="gtoy", VP_SINK_OBJECT="1", VP_RZ="8", VP_CANDIDATES="patched")
os.environ.pop("VP_KLEE_FEEDBACK", None)
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14") or not L.klee() or not os.path.exists(L.klee()):
    print("SKIPPED: no clang-14 or KLEE"); sys.exit(0)

import targetspec, materialize, facts, ktest                            # noqa: E402
import klee_feedback as kf                                              # noqa: E402

t = targetspec.TARGETS["gtoy"]
carve = materialize.Carve.load(T)
t.poc[1] = bytes([6])
t.leaves = {"parts": gtoy.PLAN["parts"]}
synth = os.path.join(TMP, "synth")
os.makedirs(os.path.join(synth, "agent"))
H = os.path.join(synth, "agent", "harness_agent.c")
open(H, "w").write(gtoy.with_ext(gtoy.draft(carve)))
F = facts.build_facts(t, synth, harness=H, n=1, census=False)

d = kf.draft_run(t, H, 1, os.path.join(synth, "agent", "tools", "klee_1"), 120, F)
out = d["kleeout"]
check("the run: completed and exhaustive", d["run"]["exhaustive"], d["run"])
errs = sorted(f for f in os.listdir(out) if f.endswith(".vpm.err"))
mfail_errs = [f for f in errs if 0 in ktest.m_failed(ktest.read(os.path.join(out, f.split(".")[0] + ".ktest")))]
check("the toy reproduces the case: paths that failed M in the redzone (vp_mfail) and ended in a .vpm.err",
      errs and mfail_errs == errs, (errs, mfail_errs))
v = d["violations"]
check("violations reported", d["violations_total"] >= len(errs) >= 1, (d["violations_total"], len(errs)))
check("none is filed at line 10, where the paths ended", not any(x.get("line") == 10 for x in v), v)
check("every one is at the reported access, line 9, inside the redzone",
      v and all(x["kind"] == "redzone" and x["line"] == 9 and x["at_reported_access"] for x in v), v)
check("the PoC's input (06) among them, its message naming where the path ended",
      any(x["input"] == "06" and "left the allocation at vul.c:10" in x["message"] for x in v), v)
txt = kf.render(d, F)
check("render: the violations at the reported access", "0 at the reported access" not in txt
      and "at the reported access (F line 9)" in txt, txt)

# a .vpm.err whose path carries no vp_mfail stays filed at its error (the rule changes only redzone-first paths)
ko = os.path.join(TMP, "plain")
os.makedirs(ko)
first = os.path.join(out, errs[0])
shutil.copy(first, os.path.join(ko, "test000001.vpm.err"))
objs = [(nm, b) for nm, b in ktest.read(first.replace(".vpm.err", ".ktest")) if nm != "vp_mfail"]


def write_ktest(path, objs):
    import struct
    blob = b"KTEST" + struct.pack(">IIII", 3, 0, 0, 0) + struct.pack(">I", len(objs))
    for nm, b in objs:
        blob += struct.pack(">I", len(nm)) + nm.encode() + struct.pack(">I", len(b)) + b
    open(path, "wb").write(blob)


write_ktest(os.path.join(ko, "test000001.ktest"), objs)
check("the hand-written ktest reads back", ktest.read(os.path.join(ko, "test000001.ktest")) == objs)
for f in ("stderr.txt", "info", "messages.txt"):
    if os.path.exists(os.path.join(out, f)):
        shutil.copy(os.path.join(out, f), ko)
pv, _e, _n = kf.violations(ko, F)
check("without vp_mfail the error's own site (line 10, vpm) is kept",
      len(pv) == 1 and pv[0]["kind"] == "vpm" and pv[0]["line"] == 10 and pv[0]["at_reported_access"] is False, pv)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
