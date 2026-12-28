#!/usr/bin/env python3
"""The frame-local table holds each range once. A range the table holds is not added again however far back
its last registration, so a loop over callees does not fill the table with repeats. The cap is a build flag the
engine passes from one place (FRAME_CAP), and the detail names the table and what it holds. Native part needs clang-14. Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
RT = os.path.join(SRC, "runtime")
sys.path[:0] = [os.path.join(SRC, "common"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import engine                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("the engine's side")
src = open(os.path.join(SRC, "common", "engine.py")).read()
rt = open(os.path.join(RT, "vp_undolog.c")).read()
check("FRAME_CAP is one number beside LOG_CAP", getattr(engine, "FRAME_CAP", None) == 16384 and len(re.findall(r"^FRAME_CAP = ", src, re.M)) == 1)
check("the runtime build gets it as a flag", 'f"-DVP_FRAME_CAP={FRAME_CAP}"' in src and src.count("-DVP_FRAME_CAP=") == 1)
check("the runtime takes the flag and keeps a default", re.search(r"#ifndef VP_FRAME_CAP\s*\n#define VP_FRAME_CAP 16384", rt) is not None)
check("the 64-entry window is gone", "VP_FRAME_RECENT" not in rt)
d1 = engine.unsound_detail({"unsound_why": {"frame-local table full": (3, [])}})
check("the detail names the table, its cap and the count", "frame-local table full on 3 path(s)" in d1 and
      "the frame-local table holds 16384 distinct ranges (VP_FRAME_CAP)" in d1, d1)
check("it no longer gives the undo log's explanation for it", "a byte loop" not in d1, d1)
check("it still says no harness change reaches it", "an engine capacity limit, which no harness change reaches" in d1)
d2 = engine.unsound_detail({"unsound_why": {"undo log overflow": (2, [])}})
check("the undo log's detail names its own table and keeps its explanation",
      "the undo log holds 2048 entries (VP_LOG_CAP)" in d2 and "a byte loop over a large tracked object" in d2, d2)
d3 = engine.unsound_detail({"unsound_why": {"tracked-object table full": (1, [])}})
check("a capacity reason with no entry keeps the general text", "than the table holds" in d3, d3)
d4 = engine.unsound_detail({"unsound_why": {"escaping store": (1, [])}})
check("a reason that is no capacity gets no capacity text", "capacity" not in d4, d4)
check("the reason string is unchanged, so its readers are", '"frame-local table full"' in rt and "frame-local table full" in engine.CAPACITY_REASONS)

print("the table, natively")
if not shutil.which("clang-14"):
    print("  SKIPPED: no clang-14")
else:
    d = tempfile.mkdtemp(prefix="vp_test_frame_table_", dir=os.environ.get("TMPDIR"))
    shutil.copy(os.path.join(RT, "vp_undolog.h"), d)
    open(os.path.join(d, "t.c"), "w").write(r'''
#include <stdio.h>
#include <stdlib.h>
#include "vp_undolog.h"
void vp_arm(void); void vp_reset(void); void vp_frame_local(const void *p, size_t n);
const char *vp_unsound_reason(void);
static char mem[1 << 16];
int main(void)
{
    vp_reset(); vp_arm();
    for (int r = 0; r < 50; r++)
        for (int i = 0; i < 100; i++) vp_frame_local(mem + 64 * i, 48);     /* a cycle of 100 ranges, cap 128 */
    printf("cycle %s\n", vp_unsound_reason() ? vp_unsound_reason() : "sound");
    for (int i = 0; i < 100; i++) vp_frame_local(mem + 64 * i, 40);         /* same bases, another size: distinct */
    printf("resized %s\n", vp_unsound_reason() ? vp_unsound_reason() : "sound");
    vp_reset(); vp_arm();
    for (int i = 0; i < 128; i++) vp_frame_local(mem + 64 * i, 48);         /* exactly the cap */
    printf("atcap %s\n", vp_unsound_reason() ? vp_unsound_reason() : "sound");
    for (int i = 0; i < 128; i++) vp_frame_local(mem + 64 * i, 48);         /* all again, table full */
    printf("again %s\n", vp_unsound_reason() ? vp_unsound_reason() : "sound");
    vp_frame_local(mem + 64 * 200, 48);                                      /* one more distinct */
    printf("over %s\n", vp_unsound_reason() ? vp_unsound_reason() : "sound");
    return 0;
}
''')
    b = subprocess.run(["clang-14", "-O0", "-g", "-DVP_FRAME_CAP=128", "-I", d, os.path.join(d, "t.c"),
                        os.path.join(RT, "vp_undolog.c"), "-o", os.path.join(d, "t")], capture_output=True, text=True)
    check("the runtime builds with -DVP_FRAME_CAP=128", b.returncode == 0, b.stderr)
    out = dict(l.split(" ", 1) for l in subprocess.run([os.path.join(d, "t")], capture_output=True, text=True).stdout.splitlines()) \
        if b.returncode == 0 else {}
    check("50 rounds over 100 ranges fit a table of 128 (each repeat is 100 entries back)", out.get("cycle") == "sound", out)
    check("the same base with another size is a distinct range and fills it", out.get("resized") == "frame-local table full", out)
    check("exactly the cap of distinct ranges is sound", out.get("atcap") == "sound", out)
    check("registering them again with the table full stays sound", out.get("again") == "sound", out)
    check("one more distinct range marks the run unsound by the same reason", out.get("over") == "frame-local table full", out)
    b2 = subprocess.run(["clang-14", "-O0", "-g", "-I", d, "-c", os.path.join(RT, "vp_undolog.c"), "-o", os.path.join(d, "u.o")],
                        capture_output=True, text=True)
    check("without the flag the runtime builds at its default", b2.returncode == 0, b2.stderr)
    b3 = subprocess.run(["clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", "-DVP_LOG_CAP=2048",
                         "-DVP_FRAME_CAP=16384", "-I", d, os.path.join(RT, "vp_undolog.c"), "-o", os.path.join(d, "u.bc")],
                        capture_output=True, text=True)
    check("the engine's own build line compiles (bitcode, under KLEE)", b3.returncode == 0, b3.stderr[-600:])
    shutil.rmtree(d, ignore_errors=True)

print("\n" + ("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}"))
sys.exit(1 if fails else 0)
