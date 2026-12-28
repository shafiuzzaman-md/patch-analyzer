#!/usr/bin/env python3
"""In the differential run a replayed call's argument mismatch on a callee the admitted plan holds as
influences=none marks the path apart (vp_rr_inert, vp_mismatch_inert) and the path is classified; a mismatch on any
other callee leaves the path unexplored (sc_dump_hex). Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
import engine                                                           # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


H = '''/* harness.c
 * VP_STUB_PLAN
 * reader: influences=vulnerability; preserves=real; constraint=definition
 * logger: influences=none; preserves=bypass; constraint=recorded
 * sizer: influences=control; preserves=recorded
 */
const char vp_rr_names[] = "reader,logger,sizer";
__attribute__((weak)) void vp_rr_mismatch(void);   /* the runtime's (vp_probes.c), where linked */
unsigned vp_rr_seq[3];
void vp_rr_arg(int c, int k, unsigned long long v, int n)
{
    unsigned long long vp_r = 0;
    switch (c) {
    case 1: vp_r = 0; break;
    case 2: vp_r = 7; break;
    default: return;
    }
    if (v == vp_r) return;
    if (vp_rr_mismatch) vp_rr_mismatch();
}
'''
print("[1. the inert callees of a plan]")
check("the influences=none entry, by its replay index", engine.inert_callees(H) == [1], engine.inert_callees(H))
check("no names line, no callee", engine.inert_callees(H.replace("vp_rr_names", "vp_other")) == [])
check("a one-line VP_STUB_PLAN entry is read too",
      engine.inert_callees(H.replace(" * sizer: influences=control", "/* VP_STUB_PLAN: sizer: influences=none")) == [1, 2])

print("[2. the text the differential run compiles]")
T = engine.inert_mismatch_text(H)
check("the inert branch stands before the mismatch mark",
      "if (c == 1) { if (vp_rr_inert) vp_rr_inert(); return; }\n" + engine.RR_MISMATCH_LINE in T, T)
check("vp_rr_inert is declared weak", "__attribute__((weak)) void vp_rr_inert(void);\nvoid vp_rr_arg(" in T)
check("the mismatch mark is kept", T.count(engine.RR_MISMATCH_LINE) == 1)
H0 = H.replace("influences=none", "influences=control")
check("no inert callee: the text is unchanged", engine.inert_mismatch_text(H0) == H0)
check("a harness without the tool's check line is unchanged",
      engine.inert_mismatch_text(H.replace(engine.RR_MISMATCH_LINE, "    vp_rr_mismatch();")) == H.replace(engine.RR_MISMATCH_LINE, "    vp_rr_mismatch();"))
check("the allowed runtime symbols hold vp_rr_inert", "vp_rr_inert" in open(os.path.join(SRC, "common", "engine.py")).read().split("def changed_region_bytes")[0])

print("[3. the engine's reading of a path]")
n = {}
engine.inert_mismatched([("vp_mismatch_inert", b"\x01"), ("vp_input", b"\x00")], n, "test000003")
check("an inert mismatch is counted and named", n.get("inert_mismatch") == 1 and n.get("inert_ktests") == ["test000003"], n)
check("it is not a replay mismatch: the path is classified",
      engine.replay_mismatched([("vp_mismatch_inert", b"\x01")], n, "test000003") is False and "replay_mismatch" not in n, n)
check("a mismatch on another callee leaves the path unexplored as before",
      engine.replay_mismatched([("vp_mismatch_inert", b"\x01"), ("vp_mismatch", b"\x01")], n, "test000004") is True
      and n.get("replay_mismatch") == 1 and n["unattributed_kinds"].get("rrmismatch") == 1, n)
m = {}
engine.inert_mismatched([("vp_input", b"\x00")], m, "t")
check("a path without the mark counts nothing", m == {}, m)

print("[4. the report, the runtime and the build's switch]")
run = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
check("the differential run prints the count", "inert_mismatch={notes['inert_mismatch']}" in run)
rt = open(os.path.join(SRC, "runtime", "vp_probes.c")).read()
check("the runtime marks the path once with vp_mismatch_inert",
      'klee_make_symbolic(&vp_mismatch_inert, 1, "vp_mismatch_inert");' in rt and "void vp_rr_inert(void)" in rt)
eg = open(os.path.join(SRC, "common", "engine.py")).read()
check("only the differential build asks for it", 'INERT_MISMATCH = mode == "diff"' in eg
      and "INERT_MISMATCH = False" in eg and engine.INERT_MISMATCH is False)

print("[6. only the cell that would end undecided]")
check("the switch is on for every differential build",
      engine.INERT_ALLOWED is True and 'INERT_MISMATCH = mode == "diff" and INERT_ALLOWED' in eg)
check("a harness with no influences=none callee is compiled as it is",
      engine.inert_mismatch_text("void vp_rr_arg(int c) {}\n") == "void vp_rr_arg(int c) {}\n")
i = run.find("if (not engine.INERT_ALLOWED")
blk = run[i:run.find("ENV_NULL = list(facts.get(\"env_null\")", i)]
check("the retry stands after the first exploration and before the candidate-side trigger",
      0 < i < run.find("if isinstance(v, C.Feedback) and v.signal in own_edit.TRIGGERS"), i)
check("the retry stays off where the switch is on from the start", "if (not engine.INERT_ALLOWED" in blk)
check("it runs only on REPLAY_ARG_MISMATCH with no verdict, not after a native enumeration",
      "not ENUM and isinstance(v, C.Feedback) and v.signal == own_edit.REPLAY_ARG_MISMATCH" in blk, blk[:300])
check("and only where the harness has an inert callee to mark",
      "engine.inert_mismatch_text(read_text(HARNESS_DIFF)) != read_text(HARNESS_DIFF)" in blk)
check("the product is built again with the switch on and explored once", "engine.INERT_ALLOWED = True" in blk
      and "engine.build_diff(target, HARNESS_DIFF" in blk and blk.count("explore(MAX_TIME)") == 1)
check("the switch goes off again whatever happens", "finally:\n        engine.INERT_ALLOWED = False" in blk)
check("a build failure keeps the first run", "the first run stands" in blk)
# the two arms on the engine's switch: the same harness, compiled as it is or marked
_seen = {}
_rt, _wt, _sh = engine.read_text, engine.write_text, engine.sh
import tempfile as _tf
_w = _tf.mkdtemp(prefix="vp_inert_mismatch_")
open(f"{_w}/h.c", "w").write(H)
engine.sh = lambda *a, **k: _seen.setdefault("src", [x for x in a if str(x).endswith(".c")][-1]) and (_ for _ in ()).throw(RuntimeError("stop"))
class _T: cflags = ()
for arm, on in (("deciding", False), ("undecided", True)):
    _seen.clear(); engine.INERT_MISMATCH = on
    try:
        engine.instrument_harness(_T(), _w, f"{_w}/h.c")
    except RuntimeError:
        pass
    src = _seen.get("src", "")
    marked = os.path.exists(src) and "vp_rr_inert" in open(src).read()
    check(f"{arm} cell: the harness is compiled {'marked' if on else 'as it is'}", marked is on, src)
engine.sh, engine.INERT_MISMATCH = _sh, False
shutil.rmtree(_w, ignore_errors=True)

print("[5. natively: which mark a mismatch takes]")
if shutil.which("clang-14"):
    tmp = tempfile.mkdtemp(prefix="vp_inert_mismatch_")
    drv = T + '''
#include <stdio.h>
static int mm, inert;
void vp_rr_mismatch(void) { mm++; }
void vp_rr_inert(void) { inert++; }
int main(void)
{
    vp_rr_arg(1, 0, 5, 8); printf("%d %d\\n", mm, inert);     /* the inert callee, another argument */
    vp_rr_arg(2, 0, 5, 8); printf("%d %d\\n", mm, inert);     /* a callee with influence, another argument */
    vp_rr_arg(1, 0, 0, 8); printf("%d %d\\n", mm, inert);     /* the recorded argument */
    return 0;
}
'''
    open(f"{tmp}/t.c", "w").write(drv)
    r = subprocess.run(["clang-14", "-O0", "-w", f"{tmp}/t.c", "-o", f"{tmp}/t"], capture_output=True, text=True)
    check("the marked text builds", r.returncode == 0, r.stderr[-400:])
    if r.returncode == 0:
        out = subprocess.run([f"{tmp}/t"], capture_output=True, text=True).stdout.split("\n")[:3]
        check("inert callee: the inert mark; other callee: the mismatch mark; recorded argument: neither",
              out == ["0 1", "1 1", "1 1"], out)
    shutil.rmtree(tmp, ignore_errors=True)
else:
    print("  skipped: no clang-14")

print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
