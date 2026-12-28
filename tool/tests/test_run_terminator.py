#!/usr/bin/env python3
"""The recorder keeps a terminator, C4 names the engine error on the PoC path, and a predicate bound keeps the PoC's
class.

  (A) The recorder writes, for a pointer argument, the bytes a call changed. A terminator the callee writes onto a
      byte the snapshot already held as zero changes nothing, and under KLEE that byte is the engine's fill. The
      recorded run extends to that zero byte.
  (D) Where the native run reproduces the crash and no symbolic path violates the bound, C4 names the engine error
      that ended a path (kind, site, F's frame, the object), the PoC input's own path where its record is found.
  (E) A predicate leaf's bound {0,1} would exclude a PoC run's return such as strcasecmp's 0x66; the PoC's value
      stands for the nonzero class.
clang-14 for the native part of (A) (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture, materialize, synthesize                              # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + ("" if ok else f"   {str(detail)[:600]}"))
    if not ok:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_run_terminator_", dir=os.environ.get("TMPDIR"))

# ---------------------------------------------------------------- (A) the recorder keeps the terminator
print("[A: a changed run extends to the zero byte that follows it]")
if shutil.which("clang-14"):
    probe = (r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
int __asan_address_is_poisoned(void const volatile *p) { (void)p; return 0; }
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
static unsigned char zbuf[32];              /* fresh: all zero, as the PoC run's allocator left it */
static unsigned char fbuf[32];              /* filled: nothing zero after the string */
static unsigned char tbuf[8];               /* the string reaches the span's end */
static unsigned char ebuf[32];              /* the callee writes its own terminator over a nonzero byte */
void wr(unsigned char *p, const char *s) { while (*s) *p++ = (unsigned char)*s++; }
int main(void) {
    unsigned i;
    for (i = 0; i < 32; i++) fbuf[i] = 0x41;
    for (i = 0; i < 32; i++) ebuf[i] = 0x41;
    vpc_base[0] = (unsigned long)zbuf; vpc_size[0] = 32; vpc_nreg = 1;
    vpc_rr_on = 1;
    vpc_rr_pre(0, zbuf, 32); vpc_rr_snap(); wr(zbuf, "abc"); vpc_rr(0, 7, 0, 0); vpc_rr_post(0, 0, zbuf, 32);
    vpc_rr_pre(0, fbuf, 32); vpc_rr_snap(); wr(fbuf, "abc"); vpc_rr(0, 8, 0, 0); vpc_rr_post(0, 0, fbuf, 32);
    vpc_rr_pre(0, tbuf, 3);  vpc_rr_snap(); wr(tbuf, "abc"); vpc_rr(0, 9, 0, 0); vpc_rr_post(0, 0, tbuf, 3);
    vpc_rr_pre(0, ebuf, 32); vpc_rr_snap(); wr(ebuf, "ab"); ebuf[2] = 0; vpc_rr(0, 10, 0, 0); vpc_rr_post(0, 0, ebuf, 32);
    return 0;
}
""")
    open(f"{d}/p.c", "w").write(probe.replace("%%", "%"))
    b = subprocess.run(["clang-14", "-O0", "-Wno-everything", f"{d}/p.c", "-o", f"{d}/p"], capture_output=True, text=True)
    check("the probe builds", b.returncode == 0, b.stderr[-600:])
    pr = subprocess.run([f"{d}/p"], capture_output=True, text=True) if b.returncode == 0 else None
    lines = [ln for ln in (pr.stderr if pr else "").split("\n") if ln.startswith("VPR W")]
    recs = (capture.parse_calls("\n".join(ln for ln in (pr.stderr if pr else "").split("\n") if ln.startswith("VPR")),
                                {"wr": 0}).get("wr") or [])
    runs = {r["seq"]: [(w["arg"], w["off"], w["hex"]) for w in r["writes"]] for r in recs}
    check("a string written into fresh (zero) memory is recorded with its terminator: 61626300",
          runs.get(0) == [(0, 0, "61626300")], (runs, lines))
    check("a string followed by a nonzero unchanged byte is recorded as changed: 616263",
          runs.get(1) == [(0, 0, "616263")], runs)
    check("a run that reaches the span's end is not extended past it", runs.get(2) == [(0, 0, "616263")], runs)
    check("a terminator the callee wrote over a nonzero byte is a changed byte, as before: 616200",
          runs.get(3) == [(0, 0, "616200")], runs)

    class Carve: pass
    cv = Carve(); cv.target_region = 0; cv.regions = {0: {"base_addr": "4096", "size": 64}}
    cv.d = {"calls": {"records": {"wr": [{"seq": 0, "line": 7, "ret": "0000000000000000",
                                           "writes": [{"arg": 0, "off": 0, "hex": "61626300"}]}]}}}
    defs, regs, _names = materialize.replay_runtime(cv)
    text = "\n".join(defs)
    check("the replay writes the four bytes, the terminator among them",
          "vp_rr_fits(p, 0, 4)" in text and "0x61, 0x62, 0x63, 0x00" in text, text[-400:])
else:
    print("  SKIPPED (no clang-14): the native recorder part")

# ---------------------------------------------------------------- (E) the predicate bound and the PoC's class
print("\n[E: a predicate bound admits the PoC run's nonzero value]")
b_ = {"callee": "strcasecmp", "width": 4, "max": 1, "rule": "predicate", "poc": 0x66}
line = materialize.predicate_assume(b_)
check("the PoC's nonzero return represents the nonzero class",
      "klee_assume(vp_rv == 0ULL || vp_rv == 102ULL)" in line and "vp_domain_rule: strcasecmp predicate" in line, line)
check("a PoC value inside {0,1} keeps the bound as it was",
      "klee_assume(vp_rv <= 1ULL)" in materialize.predicate_assume(dict(b_, poc=1))
      and "klee_assume(vp_rv <= 1ULL)" in materialize.predicate_assume(dict(b_, poc=0)))
check("no recorded return keeps the bound as it was",
      "klee_assume(vp_rv <= 1ULL)" in materialize.predicate_assume(dict(b_, poc=None)))


class Cv: pass


cv2 = Cv()
cv2.d = {"calls": {"records": {"strcasecmp": [{"seq": 0, "line": 900, "ret": "01000000"},
                                              {"seq": 3, "line": 934, "ret": "66000000"}],
                               "strlen": [{"seq": 0, "line": 950, "ret": "0500000000000000"}]}}}
rb = materialize.predicate_poc([{"callee": "strcasecmp", "width": 4, "max": 1, "rule": "predicate"},
                                {"callee": "strlen", "width": 8, "rule": "extent", "kind": "str"},
                                {"callee": "nothing", "width": 4, "max": 1, "rule": "predicate"}],
                               cv2, {"strcasecmp": 3})
check("predicate_poc takes the occurrence the plan's input takes (seq 3: 0x66), leaves other rules alone",
      rb[0].get("poc") == 0x66 and "poc" not in rb[1] and rb[2].get("poc") is None, rb)
check("without a seq the first recorded occurrence is taken",
      materialize.predicate_poc([{"callee": "strcasecmp", "width": 4, "max": 1, "rule": "predicate"}], cv2, {})[0]["poc"] == 1)

# ---------------------------------------------------------------- (D) C4 names the engine error on the PoC path
print("\n[D: C4 names the engine error that ended the PoC path]")
ko = os.path.join(d, "kleeout"); os.makedirs(ko)
open(os.path.join(ko, "test000001.ptr.err"), "w").write(
    "Error: memory error: out of bound pointer\nFile: /opt/vp/targets/arvo64315/shim.h\nLine: 154\n"
    "assembly.ll line: 9794\nState: 1\nStack: \n"
    "\t#000009794 in shim_strlen(22969016455178) at /opt/vp/targets/arvo64315/shim.h:154\n"
    "\t#100000320 in read_config_vul(22969016455168, 2) at src-vul/net-snmp/snmplib/read_config.c:851\n"
    "\t#200000200 in vp_harness_call() at targets/arvo64315/harness.c:548\n"
    "\t#300000978 in main() at work/wrapper_spec.c:234\n"
    "Info: \n\taddress: 22969016459530\n\tnext: object at 22969016455168 of size 4352\n")
c = {"function": "read_config",
     "poc": {"input": "66000000", "bytes": [0x66, 0, 0, 0], "in_domain": True, "declared": True, "faulted": True,
             "fault_line": 951, "at_obj": True, "searched": None, "off_object": None, "excluded_by_assume": False,
             "excluded_unvalued": False, "checks_in_function": 3},
     "domain": {"input_bytes": 4},
     "violation": {"present": True, "paths": 0}, "bound_validation": {"checked": True, "replayed": 1, "fires_on": 1,
                                                                       "missed": 0, "spurious": 0},
     "coverage": {"reached": 3}, "observation": {"bytes": [1, 2]}}
notes = {"unsound": False, "kleeout": ko}
msg = synthesize.poc_path_error(c, notes)
check("the message names the kind, the site, F's frame and the object",
      msg is not None and "out of bound pointer" in msg and "shim.h:154 in shim_strlen" in msg
      and "reached from read_config at line 851" in msg and "10 byte(s) past the end of a 4352-byte object" in msg
      and "test000001" in msg, msg)
check("without the input's ktest the path is 'a path', not the PoC's", msg is not None and "a path under KLEE" in msg, msg)
check("no output directory: no message, the bare text stands", synthesize.poc_path_error(c, {"unsound": False}) is None)
facts = {"queries": 12, "exploration_completed": True, "undefined": [], "reasons": [], "finished_paths": 0}
sig, det = synthesize.diagnose(c, facts, [], notes)
check("diagnose returns POC_NOT_REPRODUCED with the named error", sig == "POC_NOT_REPRODUCED"
      and "shim.h:154 in shim_strlen" in det, (sig, det))
sig2, det2 = synthesize.diagnose(c, facts, [], {"unsound": False, "kleeout": os.path.join(d, "none")})
check("and the bare text where the output is gone", sig2 == "POC_NOT_REPRODUCED" and det2.endswith("excludes the crash"),
      (sig2, det2))

shutil.rmtree(d, ignore_errors=True)
print("\nFAILED: %s" % fails if fails else "\nALL TESTS PASSED")
sys.exit(1 if fails else 0)
