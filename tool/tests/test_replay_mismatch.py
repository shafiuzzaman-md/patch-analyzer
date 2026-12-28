"""test_replay_mismatch.py -- a replayed result answers only the call it was recorded for.
  (a) capture parses each call's arguments (VPR A) into its record
  (b) a replayed callee's stub passes each integer argument to vp_rr_arg before it takes the result
  (c) the stubs module carries a weak no-op vp_rr_arg, so a harness without recorded arguments still links
  (d) the harness's vp_rr_arg notes a call whose argument differs from the recorded one, and not one that matches
  (e) the agent's run_harness reads the native replay's mismatch file into a line naming the call
  (f) the recorder's helper is declared where F's wrapped calls use it, and the indirect-call stubs carry the default"""
import os, re, shutil, subprocess, sys, tempfile
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "agent"),
                os.path.join(SRC, "differential_analysis")]
import capture, stubs, materialize                                    # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
    if not cond:
        FAILS.append(name)


recs = capture.parse_calls("VPR RET 0 0 689 8004000080610000\nVPR A 0 0 0 0000000000000000\nVPR A 0 0 1 2003000000000000\n",
                           {"hz_xrealloc": 0})
r = recs["hz_xrealloc"][0]
check("(a) the call's arguments are in its record", r.get("args") == {"0": "0000000000000000", "1": "2003000000000000"}, r)

body = stubs._replay_body("i8*", [("i8*", ""), ("i64", ""), ("i32", "")], 0)
check("(b) a 64-bit argument is passed as it is", "call void @vp_rr_arg(i32 0, i32 1, i64 %a1, i32 8)" in body, body)
check("(b) a narrower one zero-extended", "%vpz2 = zext i32 %a2 to i64" in body
      and "call void @vp_rr_arg(i32 0, i32 2, i64 %vpz2, i32 4)" in body, body)
check("(b) a pointer argument is not compared", "i32 0, i32 0, i64" not in body, body)
check("(b) the check comes before the result is taken", body.find("@vp_rr_arg(") < body.find("@vp_rr_ret("), body)
check("(c) the weak default is added where the stubs call it",
      stubs.with_rr_arg("", body).startswith("define weak void @vp_rr_arg("))
check("(c) and not where nothing calls it", stubs.with_rr_arg("", "ret void") == "")

rec = {"hz_xrealloc": [{"seq": 0, "ret": "8004000080610000", "args": {"1": "2003000000000000"}}]}
code = materialize.rr_arg_check(rec, ["hz_xrealloc"])
check("(d) the check holds the recorded argument (800)", any("case 1: vp_r = 0x320ULL; vp_rn = 8;" in l for l in code), code)
cc = shutil.which("clang") or shutil.which("cc") or shutil.which("gcc")
if cc:
    d = tempfile.mkdtemp()
    c = os.path.join(d, "t.c")
    open(c, "w").write("#include <stdio.h>\nstatic unsigned vp_rr_seq[1];\n" + "\n".join(code) + """
int main(void) {
    vp_rr_arg(0, 1, 800ULL, 8);            /* the PoC's call: 800 bytes */
    printf("%u\\n", vp_rr_mm_n);
    vp_rr_arg(0, 1, 137438954272ULL, 8);   /* another input's call: ~137 GB */
    printf("%u %llu %llu %llu\\n", vp_rr_mm_n, vp_rr_mm[0][2], vp_rr_mm[0][3], vp_rr_mm[0][4]);
    vp_rr_seq[0] = 1;
    vp_rr_arg(0, 1, 5ULL, 8);              /* a call past the recording: no recorded argument to compare */
    printf("%u\\n", vp_rr_mm_n);
    return 0;
}
""")
    subprocess.run([cc, c, "-o", os.path.join(d, "t")], check=True)
    out = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True, check=True).stdout.split("\n")
    check("(d) the matching call is not noted", out[0] == "0", out)
    check("(d) the mismatched call is noted with its seq, its argument and the recorded one",
          out[1] == "1 0 137438954272 800", out)
    check("(d) a call past the recording is not compared", out[2] == "1", out)
    shutil.rmtree(d, ignore_errors=True)
else:
    check("(d) a C compiler is available", False)

import phase1_tools                                                   # noqa: E402
d = tempfile.mkdtemp()
p = os.path.join(d, "mm.txt")
open(p, "w").write("2 0 1 0 137438954272 800\n")
got = phase1_tools.mismatches(p, 'const char vp_rr_names[] = "hz_xrealloc";\n')
check("(e) the mismatch is named on its input", 2 in got and "call 0 of hz_xrealloc got argument 1 = 137438954272"
      in got[2][0] and "recorded result was for 800" in got[2][0], got)
check("(e) no file, no mismatch", phase1_tools.mismatches(os.path.join(d, "none"), "") == {})
check("(f) the recorder's header line declares vpc_rr_arg", "static void vpc_rr_arg(int, int, const void *, unsigned long);"
      in capture.RR_DECL)
import inspect
check("(f) the indirect-call module adds the default where its stub bodies call vp_rr_arg",
      'if "@vp_rr_arg(" in out + "\\n".join(defs)' in inspect.getsource(stubs))
print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED")
sys.exit(1 if FAILS else 0)
