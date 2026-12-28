"""test_mismatch_table_native.py -- the harness's mismatch table is native-only, so a replay mismatch is not "unsound".

rr_arg_check emits two plain globals, vp_rr_mm_n and vp_rr_mm, that no vp_track registers. Under KLEE
a store to them would classify as VP__OUTSIDE in the undo log and the run would be refused
with "store outside the registered pre-state", on exactly the paths where a replayed callee's integer argument
disagrees with the recording. The agent cannot fix that, since the objects are tool-emitted inside the block C3 locks.

Nothing reads the table under KLEE; its readers are the native replay's report.
So the stores are guarded to the native build. These pin both halves: the KLEE build must not store to
the table, and must still call vp_rr_mismatch so the path is marked; and the native
build must behave exactly as test_replay_mismatch.py requires.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import materialize                                                          # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


# the fixture of tests/test_replay_mismatch.py, so the two agree on what is emitted
REC = {"hz_xrealloc": [{"seq": 0, "ret": "8004000080610000", "args": {"1": "2003000000000000"}}]}
code = materialize.rr_arg_check(REC, ["hz_xrealloc"])
text = "\n".join(code)

print("\n[1.] the emitted text guards the table and not the marking")

check("the table stores are emitted at all", "vp_rr_mm[vp_rr_mm_n][0]" in text, text[:200])
check("they sit under #ifndef VP_UNDER_KLEE",
      "#ifndef VP_UNDER_KLEE" in text
      and text.index("#ifndef VP_UNDER_KLEE") < text.index("vp_rr_mm[vp_rr_mm_n][0]"), text)
check("the counter bump is inside the guard too",
      text.index("#ifndef VP_UNDER_KLEE") < text.index("vp_rr_mm_n++") < text.index("#endif"), text)
check("the guard closes before the marking call",
      text.index("#endif") < text.index("vp_rr_mismatch)"), text)
check("vp_rr_mismatch is NOT inside the guard: the KLEE side must still mark the path",
      not re.search(r"#ifndef VP_UNDER_KLEE(?:(?!#endif).)*vp_rr_mismatch\)", text, re.S), text)
check("the recorded argument is still compiled in (the check itself is untouched)",
      any("case 1: vp_r = 0x320ULL; vp_rn = 8;" in l for l in code), code)

print("\n[2.] compiled under KLEE: no store to the table, the marking still there")

CC = shutil.which("clang-14") or shutil.which("clang") or shutil.which("cc") or shutil.which("gcc")
check("a C compiler is available", CC is not None, CC)
d = tempfile.mkdtemp(prefix="vp_mismatch_table_native_")
src = os.path.join(d, "t.c")
open(src, "w").write("static unsigned vp_rr_seq[1];\n" + text + "\n")

ir = {}
if CC and "clang" in os.path.basename(CC):
    for tag, extra in (("native", []), ("klee", ["-DVP_UNDER_KLEE"])):
        p = os.path.join(d, tag + ".ll")
        r = subprocess.run([CC, "-O0", "-g0", "-S", "-emit-llvm", src, "-o", p] + extra,
                           capture_output=True, text=True)
        check("the %s build compiles" % tag, r.returncode == 0, r.stderr[:300])
        if r.returncode == 0:
            ir[tag] = open(p).read()

    if "native" in ir and "klee" in ir:
        # The globals stay DECLARED in both builds; a zero-initialised declaration cannot escape
        # anything. What the undo log sees is stores, so the property is that vp_rr_arg's own body
        # touches the table natively and not under KLEE.
        def body_of(ll):
            m = re.search(r"^define[^\n]*@vp_rr_arg\(.*?^\}", ll, re.M | re.S)
            return m.group(0) if m else ""

        nb, kb = body_of(ir["native"]), body_of(ir["klee"])
        check("vp_rr_arg is defined in both builds", bool(nb) and bool(kb), (len(nb), len(kb)))
        check("the native body touches the table", "vp_rr_mm" in nb,
              [l.strip() for l in nb.splitlines() if "vp_rr_mm" in l][:3])
        check("the KLEE body does NOT touch the table, so no store to it can escape",
              "vp_rr_mm" not in kb, [l.strip() for l in kb.splitlines() if "vp_rr_mm" in l][:4])
        check("and the KLEE body contains no store to either global",
              not re.search(r"store[^\n]*@vp_rr_mm", kb), 
              [l.strip() for l in kb.splitlines() if "store" in l and "vp_rr_mm" in l][:4])
        check("the declarations themselves may remain, and do", 
              re.search(r"^@vp_rr_mm\b[^\n]*global", ir["klee"], re.M) is not None)
        for tag in ("native", "klee"):
            check("the %s build still calls vp_rr_mismatch" % tag,
                  re.search(r"call[^\n]*@vp_rr_mismatch\b", ir[tag]) is not None,
                  [l.strip() for l in ir[tag].splitlines() if "vp_rr_mismatch" in l][:3])
        check("the KLEE build still compares the argument, so the check is not weakened",
          "576460752303423488" in ir["klee"] or "0x320" in ir["klee"] or "800" in ir["klee"]
          or re.search(r"icmp", ir["klee"]) is not None, ir["klee"][:200])
else:
    check("clang is available for the IR check", False, CC)

print("\n[3.] the native build behaves exactly as test_replay_mismatch.py requires")

if CC:
    c2 = os.path.join(d, "n.c")
    open(c2, "w").write("#include <stdio.h>\nstatic unsigned vp_rr_seq[1];\n" + text + """
int main(void) {
    vp_rr_arg(0, 1, 800ULL, 8);
    printf("%u\\n", vp_rr_mm_n);
    vp_rr_arg(0, 1, 137438954272ULL, 8);
    printf("%u %llu %llu %llu\\n", vp_rr_mm_n, vp_rr_mm[0][2], vp_rr_mm[0][3], vp_rr_mm[0][4]);
    vp_rr_seq[0] = 1;
    vp_rr_arg(0, 1, 5ULL, 8);
    printf("%u\\n", vp_rr_mm_n);
    return 0;
}
""")
    r = subprocess.run([CC, c2, "-o", os.path.join(d, "n")], capture_output=True, text=True)
    check("the native driver builds", r.returncode == 0, r.stderr[:300])
    if r.returncode == 0:
        out = subprocess.run([os.path.join(d, "n")], capture_output=True, text=True).stdout.split("\n")
        check("the matching call is still not noted", out[0] == "0", out)
        check("the mismatched call is still noted with seq, argument and recorded value",
              out[1] == "1 0 137438954272 800", out)
        check("a call past the recording is still not compared", out[2] == "1", out)

    # and the KLEE build must still LINK with the table absent: nothing may reference it
    c3 = os.path.join(d, "k.c")
    open(c3, "w").write("static unsigned vp_rr_seq[1];\n" + text + """
void vp_rr_mismatch(void) { }
int main(void) { vp_rr_arg(0, 1, 137438954272ULL, 8); return 0; }
""")
    r = subprocess.run([CC, "-DVP_UNDER_KLEE", c3, "-o", os.path.join(d, "k")],
                       capture_output=True, text=True)
    check("the KLEE build links with the table unreferenced", r.returncode == 0, r.stderr[:300])
    if r.returncode == 0:
        check("and running it does not crash", subprocess.run([os.path.join(d, "k")]).returncode == 0)

shutil.rmtree(d, ignore_errors=True)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
