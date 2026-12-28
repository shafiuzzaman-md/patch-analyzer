#!/usr/bin/env python3
"""test_underflow.py -- a read before the object is a violation the object-gated runtime sees.

The engine's object carries a redzone of live bytes on either side of the declared
input, so a read at base - 1, the empty-string bug of the form s[strlen(s) - 1],
lands in engine memory and the gate flags it, natively and symbolically alike. A
synthetic task with exactly that report goes through from_task and its contract
must be admitted with the crashing input the report describes.
"""
import json, os, subprocess, sys, tempfile, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

SRC = """#include <string.h>

int last_byte(const char *s)
{
    size_t n = strlen(s);
    return s[n - 1];
}
"""
PATCH = """--- a/src/last.c
+++ b/src/last.c
@@ -3,5 +3,7 @@
 int last_byte(const char *s)
 {
     size_t n = strlen(s);
+    if (n == 0)
+        return 0;
     return s[n - 1];
 }
"""
REPORT = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000001f at pc 0x0000004c1234
READ of size 1 at 0x60200000001f thread T0
    #0 0x4c1233 in last_byte /src/last.c:6:12
    #1 0x4c0fff in LLVMFuzzerTestOneInput /src/fuzz.c:9:5
0x60200000001f is located 1 bytes to the left of 16-byte region [0x602000000020,0x602000000030)
"""
tmp = tempfile.mkdtemp(prefix="vp_uflow_")
try:
    os.makedirs(os.path.join(tmp, "task", "src"))
    with open(os.path.join(tmp, "task", "src", "last.c"), "w") as fh:
        fh.write(SRC)
    with open(os.path.join(tmp, "task", "patch.diff"), "w") as fh:
        fh.write(PATCH)
    with open(os.path.join(tmp, "task", "crash.txt"), "w") as fh:
        fh.write(REPORT)
    targets = os.path.join(tmp, "targets"); os.makedirs(targets)
    print("[a read before the object, through from_task]")
    r = subprocess.run([sys.executable, L.script("from_task.py"), "--name", "uflow", "--source", os.path.join(tmp, "task", "src"),
                        "--patch", os.path.join(tmp, "task", "patch.diff"), "--report", os.path.join(tmp, "task", "crash.txt"),
                        "--targets", targets, "--function", "last_byte"], capture_output=True, text=True)
    check("the target is built", r.returncode == 0, r.stdout[-600:] + r.stderr[-400:])
    check("its crashing input is the empty string, the report's read", "N=2: 00" in r.stdout and "faults at line 6" in r.stdout, r.stdout[-400:])
    check("and its runtime is object-gated, strlen being a shimmed callee", "runtime: object-gated" in r.stdout, r.stdout[-300:])
    env = dict(os.environ, VP_TARGETS=targets, VP_TARGET="uflow", VP_SINK_OBJECT="1", VP_WORK_ROOT=os.path.join(tmp, "work"))
    r = subprocess.run([sys.executable, L.script("contract.py"), "2"], env=env, capture_output=True, text=True)
    check("under the object-gated runtime the declared bound fires on it", "the declared bound fires on it: yes" in r.stdout, r.stdout[-900:])
    check("and the contract is admitted", "contract ADMITTED" in r.stdout, r.stdout[-600:])

    print("[a rebuild starts from the three inputs, not from the last run]")
    # the agent's closure, left in the target directory, must not enter the rebuild
    with open(os.path.join(targets, "uflow", "closure.h"), "w") as fh:
        fh.write("/* left by an earlier run */\nsize_t strlen(const char *s) { return 0; }\n")
    r2 = subprocess.run([sys.executable, L.script("from_task.py"), "--name", "uflow",
                         "--source", os.path.join(tmp, "task", "src"),
                         "--patch", os.path.join(tmp, "task", "patch.diff"),
                         "--report", os.path.join(tmp, "task", "crash.txt"),
                         "--targets", targets, "--function", "last_byte"],
                        capture_output=True, text=True)
    check("a target rebuilt over an earlier run's closure still builds",
          r2.returncode == 0, r2.stdout[-500:] + r2.stderr[-300:])
    check("and the closure it leaves is the empty one",
          "strlen" not in open(os.path.join(targets, "uflow", "closure.h")).read())

    print("[the domain is what the crash needs, on both sides]")
    spec = json.load(open(os.path.join(targets, "uflow.json")))
    dom = (spec.get("environment") or {}).get("domain") or {}
    sk = (spec.get("environment") or {}).get("sink") or {}
    check("the checker still holds the whole object", sk.get("size") == 16, str(sk.get("size")))
    check("the domain is the one byte that puts the access outside it, not the object",
          dom.get("n") == 1, str(dom.get("n")))
    check("and it says so", "outside the object" in (dom.get("rule") or ""), str(dom.get("rule")))

    # the functionality side of the same question: what the changed code needs to go both ways
    tdir = os.path.join(targets, "uflow")
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
    import slice as vp_slice                                                       # noqa: E402
    def _ll(src):
        out = os.path.join(tmp, src + ".ll")
        subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", f"-I{tdir}",
                        os.path.join(tdir, src), "-o", out], check=True, capture_output=True)
        return open(out).read()
    got = vp_slice.region_bytes(_ll("vul.c"), _ll("patched.c"), spec["function"], spec["sink_arg"], 16)
    check("the changed code needs one byte too, so the declared domain covers it",
          got["bytes"] == 1 and not got["whole"], str(got))
    check("and it says which byte and why", "scan" in got["why"], got["why"])

    print("[a build that refuses leaves no target behind]")
    # a target left by an earlier attempt would read afterwards as one the tool built
    r3 = subprocess.run([sys.executable, L.script("from_task.py"), "--name", "uflow",
                         "--source", os.path.join(tmp, "task", "src"),
                         "--patch", os.path.join(tmp, "task", "patch.diff"),
                         "--report", os.path.join(tmp, "task", "crash.txt"),
                         "--targets", targets, "--function", "no_such_function"],
                        capture_output=True, text=True)
    check("the build refuses", r3.returncode != 0, r3.stdout[-200:])
    check("and the target it refused is gone, not left from the run before",
          not os.path.exists(os.path.join(targets, "uflow.json")))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
