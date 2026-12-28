#!/usr/bin/env python3
"""test_loop_search.py -- the crashing input is searched for through the harness, in the loop.

A function that reads through a struct argument has no crashing input the naive
call of from_task can find, since a buffer passed as the struct is not the object.
The target is handed to the loop without one; the engine then searches through
the harness's own setup: with the object wired in as the function finds it, the
input faulting at the reported line is found and the contract admitted; with the
state wired wrongly, nothing faults there and the harness is told so.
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

FILES = {
    "include/rec.h": "#include <stddef.h>\nstruct rec { const unsigned char *data; size_t len; };\nint rec_sum(const struct rec *r);\n",
    "src/parse.c": """#include "rec.h"

static int sum_to(const unsigned char *data, size_t n)
{
    int s = 0;
    for (size_t i = 0; i < n; i++)
        s += data[i];
    return s;
}

int rec_sum(const struct rec *r)
{
    size_t n = r->data[0];
    return sum_to(r->data + 1, n);
}
""",
}
PATCH = """--- a/src/parse.c
+++ b/src/parse.c
@@ -11,5 +11,7 @@ static int sum_to(const unsigned char *data, size_t n)
 int rec_sum(const struct rec *r)
 {
     size_t n = r->data[0];
+    if (n + 1 > r->len)
+        return -2;
     return sum_to(r->data + 1, n);
 }
"""
REPORT = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000012 at pc 0x0000004c1234
READ of size 1 at 0x602000000012 thread T0
    #0 0x4c1233 in sum_to /src/parse.c:7:14
    #1 0x4c1301 in rec_sum /src/parse.c:14:12
"""
HARNESS = """#include "vp_harness.h"
#include "shim.h"
#include "rec.h"
#ifndef VP_N
#define VP_N 2
#endif
static struct rec h_rec;
void vp_harness_setup(void)
{
    unsigned char *p = vp_sink_object();
    h_rec.data = p; h_rec.len = %s;
    vp_track(&h_rec, sizeof h_rec);
    vp_bound_set(p, p + VP_N);
}
int vp_harness_call(void) { return rec_sum(&h_rec); }
"""
tmp = tempfile.mkdtemp(prefix="vp_search_")
try:
    for rel, text in FILES.items():
        os.makedirs(os.path.dirname(os.path.join(tmp, "tree", rel)), exist_ok=True)
        open(os.path.join(tmp, "tree", rel), "w").write(text)
    open(os.path.join(tmp, "patch.diff"), "w").write(PATCH)
    open(os.path.join(tmp, "crash.txt"), "w").write(REPORT)
    targets = os.path.join(tmp, "targets"); os.makedirs(targets)
    print("[a struct argument: the naive call finds no crashing input, the loop is told]")
    r = subprocess.run([sys.executable, L.script("from_task.py"), "--name", "recsum", "--source", os.path.join(tmp, "tree"),
                        "--patch", os.path.join(tmp, "patch.diff"), "--report", os.path.join(tmp, "crash.txt"),
                        "--targets", targets, "--function", "rec_sum"], capture_output=True, text=True)
    spec = json.load(open(os.path.join(targets, "recsum.json"))) if r.returncode == 0 else {}
    check("the target is handed to the loop without a crashing input", r.returncode == 0 and spec.get("poc") == {} and "searches through the harness" in r.stdout,
          r.stdout[-500:] + r.stderr[-300:])
    env = dict(os.environ, VP_TARGETS=targets, VP_TARGET="recsum", VP_SINK_OBJECT="1", VP_WORK_ROOT=os.path.join(tmp, "work"))
    print("[the search through a harness that wires the object as the function finds it]")
    good = os.path.join(tmp, "work", "harness_good.c"); os.makedirs(os.path.dirname(good), exist_ok=True)
    open(good, "w").write(HARNESS % "VP_N")
    r = subprocess.run([sys.executable, L.script("contract.py"), "2", good], env=env, capture_output=True, text=True)
    check("an input faulting at the report's line is found through the harness", "found by the search through the harness" in r.stdout, r.stdout[-900:] + r.stderr[-400:])
    check("and the contract is admitted", "contract ADMITTED" in r.stdout, r.stdout[-600:])
    print("[the search through a harness whose state never reaches the reported read]")
    bad = os.path.join(tmp, "work", "harness_bad.c")
    # the length is fine but the data pointer is the harness's own zeroed object: n is 0, nothing reads past
    open(bad, "w").write(HARNESS.replace("h_rec.data = p;", "static unsigned char z[64]; h_rec.data = z;") % "VP_N")
    r = subprocess.run([sys.executable, L.script("contract.py"), "2", bad], env=env, capture_output=True, text=True)
    check("no input is found and the harness is told where nothing faulted", "POC_NOT_FOUND" in r.stdout and "no input faults at line 14" in r.stdout,
          r.stdout[-900:] + r.stderr[-400:])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n[what a failed search tells the agent]")
import synthesize as _S
_never = {"inputs": 256, "in_object": 0, "off_object": 512, "faulted": 256, "excluded": 0, "lines": {293: 256}}
_t1 = _S.search_observation(_never)
check("a harness whose object the function never touched is told exactly that",
      "0 checked access(es) on the engine's object" in _t1 and "never touched the object" in _t1, _t1[:120])
_bare = {"inputs": 6, "in_object": 2, "off_object": 100, "faulted": 6, "excluded": 0, "lines": {}}
check("and one whose object is barely reached is told the function works on other memory",
      "almost entirely on other memory" in _S.search_observation(_bare))
_ok = {"inputs": 100, "in_object": 400, "off_object": 60, "faulted": 12, "excluded": 4, "lines": {88: 9}}
_t3 = _S.search_observation(_ok)
check("a harness that does reach the object is told where the faults landed instead",
      "never touched" not in _t3 and "line(s) 88" in _t3 and "klee_assume excluded" in _t3, _t3[:140])
check("and nothing is added when the replay measured nothing", _S.search_observation(None) == "")
check("a harness that made other objects symbolic is told what the search does with them",
      "2 object(s) symbolic besides the engine's" in _S.others_note({"others_symbolic": 2})
      and "Declare only what has to vary" in _S.others_note({"others_symbolic": 2}))
check("and one that made none is told nothing extra", _S.others_note({"others_symbolic": 0}) == ""
      and _S.others_note({}) == "" and _S.others_note(None) == "")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
