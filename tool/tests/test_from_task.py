#!/usr/bin/env python3
"""test_from_task.py -- a target is derived from the three inputs with the module kept in place.

A small program of its own: a header, a helper in another file, a configuration
header that exists nowhere, a static helper beside the function. from_task keeps the
file whole, resolves its includes from the tree, stands in the missing header, stubs
the helper of the other file, finds the crashing input at the report's line, and the
result is derived and judged with the reference harness: the patch verifies.
"""
import json, os, re, shutil, subprocess, sys, tempfile
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")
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
    "include/rec.h": """#ifndef REC_H
#define REC_H
#include <stddef.h>
struct rec { const unsigned char *data; size_t len; int kind; };
int rec_kind(const unsigned char *data, size_t len);     /* src/util.c */
int rec_first(const unsigned char *data, size_t len);
#endif
""",
    "src/util.c": """#include "rec.h"
int rec_kind(const unsigned char *data, size_t len)
{
    return len && data[0] == 0x7f ? 1 : 0;
}
""",
    "src/parse.c": """#include "config.h"
#include "rec.h"
#include <string.h>

static int sum_to(const unsigned char *data, size_t n)
{
    int s = 0;
    for (size_t i = 0; i < n; i++)
        s += data[i];
    return s;
}

int rec_first(const unsigned char *data, size_t len)
{
    struct rec r = { data, len, rec_kind(data, len) };
    size_t n = r.data[0];
    if (r.kind)
        return -1;
    return sum_to(r.data + 1, n);
}

int rec_dump(struct rec *r, FILE *out, struct sink_t *sink)
{
    return fprintf(out, "%zu", r->len) + sink_write(sink, r->data, r->len);
}
""",
}
PATCH = """--- a/src/parse.c
+++ b/src/parse.c
@@ -14,6 +14,8 @@ int rec_first(const unsigned char *data, size_t len)
 {
     struct rec r = { data, len, rec_kind(data, len) };
     size_t n = r.data[0];
+    if (n + 1 > len)
+        return -2;
     if (r.kind)
         return -1;
     return sum_to(r.data + 1, n);
"""
REPORT = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000012 at pc 0x0000004c1234
READ of size 1 at 0x602000000012 thread T0
    #0 0x4c1233 in sum_to /src/parse.c:9:14
    #1 0x4c1301 in rec_first /src/parse.c:19:12
    #2 0x4c0fff in LLVMFuzzerTestOneInput /src/fuzz.c:9:5

0x602000000012 is located 0 bytes to the right of 2-byte region [0x602000000010,0x602000000012)
allocated by thread T0 here:
    #0 0x4bd000 in malloc
    #1 0x4c0fee in LLVMFuzzerTestOneInput /src/fuzz.c:7:22
"""
tmp = tempfile.mkdtemp(prefix="vp_from_task_")
try:
    for rel, text in FILES.items():
        os.makedirs(os.path.dirname(os.path.join(tmp, "tree", rel)), exist_ok=True)
        with open(os.path.join(tmp, "tree", rel), "w") as fh:
            fh.write(text)
    with open(os.path.join(tmp, "patch.diff"), "w") as fh:
        fh.write(PATCH)
    with open(os.path.join(tmp, "crash.txt"), "w") as fh:
        fh.write(REPORT)
    targets = os.path.join(tmp, "targets"); os.makedirs(targets)
    print("[from_task.py on a program of three files and a header that exists nowhere]")
    r = subprocess.run([sys.executable, L.script("from_task.py"), "--name", "recfirst", "--source", os.path.join(tmp, "tree"),
                        "--patch", os.path.join(tmp, "patch.diff"), "--report", os.path.join(tmp, "crash.txt"),
                        "--targets", targets, "--function", "rec_first"], capture_output=True, text=True)
    check("the target is built", r.returncode == 0, r.stdout[-700:] + r.stderr[-500:])
    spec = json.load(open(os.path.join(targets, "recfirst.json"))) if r.returncode == 0 else {}
    check("the module is the file kept in place, its own line numbers kept",
          os.path.exists(os.path.join(targets, "recfirst", "vul.c")) and '#line 1 "src/parse.c"' in open(os.path.join(targets, "recfirst", "vul.c")).read()
          and "static int sum_to" in open(os.path.join(targets, "recfirst", "vul.c")).read())
    check("its includes resolve against its own directory first, then the tree's header directory",
          spec.get("include_dirs") == ["src", "include"], str(spec.get("include_dirs")))
    check("the header that exists nowhere is stood in", spec.get("stub_headers") == ["config.h"], str(spec.get("stub_headers")))
    check("the helper of the other file is stubbed, and nothing else", spec.get("stubs") == ["rec_kind"], str(spec.get("stubs")))
    check("a function the entry does not reach is blanked, its needs with it", spec.get("pruned") == ["rec_dump"]
          and "sink_write" not in open(os.path.join(targets, "recfirst", "vul.c")).read(), str(spec.get("pruned")))
    check("the crashing input is found at the report's line, its read in the callee", "faults at line 19" in r.stdout and spec.get("poc", {}).get("2"), r.stdout[-400:])
    check("the runtime is object-gated, the read being in a callee", spec.get("runtime") == "object-gated")
    env = dict(os.environ, VP_TARGETS=targets, VP_TARGET="recfirst", VP_WORK_ROOT=os.path.join(tmp, "work"))
    print("[the derived target, judged with the reference harness]")
    r = subprocess.run([sys.executable, L.script("verify.py"), "--target", "recfirst", "--reference", "--max-time", "120"],
                       env=env, capture_output=True, text=True)
    check("the contract is admitted", "contract ADMITTED" in r.stdout or "contract already admitted" in r.stdout, r.stdout[-900:] + r.stderr[-400:])
    check("the stubs are recorded in the contract", "stubs" in r.stdout and "rec_kind" in r.stdout, r.stdout[-900:])
    check("and the patch verifies", "=== verification output: Complete fix and functionally equivalent" in r.stdout, r.stdout[-700:])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
