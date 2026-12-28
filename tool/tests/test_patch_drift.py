#!/usr/bin/env python3
"""test_patch_drift.py -- a patch written against another snapshot is applied hunk by hunk.

A hunk that does not occur in the file is dropped, and recorded, when it lies outside
every function the module keeps; one that does not occur inside the function under test
refuses the task and names the hunk. A whole-function hunk that no longer occurs whole
is applied run of changes by run of changes.
"""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import from_task as ft                                                            # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

# the snapshot: two lines above rec_first that the patch's revision did not have, and a
# rec_dump whose body differs from the one the patch saw
SOURCE = """#include <stddef.h>
#include <stdio.h>

/* added after the patch's revision */
static int unused_flag;

static int sum_to(const unsigned char *data, size_t n)
{
    int s = 0;
    for (size_t i = 0; i < n; i++)
        s += data[i];
    return s;
}

int rec_first(const unsigned char *data, size_t len)
{
    size_t n = data[0];
    if (len == 0)
        return -1;
    return sum_to(data + 1, n);
}

int rec_dump(const unsigned char *data, size_t len, FILE *out)
{
    return fprintf(out, "%zu %d", len, data[0]);
}
"""
FIX = """@@ -12,6 +12,8 @@ int rec_first(const unsigned char *data, size_t len)
 {
     size_t n = data[0];
     if (len == 0)
         return -1;
+    if (n + 1 > len)
+        return -2;
     return sum_to(data + 1, n);
 }
"""
# rec_dump as the patch's revision had it, which the snapshot does not
OUTSIDE = """@@ -19,4 +21,5 @@ int rec_first(const unsigned char *data, size_t len)
 int rec_dump(const unsigned char *data, size_t len, FILE *out)
 {
-    return fprintf(out, "%zu", len);
+    fprintf(out, "%zu", len);
+    return 0;
 }
"""
# a line of rec_first the snapshot does not have
INSIDE = """@@ -14,5 +14,5 @@ int rec_first(const unsigned char *data, size_t len)
     size_t n = data[0];
     if (len == 0)
-        return -3;
+        return -4;
     return sum_to(data + 1, n);
"""
# a function the snapshot does not have, which drift alone would place inside sum_to
GONE = """@@ -5,4 +5,5 @@
 static void rec_free(struct rec *r)
 {
+    free(r->name);
     free(r);
 }
"""
REPORT = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000012 at pc 0x0000004c1234
READ of size 1 at 0x602000000012 thread T0
    #0 0x4c1233 in sum_to /src/parse.c:11:14
    #1 0x4c1301 in rec_first /src/parse.c:20:12
    #2 0x4c0fff in LLVMFuzzerTestOneInput /src/fuzz.c:9:5

0x602000000012 is located 0 bytes to the right of 2-byte region [0x602000000010,0x602000000012)
"""
HEAD = "--- a/src/parse.c\n+++ b/src/parse.c\n"

print("[a hunk quoting the whole function is split into its runs of changes]")
lines = SOURCE.split("\n")
whole = ft.parse_diff(HEAD + """@@ -13,9 +13,11 @@
 int rec_first(const unsigned char *data, size_t len)
 {
     size_t n = data[0];
     if (len == 0)
-        return -3;
+        return -1;
+    if (n + 1 > len)
+        return -2;
     return sum_to(data + 1, n);
 }
""")["src/parse.c"]
placed, failed = ft.place_hunks(lines, whole)
check("a run whose removed line the snapshot lacks is returned, not placed",
      [(j, h[0]) for j, h in placed] == [] and len(failed) == 1, str((placed, failed)))
two_runs = ft.parse_diff(HEAD + """@@ -13,12 +13,13 @@
 int rec_first(const unsigned char *data, size_t len)
 {
-    size_t n = data[0];
+    size_t n = data[0] & 0x7f;
     if (len == 0)
         return -1;
     return sum_to(data + 1, n);
 }
 
 int rec_dump(const unsigned char *data, size_t len, FILE *out)
 {
-    return fprintf(out, "%zu", len);
+    fprintf(out, "%zu", len);
+    return 0;
 }
""")["src/parse.c"]
placed, failed = ft.place_hunks(lines, two_runs)
check("a two-run hunk that does not occur whole is placed run by run",
      [j for j, _ in placed] == [14] and [h[0] for h in failed] == [20], str((placed, failed)))
check("and the run that did occur changes its line",
      ft.apply_hunks(lines, None, placed)[16] == "    size_t n = data[0] & 0x7f;")

tmp = tempfile.mkdtemp(prefix="vp_patch_drift_")
try:
    os.makedirs(os.path.join(tmp, "tree", "src"))
    with open(os.path.join(tmp, "tree", "src", "parse.c"), "w") as fh:
        fh.write(SOURCE)
    with open(os.path.join(tmp, "crash.txt"), "w") as fh:
        fh.write(REPORT)
    targets = os.path.join(tmp, "targets"); os.makedirs(targets)

    def derive(name, patch):
        with open(os.path.join(tmp, name + ".diff"), "w") as fh:
            fh.write(HEAD + patch)
        return subprocess.run([sys.executable, L.script("from_task.py"), "--name", name,
                               "--source", os.path.join(tmp, "tree"), "--patch", os.path.join(tmp, name + ".diff"),
                               "--report", os.path.join(tmp, "crash.txt"), "--targets", targets,
                               "--function", "rec_first", "--no-poc"], capture_output=True, text=True)

    print("[the hunk that does not occur lies outside the module's functions]")
    r = derive("outside", FIX + OUTSIDE)
    check("the target is derived", r.returncode == 0, r.stdout[-700:] + r.stderr[-500:])
    spec = json.load(open(os.path.join(targets, "outside.json"))) if r.returncode == 0 else {}
    check("the dropped hunk is recorded with its old line and first context line",
          spec.get("patch_dropped_hunks") == [{"old_line": 19, "where": "rec_dump",
                                              "context": "int rec_dump(const unsigned char *data, size_t len, FILE *out)"}],
          str(spec.get("patch_dropped_hunks")))
    check("and printed", "dropped:" in r.stdout and "old line 19 (rec_dump)" in r.stdout, r.stdout[-600:])
    patched = open(os.path.join(targets, "outside", "patched.c")).read() if r.returncode == 0 else ""
    check("the hunk inside the function is applied at its offset", "if (n + 1 > len)" in patched, patched[-500:])

    print("[the hunk that does not occur opens on a function the snapshot does not have]")
    r = derive("gone", GONE + FIX)
    spec = json.load(open(os.path.join(targets, "gone.json"))) if r.returncode == 0 else {}
    check("it is dropped, placed by the header it quotes rather than by the drift",
          [d.get("where") for d in spec.get("patch_dropped_hunks", [])] == ["rec_free, not in the file"],
          r.stdout[-500:] + r.stderr[-400:])

    print("[the hunk that does not occur is inside the function under test]")
    r = derive("inside", FIX + INSIDE)
    check("the task is refused", r.returncode != 0 and not os.path.exists(os.path.join(targets, "inside.json")))
    check("naming the hunk and the function", "the hunk at old line 14" in r.stderr and "rec_first" in r.stderr,
          r.stderr[-400:])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
