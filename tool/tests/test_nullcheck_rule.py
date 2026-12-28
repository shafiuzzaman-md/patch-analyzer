#!/usr/bin/env python3
"""carvecrit Step 7b: a pointer word F tests against null on the way to the access, where the
null arm turns away from it (`key_info->u.rsa.modulus == NULL` returns before
the overflowing memcpy). A word the carve left null would send F down the other arm
than the PoC run took, away from the access; the word's object is carved whole.
A null test whose arms both reach the access adds nothing."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import carvecrit as cc                                          # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

C = """#include <string.h>
#include <stdlib.h>
struct rsa { unsigned char *modulus; unsigned long modulus_len; unsigned char *exponent; };
struct info { unsigned char key_id; unsigned char alg; struct rsa rsa; char *label; };
int fp(struct info *k, unsigned char *dst)
{
    if (k->alg == 1) {
        if (k->rsa.modulus == NULL || k->rsa.exponent == NULL)
            return -1;
    }
    if (k->label != NULL)
        dst[0] = 1;
    memcpy(dst + 20 * (k->key_id - 1), k->rsa.modulus, 20);
    return 0;
}
"""
d = tempfile.mkdtemp(prefix="vp_nc_")
src, ll = os.path.join(d, "t.c"), os.path.join(d, "t.ll")
open(src, "w").write(C)
r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-Wno-everything", src, "-o", ll],
                   capture_output=True, text=True)
check("the module compiles", r.returncode == 0, r.stderr[:300])
text = open(ll).read()
line = next(i for i, l in enumerate(C.split("\n"), 1) if "memcpy(dst" in l)
params = [["struct info *", "k"], ["unsigned char *", "dst"]]
rules = cc.vulnerability_rules(text, "fp", line, True, params, [t for t, _ in params],
                               {"object_size": 40, "heap": True}, sink_arg=1)
nc = [x for x in rules if x["why"] == "nullcheck"]
offs = sorted(x["hops"][0]["off"] for x in nc if x["root"] == {"param": 0} and len(x["hops"]) == 1)
check("the words F tests against null before turning away are carved (modulus at 8, exponent at 24)",
      offs == [8, 24], str(nc))
check("their objects are carved whole", all(x["object"]["enclosing"] for x in nc), str(nc))
check("a null test both of whose arms reach the access (label at 32) adds no rule", 32 not in offs, str(nc))

# Step 7c: the words a module function a guard calls tests against null (a closure's
# g_strv_length(allowed_tags) counts the array up to its null)
C2 = """unsigned strvlen(char **v) { unsigned n = 0; if (v) while (v[n]) n++; return n; }
void use(const char *t);
int fix(char **p_txt, const void *tags_ptr)
{
    char **tags = (char **)tags_ptr;
    char *cur = *p_txt;
    unsigned i = 0;
    while (i < strvlen(tags)) {
        use(tags[i]);
        i++;
    }
    cur[i + 64] = 0;
    return 0;
}
"""
src2, ll2 = os.path.join(d, "t2.c"), os.path.join(d, "t2.ll")
open(src2, "w").write(C2)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-Wno-everything", src2, "-o", ll2])
line2 = next(i for i, l in enumerate(C2.split("\n"), 1) if "cur[i + 64]" in l)
params2 = [["char **", "p_txt"], ["const void *", "tags_ptr"]]
rules2 = cc.vulnerability_rules(open(ll2).read(), "fix", line2, True, params2, [t for t, _ in params2],
                                {"object_size": 64, "heap": True}, sink_arg=0)
nc2 = [x for x in rules2 if x["why"] == "nullcheck"]
check("the array elements the guard's callee tests against null are carved, each of them",
      any(x["root"] == {"param": 1} and len(x["hops"]) == 1 and x["hops"][0].get("each") == 8
          for x in nc2), str(nc2))
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
