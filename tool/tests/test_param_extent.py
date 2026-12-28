#!/usr/bin/env python3
"""An argument's carved object covers what F reads or writes through it, not only its declared
pointee (carvecrit._param_extent, vulnerability_rules Step 3). The case is a parameter whose pointee is
opaque in the closure (8 bytes) and which F casts to a larger struct through a -O0 slot that may also
point at a local, then writes its fields.

clang-14 (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import carvecrit                                                       # noqa: E402
import slice as S                                                      # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


MOD = """typedef long opaque;
struct big { long a; char *name; long v; short tag; };
struct small { int x; short y; short z; };
int f(char *buf, opaque *sym_arg, struct small *s, int i) {
  struct big *sym = (struct big *) sym_arg;
  struct big local;
  if (!sym) sym = &local;
  sym->name = buf;
  sym->tag = 3;
  s->z = 1;
  return buf[i];
}
"""
if not shutil.which("clang-14"):
    print("    (skipped: no clang-14)")
else:
    d = tempfile.mkdtemp(prefix="vp_pe_")
    c = os.path.join(d, "m.c")
    open(c, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", c[:-2] + ".ll"], check=True)
    ll = open(c[:-2] + ".ll").read()
    p_, _l, t_ = S._function(S.ssa_form(ll), "f")
    got = carvecrit.vulnerability_rules(ll, "f", 11, False, [["char *", "buf"], ["opaque *", "sym_arg"],
                                        ["struct small *", "s"], ["int", "i"]], t_,
                                        {"object_size": 16, "heap": True}, sink_arg=0)
    size = {r["root"].get("param"): r["object"]["size"] for r in got if not r["hops"]}
    check("the opaque argument F writes as struct big is carved to its end (32 bytes, not 8)",
          size.get(1) == 32, size)
    check("an argument used within its declared pointee keeps that size (8)", size.get(2) == 8, size)

print()
if fails:
    print("%d CHECK(S) FAILED" % len(fails))
    for f in fails:
        print("  " + f)
    sys.exit(1)
print("ALL TESTS PASSED")
