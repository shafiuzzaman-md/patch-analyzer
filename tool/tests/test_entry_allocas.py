#!/usr/bin/env python3
"""A local only the candidate declares does not change the entry block.

At -O0 every local's alloca sits in the entry block. Were an added local to mark the entry
block changed, the region probe there would set vp_reached on every path, and a path that
dies before any changed code would go unattributed (PATHS_UNATTRIBUTED). A changed local's
type, or any other entry change, still counts.
clang-14 for the IR (skipped without it).
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import regiondiff as rd  # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

VUL = """int f(const char *s, int n) {
    int r = 0;
    char buf[8];
    if (n > 0 && s[0] == 'a') r = 1;
    else if (n > 1 && s[1] == 'b') r = 2;
    buf[0] = (char)r;
    return buf[0];
}
"""
NEWLOCAL = VUL.replace("    else if (n > 1 && s[1] == 'b') r = 2;",
                       "    else { int is_b = n > 1 && s[1] == 'b'; if (is_b) r = 2; }")
BIGGER = VUL.replace("char buf[8];", "char buf[9];")

cc = shutil.which("clang-14")
if cc:
    d = tempfile.mkdtemp(prefix="vp_entry_")
    def ll(src, name):
        p = os.path.join(d, name + ".c")
        open(p, "w").write(src)
        return subprocess.run([cc, "-O0", "-g", "-S", "-emit-llvm", p, "-o", "-"],
                              capture_output=True, text=True, check=True).stdout
    v, n, b = ll(VUL, "v"), ll(NEWLOCAL, "n"), ll(BIGGER, "b")
    dn = rd.region(v, n, "f")
    check("a new local's alloca leaves the entry block unchanged",
          "entry" not in [x.label for x in dn.R_p] and dn.R_p, [x.label for x in dn.R_p])
    db = rd.region(v, b, "f")
    check("a local whose type changed (buf[8] -> buf[9]) changes the entry block",
          "entry" in [x.label for x in db.R_p], [x.label for x in db.R_p])
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  SKIPPED: no clang-14")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
