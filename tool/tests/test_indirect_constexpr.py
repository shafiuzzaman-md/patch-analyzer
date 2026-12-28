#!/usr/bin/env python3
"""A call through a function pointer whose argument is a constant expression (a string literal's address,
`i8* getelementptr inbounds ([16 x i8], [16 x i8]* @.str, i64 0, i64 0)`): its type is i8*, so the
dispatcher (stubs.redirect_indirect) declares an i8* parameter and the module still assembles.
Host clang and llvm-as. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import stubs                                                            # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:800]}")


if not (shutil.which("clang-14") and shutil.which("llvm-as-14")):
    print("SKIPPED: no clang-14 / llvm-as-14"); sys.exit(0)
F = """struct mem { void *(*alloc)(struct mem *, unsigned long, const char *); };
void *F(struct mem *m, unsigned long n) {
    return m->alloc(m, n, "F's client name");
}
"""
tmp = tempfile.mkdtemp(prefix="vp_test_indirect_constexpr_", dir=os.environ.get("TMPDIR"))
open(os.path.join(tmp, "f.c"), "w").write(F)
ll = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", os.path.join(tmp, "f.c"), "-o", "-"],
                    capture_output=True, text=True).stdout
ms = stubs.indirect_sites(ll, "F")
check("F's call through m->alloc is a site with three arguments", len(ms) == 1 and len(ms[0]["args"]) == 3, ms)
check("the string literal's argument has type i8* (not its getelementptr)",
      bool(ms) and ms[0]["args"][2][0] == "i8*", ms and ms[0]["args"])
sites = {m["site"]: {"line": m["line"], "col": m["col"], "slot": m["slot"], "ftype": m["ftype"], "calls": 1,
                     "targets": {"alloc_a": 1}, "unnamed": 0} for m in ms}
rll, n = stubs.redirect_indirect(ll, "F", sites, [])
open(os.path.join(tmp, "r.ll"), "w").write(rll)
r = subprocess.run(["llvm-as-14", os.path.join(tmp, "r.ll"), "-o", os.path.join(tmp, "r.bc")],
                   capture_output=True, text=True)
check("the module with the dispatcher assembles", n == 1 and r.returncode == 0, r.stderr[-400:])
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
