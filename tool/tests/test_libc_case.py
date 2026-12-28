#!/usr/bin/env python3
"""Strcasecmp, strncasecmp and strrchr are in from_task.LIBC as the module's own routines, each standing alone,
and agree with libc on a sample of inputs. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import from_task                                                                  # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


T = from_task.LIBC
NEW = ("strcasecmp", "strncasecmp", "strrchr")
check("the three are in the table", all(n in T for n in NEW), [n for n in NEW if n not in T])
check("each defines its own routine once and names no other shim",
      all(T[n].count(f"shim_{n}(") == 1 and T[n].count("shim_") == 1 for n in NEW if n in T))
check("no bool, true or false in their bodies (test_module_pruned_definitions's rule)",
      not any(__import__("re").search(r"\b(bool|true|false)\b", T[n]) for n in NEW if n in T))
cc = shutil.which("clang-14") or shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
check("a C compiler is at hand", bool(cc))
if cc and all(n in T for n in NEW):
    d = tempfile.mkdtemp(prefix="vp_libc_case_")
    prog = ("#define _GNU_SOURCE\n#include <stdio.h>\n#include <string.h>\n#include <strings.h>\n"
            + "".join(T[n] for n in NEW) + r'''
int main(void)
{
    static const char *a[] = {"Token", "token", "TOKEN", "tok", "", "a/b/c", "x", "Tokens", "[A", "{a"};
    static const char *b[] = {"token", "TOKEN", "tokEn", "token", "", "a/b/c", "y", "Token", "[a", "[a"};
    int bad = 0;
    for (unsigned i = 0; i < sizeof a / sizeof *a; i++) {
        bad += (shim_strcasecmp(a[i], b[i]) < 0) != (strcasecmp(a[i], b[i]) < 0);
        bad += (shim_strcasecmp(a[i], b[i]) == 0) != (strcasecmp(a[i], b[i]) == 0);
        for (size_t n = 0; n < 8; n++) {
            bad += (shim_strncasecmp(a[i], b[i], n) < 0) != (strncasecmp(a[i], b[i], n) < 0);
            bad += (shim_strncasecmp(a[i], b[i], n) == 0) != (strncasecmp(a[i], b[i], n) == 0);
        }
        for (int c = 0; c < 128; c += 7)
            bad += shim_strrchr(a[i], c) != strrchr(a[i], c);
        bad += shim_strrchr(a[i], 0) != strrchr(a[i], 0);
    }
    printf("%d\n", bad);
    return 0;
}
''')
    open(os.path.join(d, "t.c"), "w").write(prog)
    r = subprocess.run([cc, "-w", "-o", os.path.join(d, "t"), os.path.join(d, "t.c")], capture_output=True, text=True)
    check("the three routines compile with libc's headers", r.returncode == 0, r.stderr[-400:])
    if r.returncode == 0:
        out = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True).stdout.strip()
        check("they agree with libc on the sample", out == "0", out)

print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
