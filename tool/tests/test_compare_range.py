#!/usr/bin/env python3
"""Compare calls checked over their whole range, as ASan does (strict_memcmp): memcmp and bcmp
read [p, p+n) of both arguments wherever the symbolic run models them; strncmp keeps its own
rule (it stops where the strings differ) and is not widened.

  * from_task.LIBC: shim_memcmp and shim_bcmp, built under ASan, read past a 17-byte block when
    asked for 20 bytes even though the first byte differs (the sanitizer reports it).
  * probes.interpose_bulk_memory_checked: a memcmp or bcmp the module leaves to libc
    (__builtin_memcmp, bcmp) gets a range check of n bytes on each argument; strncmp none; a
    module that defines its own memcmp is left to its own checked loads.
  * stubs.ir_stubs: such a memcmp/bcmp is defined as the comparison over all n bytes, not a zero
    stub, so it returns what libc returns and, built under ASan, reads past the 17-byte block.
  * stubs.native_parity leaves memcmp/bcmp to libc natively (the same result as the stub).

Host only; needs clang-14. Ends with ALL TESTS PASSED.
"""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import probes                                                    # noqa: E402
import stubs                                                     # noqa: E402
import from_task                                                 # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


work = tempfile.mkdtemp(prefix="vp_cmpr_")
ASAN_ENV = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
try:
    # 1. the shim's memcmp and bcmp read all n bytes of both arguments
    for name in ("memcmp", "bcmp"):
        body = from_task.LIBC.get(name)
        check(body is not None, f"from_task.LIBC models {name}")
        if body is None:
            continue
        src = os.path.join(work, f"shim_{name}.c")
        with open(src, "w") as fh:
            fh.write("#include <stddef.h>\n#include <stdlib.h>\n#include <string.h>\n" + body
                     + "int main(void)\n{\n\tchar *p = malloc(17);\n\tmemcpy(p, \"StandardEncoding\", 17);\n"
                     f"\treturn shim_{name}(p, \"BlendDesignPositions\", 20) == 0;\n}}\n")
        exe = os.path.join(work, f"shim_{name}")
        r = run(["clang-14", "-O0", "-g", "-fsanitize=address", src, "-o", exe])
        check(r.returncode == 0, f"shim_{name} builds under ASan: {r.stderr[:200]}")
        r = run([exe], env=ASAN_ENV)
        check("heap-buffer-overflow" in r.stderr,
              f"shim_{name}(17-byte block, literal, 20) reads past the block though byte 0 differs")

    # 2. the module's own call to libc's memcmp/bcmp, checked over [p, p+n) at the call
    csrc = os.path.join(work, "m.c")
    with open(csrc, "w") as fh:
        fh.write("#include <stddef.h>\n"
                 "int bcmp(const void *, const void *, size_t);\n"
                 "int strncmp(const char *, const char *, size_t);\n"
                 "int f(const char *a, const char *b, size_t n) { return __builtin_memcmp(a, b, n); }\n"
                 "int g(const char *a, const char *b, size_t n) { return bcmp(a + 1, b, n); }\n"
                 "int h(const char *a, const char *b, size_t n) { return strncmp(a, b, n); }\n")
    mll = os.path.join(work, "m.ll")
    r = run(["clang-14", "-O0", "-S", "-emit-llvm", csrc, "-o", mll])
    check(r.returncode == 0, "the module compiles")
    ll = open(mll).read()
    check(re.search(r"call i32 @memcmp\(", ll) and re.search(r"call i32 @bcmp\(", ll),
          "__builtin_memcmp and bcmp reach the IR as calls to libc")
    ll2, st = probes.splice_access_checks(ll, 0)
    ll3, _nb, nr = probes.interpose_bulk_memory_checked(ll2, 0)
    check(nr == 4, f"two range checks per memcmp/bcmp call, none for strncmp ({nr})")

    def fn_body(text, fn):
        m = re.search(r"^define[^\n]*@" + fn + r"\(.*?^}", text, re.M | re.S)
        return m.group(0) if m else ""
    for fn, callee in (("f", "memcmp"), ("g", "bcmp")):
        b = fn_body(ll3, fn)
        rc = re.findall(r"call void @vp_bound_check_range\(i32 0, i8\* (\S+), i64 (\S+)\)", b)
        call = re.search(r"call i32 @" + callee + r"\(i8\* noundef (\S+), i8\* noundef (\S+), i64 noundef (\S+)\)", b)
        check(call is not None and len(rc) == 2
              and [x for x, _ in rc] == [call.group(1).rstrip(","), call.group(2).rstrip(",")]
              and all(n == call.group(3) for _, n in rc)
              and b.index("vp_bound_check_range") < b.index("@" + callee + "("),
              f"{fn}: both arguments of {callee} checked over its length n before the call")
    gb = fn_body(ll3, "g")
    check("call void @vp_base(" in gb.split("@bcmp(")[0],
          "g: bcmp(a + 1, ..)'s range check is based on a (the gep's base)")
    check("vp_bound_check_range" not in fn_body(ll3, "h"), "h: strncmp is not widened to n")
    own = ll + "\ndefine i32 @memcmp(i8* %a, i8* %b, i64 %n) {\n  ret i32 0\n}\n"
    own = own.replace("declare i32 @memcmp(i8* noundef, i8* noundef, i64 noundef)", "")
    _o, _nb2, nr2 = probes.interpose_bulk_memory_checked(own, 0)
    check(nr2 == 2, f"a module that defines memcmp keeps its own (checked) loads: bcmp only ({nr2})")

    # 3. the stub stands in for libc's memcmp/bcmp: the comparison over all n bytes
    names = stubs.undefined_functions(ll)
    sll = stubs.ir_stubs(ll, names)
    for callee in ("memcmp", "bcmp"):
        d = re.search(r"^define[^\n]*@" + callee + r"\(.*?^}", sll, re.M | re.S)
        check(d is not None and "load i8" in d.group(0) and "ret i32 0\n" not in d.group(0),
              f"stubs.ir_stubs defines {callee} as a comparison, not a zero")
    check(re.search(r"define i32 @strncmp\([^\n]*\{\nentry:\n  ret i32 0", sll) is not None,
          "strncmp, which the engine does not model here, stays a zero stub")
    with open(os.path.join(work, "stubs.ll"), "w") as fh:
        # ASan instruments only what carries the attribute, which clang gives C, not IR
        fh.write(re.sub(r"^(define [^\n]*\)) \{", r"\1 sanitize_address {", sll, flags=re.M))
    drv = os.path.join(work, "drv.c")
    with open(drv, "w") as fh:
        fh.write("#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
                 "int f(const char *, const char *, size_t);\nint g(const char *, const char *, size_t);\n"
                 "static int sg(int x) { return (x > 0) - (x < 0); }\n"
                 "int main(int argc, char **argv)\n{\n"
                 "\tchar *p = malloc(17);\n\tmemcpy(p, \"StandardEncoding\", 17);\n"
                 "\tif (argc > 1)\n\t\treturn f(p, \"BlendDesignPositions\", 20) == 0;\n"
                 "\tprintf(\"%d %d %d %d %d\\n\", sg(f(\"abcd\", \"abce\", 4)), sg(f(\"abd\", \"abc\", 3)),\n"
                 "\t       f(\"same\", \"same\", 4), sg(g(\"xabc\", \"abd\", 3)), f(\"q\", \"r\", 0));\n"
                 "\treturn 0;\n}\n")
    exe = os.path.join(work, "drv")
    r = run(["clang-14", "-O0", "-fsanitize=address", "-Wno-override-module", drv, mll,
             os.path.join(work, "stubs.ll"), "-o", exe])
    check(r.returncode == 0, f"the module links with the stubs: {r.stderr[:300]}")
    if r.returncode == 0:
        r = run([exe], env=ASAN_ENV)
        check(r.stdout.split() == ["-1", "1", "0", "-1", "0"],
              f"the stub returns libc's sign and first difference ({r.stdout.strip()})")
        r = run([exe, "past"], env=ASAN_ENV)
        check("heap-buffer-overflow" in r.stderr,
              "the stub reads all n bytes: past a 17-byte block at n = 20, byte 0 differing")

    # 4. natively memcmp/bcmp stay libc's (the same result), not a renamed zero stub
    texts, renamed = stubs.native_parity([ll], lambda n: n in ("memcmp", "bcmp", "strncmp"))
    check("memcmp" not in renamed and "bcmp" not in renamed and "strncmp" in renamed,
          f"native_parity leaves memcmp/bcmp to libc ({renamed})")
finally:
    shutil.rmtree(work, ignore_errors=True)

print("ALL TESTS PASSED" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
