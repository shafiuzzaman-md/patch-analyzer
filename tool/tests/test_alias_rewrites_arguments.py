#!/usr/bin/env python3
"""An alias that rewrites its arguments records the call's value only.

With `#define calloc(m, n) hz_alloc((size_t)(m) * (size_t)(n), 1)` in closure.h, F spells calloc(1, n) and the
IR calls hz_alloc(n, 1), so the arguments F spells are not hz_alloc's.

1. alias_rewrites: which macro definitions rewrite the arguments.
2. wrap_calls: the rewriting alias records no arguments, the one-for-one alias still does.

Ends with ALL TESTS PASSED.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis")] + [SRC]
import capture                                                          # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


CLOSURE = """void *hz_alloc(size_t n, int zero);
#define malloc(n) hz_alloc((n), 0)
#define calloc(m, n) hz_alloc((size_t)(m) * (size_t)(n), 1)
#define memcpy(d, s, n) shim_memcpy((d), (s), (n))
#define swapped(a, b) two(b, a)
#define logf(...) (do_log)(__VA_ARGS__)
#define cont(a, b) \\
    two(a, \\
        b)
#define later(a, b) two(a, b)
#undef later
#define later(a, b) two(a, 0)
"""

print("[1. alias_rewrites]")
R = capture.alias_rewrites
check("calloc(m, n) as hz_alloc(m * n, 1) rewrites", R("calloc", "hz_alloc", CLOSURE))
check("malloc(n) as hz_alloc((n), 0) rewrites", R("malloc", "hz_alloc", CLOSURE))
check("memcpy(d, s, n) as shim_memcpy((d), (s), (n)) does not", not R("memcpy", "shim_memcpy", CLOSURE))
check("swapped parameters rewrite", R("swapped", "two", CLOSURE))
check("a variadic pass-through does not", not R("logf", "do_log", CLOSURE))
check("a continued definition is read whole", not R("cont", "two", CLOSURE))
check("the last definition decides", R("later", "two", CLOSURE))
check("no definition in the text: not a rewrite", not R("xcalloc", "hz_alloc", CLOSURE))
check("a macro that does not call the callee: not decided here", not R("calloc", "other", CLOSURE))
check("an object-like macro is not one", not R("memcpy", "shim_memcpy", "#define memcpy shim_memcpy\n"))
check("no text", not R("calloc", "hz_alloc", "") and not R("calloc", "hz_alloc", None))

print("[2. wrap_calls]")
F = """int F(int n)
{
    char *p = calloc(1, n);
    char *q = dup2x(p, n);
    return p != q;
}
"""


def loc(word):
    p = F.index(word + "(")
    return [F.count("\n", 0, p) + 1, p - F.rfind("\n", 0, p)]


def sites():
    return {"hz_alloc": {"void": False, "ptr_bytes": [0, 0], "locs": [loc("calloc")], "calls": 1},
            "copy2": {"void": False, "ptr_bytes": [0, 0], "locs": [loc("dup2x")], "calls": 1}}


plain, ids = capture.wrap_calls(F, 0, len(F), sites())
check("without the target's text both aliases record their arguments",
      "vpc_rr_arg(%d, 0" % ids["hz_alloc"] in plain and "vpc_rr_arg(%d, 0" % ids["copy2"] in plain, plain)
w, ids = capture.wrap_calls(F, 0, len(F), sites(), macros=CLOSURE + "#define dup2x(a, b) copy2(a, b)\n")
check("the rewriting alias records no argument", "vpc_rr_arg(%d," % ids["hz_alloc"] not in w, w)
check("and still records its value", "vpc_rr(%d," % ids["hz_alloc"] in w and "= calloc(1, n);" in w, w)
check("the one-for-one alias keeps its arguments", "vpc_rr_arg(%d, 1" % ids["copy2"] in w, w)
check("line count unchanged", w.count("\n") == F.count("\n"))

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
