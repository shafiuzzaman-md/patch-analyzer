#!/usr/bin/env python3
"""test_parity.py -- the object-gated splice, pinned at IR level, no KLEE needed.

Shapes probes.splice_access_checks must refuse are refused, and shapes it must check
are checked. The count of checks per function on every strntol candidate is pinned in
parity_strntol.json. Regenerate it with --update after a deliberate change.
"""
from __future__ import annotations
import json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import probes                                               # noqa: E402

SANCOV = "-fsanitize-coverage=func,trace-pc,trace-stores"
PIN = os.path.join(HERE, "parity_strntol.json")
fails = []


def check(ok, msg):
    print(("  ok:   " if ok else "  FAIL: ") + msg)
    if not ok:
        fails.append(msg)


def emit(src, work, name, includes=()):
    out = os.path.join(work, name + ".ll")
    r = subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", SANCOV,
                        *[f"-I{i}" for i in includes], src, "-o", out],
                       capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr[:500])
    return open(out).read()


def splice(ll):
    """What the engine does to a module under the flag, minus the rename."""
    probes.check_store_instrumentation(ll)
    ll, st = probes.splice_access_checks(ll, 0)
    ll, _, k = probes.interpose_bulk_memory_checked(ll, 0)
    st["range_checks"] = k
    return ll, st


def refused(ll, what):
    try:
        splice(ll)
    except probes.SpliceError as e:
        return str(e)
    return None


work = tempfile.mkdtemp(prefix="vp_parity_")


def c_module(name, body):
    p = os.path.join(work, name + ".c")
    open(p, "w").write("#include <stdint.h>\n#include <string.h>\n#include <stddef.h>\n" + body)
    return emit(p, work, name)


print("[shapes the splice must refuse]")
r = refused(c_module("fp80", "long double f(const char *p){ return *(const long double *)p; }"),
            "x86_fp80")
check(r is not None and "unknown width" in r, f"an x86_fp80 load is refused: {r}")
r = refused(c_module("vec", "typedef long long v4 __attribute__((vector_size(32)));\n"
                            "v4 f(const char *p){ return *(const v4 *)p; }"), "vector")
check(r is not None and ("unknown width" in r or "undo log" in r),
      f"a vector load or store is refused: {r}")
r = refused(c_module("atom", "int f(int *p){ return __atomic_load_n(p, __ATOMIC_SEQ_CST); }"),
            "atomic")
check(r is not None and "atomic" in r, f"an atomic load is refused: {r}")
r = refused(c_module("asm", "int f(const char *p){ __asm__ volatile(\"\" ::: \"memory\"); return p[0]; }"),
            "asm")
check(r is not None and "asm" in r, f"inline asm is refused: {r}")
r = refused(c_module("nosan", "__attribute__((no_sanitize(\"coverage\"))) int g(const char *p){ return p[4]; }\n"
                              "int f(const char *p){ return g(p); }"), "nosanitize")
check(r is not None and "disables instrumentation" in r,
      f"a function with instrumentation switched off is refused: {r}")
# a store without its callback, with the attribute stripped so only the pairing can see it
ll = c_module("nosan2", "__attribute__((no_sanitize(\"coverage\"))) int g(char *p){ p[4] = 1; return 0; }\n"
                        "int f(char *p){ return g(p); }")
ll = ll.replace("nosanitize_coverage", "")
r = refused(ll, "unpaired")
check(r is not None and "undo log does not see" in r,
      f"a store without its coverage callback is refused on its own: {r}")

print("\n[shapes the splice must check]")
ll = c_module("spill", "int f(const char *p, size_t i){ const char *q = p; return q[i]; }")
t, st = splice(ll)
body = probes._fn_body(t, "f")
# Every access, the frame's own slots included: two parameter spills, the store
# and reload of q, the reload of p and i, and the byte read through q.
check(st["per_fn"]["f"] == 7 and body.count("@vp_bound_check_w(") == 7,
      f"the load through the reloaded pointer is checked, and so is the spill slot "
      f"({st['per_fn']['f']} check(s) in f)")
ll = c_module("cexpr", "static char tbl[8]; struct G { int a; char b[4]; } g;\n"
                       "int f(const char *p){ tbl[3] = p[0]; g.b[1] = tbl[2]; g.a = 7; return g.a; }")
t, st = splice(ll)
check(st["per_fn"]["f"] == 8,
      f"constant-expression addresses are checked, never skipped ({st['per_fn']['f']} checks "
      f"for 2 loads and 3 stores at globals, the read of p, and p's spill and reload)")
ll = c_module("bulk", "int f(const char *p){ char tmp[16]; memcpy(tmp, p, 16); return tmp[0]; }")
t, st = splice(ll)
check(st["range_checks"] == 2 and "@vp_bound_check_range(i32 0, i8*" in t
      and "@vp_cov_memcpy(" not in t,
      f"both ranges of a memcpy into a local are checked and the write into the local "
      f"stays out of the log ({st['range_checks']} range checks)")
ll = c_module("bulk2", "void f(char *p, const char *q){ memcpy(p, q, 4); }")
t, st = splice(ll)
check(st["range_checks"] == 2 and "@vp_cov_memcpy(" in t,
      f"both ranges of a memcpy between non-locals are checked and the write is logged "
      f"({st['range_checks']} range checks)")
ll = c_module("sel", "static const char z[4]; int f(const char *p, int s){ const char *q = s ? z : p; return q[1]; }")
t, st = splice(ll)
check(st["per_fn"]["f"] == 7, f"a load through a select is checked, with the frame's six "
                             f"slot accesses ({st['per_fn']['f']} checks)")
ll = c_module("ptr2ptr", "int f(const char **pp, size_t n){ const char *p = *pp; return p[n]; }")
t, st = splice(ll)
check(st["per_fn"]["f"] == 8, f"the pointer load and the byte load are both checked, with "
                             f"the frame's six slot accesses ({st['per_fn']['f']} checks)")
ll = c_module("wr", "void f(char *p, size_t n){ *(uint32_t *)(p + n - 1) = 1; }")
t, st = splice(ll)
check(st["per_fn"]["f"] == 5 and probes._fn_body(t, "f").count("i64 4)") == 1
      and probes._fn_body(t, "f").count("i64 8)") == 4,
      f"a 4-byte store is checked with width 4, and the four 8-byte slot accesses with 8 "
      f"({st['per_fn']['f']} checks)")

# An index into a local array laundered so the runtime address is the sink's. Every
# access is checked, so the count is the same as for the honest read of p[i].
ll = c_module("launder", "int f(const char *p, size_t i){ char sh[16]; uintptr_t b = (uintptr_t)sh; "
                         "return sh[(uintptr_t)p - b + i]; }")
t, st = splice(ll)
body = probes._fn_body(t, "f")
check(st["per_fn"]["f"] == 7 and body.count("@vp_bound_check_w(") == 7,
      f"a read through a local-array index rebuilt from the sink address is checked "
      f"({st['per_fn']['f']} checks, the frame's six slot accesses and the read)")
ll = c_module("launderw", "void f(char *p, size_t i){ char sh[16]; uintptr_t b = (uintptr_t)sh; "
                          "sh[(uintptr_t)p - b + i] = 1; }")
t, st = splice(ll)
check(st["per_fn"]["f"] == 7,
      f"a store through the same laundered index is checked ({st['per_fn']['f']} checks)")

print("\n[per-function check counts on every strntol candidate, pinned]")
target = os.path.join(L.TARGETS, "strntol")
table = {}
for f in sorted(os.listdir(target)):
    if not f.endswith(".c"):
        continue
    ll = emit(os.path.join(target, f), work, f[:-2], includes=[target])
    try:
        _, st = splice(ll)
        table[f] = {"per_fn": st["per_fn"], "range_checks": st["range_checks"]}
    except probes.SpliceError as e:
        table[f] = {"refused": str(e).split(":")[0]}
if "--update" in sys.argv:
    json.dump(table, open(PIN, "w"), indent=1, sort_keys=True)
    print(f"  wrote {os.path.basename(PIN)} for {len(table)} files")
else:
    pinned = json.load(open(PIN)) if os.path.exists(PIN) else {}
    for f, got in table.items():
        want = pinned.get(f)
        check(want == got, f"{f}: {got if want != got else 'as pinned'}"
                           + (f" (pinned {want})" if want != got else ""))
    check(set(pinned) == set(table),
          f"every candidate in strntol is pinned ({len(table)} files)")

print("\n[a tainted pointer stored anywhere inside a global is an escape]")
# clang -O0 -g spells the destination three ways: a bare global, a constant
# expression into an aggregate, and an SSA address computed by a variable index.
# All three reach a helper that takes no argument, so all three must be reported.
SHAPES = {
    "scalar":   "static const char *g; static int h(void){return g[3];}\n"
                "int f(const char *p, unsigned n){ g = p; return h(); }\n",
    "array":    "static const char *g[2]; static int h(void){return g[0][3];}\n"
                "int f(const char *p, unsigned n){ g[0] = p; return h(); }\n",
    "field":    "struct H { int k; const char *q; }; static struct H g; static int h(void){return g.q[3];}\n"
                "int f(const char *p, unsigned n){ g.q = p; return h(); }\n",
    "index":    "static const char *g[2]; static int i; static int h(void){return g[0][3];}\n"
                "int f(const char *p, unsigned n){ g[i] = p; return h(); }\n",
    "control":  "static int h(const char *q){return q[3];}\n"
                "int f(const char *p, unsigned n){ return h(p); }\n",
}
gtmp = tempfile.mkdtemp(prefix="vp_gstash_")
try:
    for shape, src in SHAPES.items():
        c = os.path.join(gtmp, shape + ".c")
        with open(c, "w") as fh:
            fh.write(src)
        r = subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", "-w", c, "-o", "-"],
                           capture_output=True, text=True, check=True)
        kinds = [k for k, _ in probes.taint_escapes(r.stdout, "f", 0)]
        if shape == "control":
            check("store to global" not in kinds and any(k.startswith("call ") for k in kinds),
                  f"a pointer handed to the helper as an argument is a call escape, not a store: {kinds}")
        else:
            check("store to global" in kinds, f"{shape}: the stash is reported as a store to a global: {kinds}")
finally:
    shutil.rmtree(gtmp, ignore_errors=True)

print("\n[every call shape names its callee, or is read as indirect]")
for line, want in [
    ("  %7 = call i32 (i8*, ...) %6(i8* noundef %5, i64 noundef %8), !dbg !30", True),
    ("  %c = call i32 (i8*, i64) bitcast (i32 (...)* @peek to i32 (i8*, i64)*)(i8* noundef %5, i64 noundef %8)", True),
    ("  %c = call i32 bitcast (i32 (...)* @peek to i32 (i8*, i64)*)(i8* %5, i64 %8)", True),
    ("  %c = call i32 (i8*, ...) @printf(i8* %s)", False),
    ("  call void @llvm.memcpy.p0i8.p0i8.i64(i8* %d, i8* bitcast ({ i32, i32 }* @g to i8*), i64 8, i1 false)", False),
]:
    check(probes._is_indirect_call(line) == want, f"indirect={want}: {line.strip()[:70]}")

print("\n[the sink pointer leaving the function, in shapes the rules once missed]")
ESCAPE_SHAPES = {
    "varargs fp":  "static int h(const char *q, unsigned i){return q[i];}\n"
                   "static int (*fp)(const char *, ...) = (int (*)(const char *, ...))h;\n"
                   "int f(const char *p, unsigned n){ return fp(p, n); }\n",
    "K&R callee":  "int peek();\nint f(const char *p, unsigned n){ return peek(p, n); }\n",
    "slot address": "static int peek2(const char **pp, unsigned i){ return (*pp)[i]; }\n"
                    "int f(const char *p, unsigned n){ const char *vq = p; volatile int t = peek2(&vq, n); return t; }\n",
}
etmp = tempfile.mkdtemp(prefix="vp_esc_")
try:
    for shape, src in ESCAPE_SHAPES.items():
        c = os.path.join(etmp, "s.c")
        with open(c, "w") as fh:
            fh.write(src)
        r = subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", "-w", c, "-o", "-"],
                           capture_output=True, text=True, check=True)
        kinds = [k for k, _ in probes.taint_escapes(r.stdout, "f", 0)]
        check(any(k.startswith(("call ", "indirect call", "container address handed to")) for k in kinds),
              f"{shape}: the escape is reported: {kinds}")
    # a cast to a named struct type must not lose the taint: the read gets its check
    c = os.path.join(etmp, "w.c")
    with open(c, "w") as fh:
        fh.write("struct wrap { char c[1]; };\n"
                 "int f(const char *p, unsigned n){ volatile int t = ((const struct wrap *)p)->c[n]; return t; }\n")
    r = subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", "-w", c, "-o", "-"],
                       capture_output=True, text=True, check=True)
    spliced = probes.splice_bound_checks(r.stdout, "f", arg_index=0, variant=0)
    check(spliced.count("@vp_bound_check(") >= 1 and not probes.taint_escapes(r.stdout, "f", 0),
          f"a read through a cast to a named struct keeps its bound check: {spliced.count('@vp_bound_check(')} check(s)")
finally:
    shutil.rmtree(etmp, ignore_errors=True)

print("\n[block ids are the same in every process]")
# A label's id is the same bitcode from every run, whatever the hash seed of the process.
ids = {subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import probes; "
                       "print(probes._block_id('if.then'), probes._block_id('while.body'))", L.COMMON],
                      env={**os.environ, "PYTHONHASHSEED": seed}, capture_output=True, text=True).stdout.strip()
       for seed in ("1", "2", "random")}
check(len(ids) == 1 and "" not in ids, f"a named block gets one id under every hash seed: {ids}")

print("\n[a bulk-memory operand that is a constant expression]")
# The argument list has parentheses and commas of its own; the interposed call must
# carry all three operands whole, in both variants.
line = ("  call void @llvm.memcpy.p0i8.p0i8.i64(i8* align 4 %d, i8* noalias bitcast "
        "({ i32, i32 }* @g to i8*), i64 8, i1 false), !dbg !7")
mod = "define void @f() {\n" + line + "\n  ret void\n}\n"
want = "call void @vp_cov_memcpy(i8* %d, i8* bitcast ({ i32, i32 }* @g to i8*), i64 8), !dbg !7"
out, n = probes.interpose_bulk_memory(mod)
check(n == 1 and want in out, f"interpose_bulk_memory keeps the operands whole: {[l for l in out.split(chr(10)) if 'vp_cov' in l]}")
out, _, k = probes.interpose_bulk_memory_checked(mod, 0)
check("bitcast ({ i32, i32 }* @g to i8*), i64 8" in out, f"the checked variant does too: {[l for l in out.split(chr(10)) if 'bitcast' in l]}")

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + '; '.join(fails)} ({len(fails)} failures)")
sys.exit(1 if fails else 0)
