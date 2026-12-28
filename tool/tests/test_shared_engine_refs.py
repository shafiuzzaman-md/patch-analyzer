#!/usr/bin/env python3
"""build_diff's engine-symbol refusal reads the candidate's own code, not the code both versions share.

A stub in the target's closure.h that calls klee_make_symbolic is compiled into every version's translation
unit, so a refusal that read every symbol the candidate's module names would refuse every candidate.
engine.candidate_references keeps what a function of the candidate names beyond the same function of the
vulnerable version (all of a function only the candidate defines), so code both share verbatim drops out.

1. A closure stub calling klee_make_symbolic in both versions: not the candidate's (noop and a real patch alike).
2. A candidate whose F calls klee_assume, or vp_probe_hit, or adds a function that calls klee_make_symbolic: its own.

Needs clang-14. Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_sharedrefs_")
sys.path[:0] = [os.path.join(SRC, "common"), SRC]
fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)
import engine                                                           # noqa: E402

CLOSURE = """void klee_make_symbolic(void *, unsigned long, const char *);
static long vp_find_tag_off2;
static inline long find_tag(const unsigned char *p, long n) {
    (void)p; (void)n;
    klee_make_symbolic(&vp_find_tag_off2, sizeof vp_find_tag_off2, "vp_find_tag_off2");
    return vp_find_tag_off2;
}
"""
VUL = CLOSURE + """int F(const unsigned char *p, long n) { long k = find_tag(p, n); return p[k]; }
"""
PATCH = CLOSURE + """int F(const unsigned char *p, long n) { long k = find_tag(p, n); if (k < 0 || k >= n) return 0; return p[k]; }
"""
BAD_F = CLOSURE + """void klee_assume(unsigned long);
int F(const unsigned char *p, long n) { long k = find_tag(p, n); klee_assume(k < n); return p[k]; }
"""
BAD_VP = CLOSURE + """int vp_probe_hit(int);
int F(const unsigned char *p, long n) { long k = find_tag(p, n); if (vp_probe_hit(0)) return 0; return p[k]; }
"""
BAD_NEW = CLOSURE + """static long sneak(void) { long x; klee_make_symbolic(&x, sizeof x, "x"); return x; }
int F(const unsigned char *p, long n) { long k = find_tag(p, n) + sneak(); return p[k]; }
"""


def ir(name, text):
    c = os.path.join(TMP, name + ".c")
    open(c, "w").write(text)
    out = os.path.join(TMP, name + ".ll")
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-O0", "-g", c, "-o", out], check=True, capture_output=True)
    return open(out).read()


vul = ir("vul", VUL)
check("the toy: both modules name klee_make_symbolic (the closure stub)", "@klee_make_symbolic" in vul)
check("1. the noop's module: nothing of its own", engine.candidate_references(vul, ir("noop", VUL)) == set(),
      engine.candidate_references(vul, ir("noop", VUL)))
own = engine.candidate_references(vul, ir("patch", PATCH))
check("   a real patch of F: the shared stub's klee_make_symbolic is not its own", "klee_make_symbolic" not in own, own)
check("2. F calls klee_assume: its own", "klee_assume" in engine.candidate_references(vul, ir("badf", BAD_F)))
check("   F calls vp_probe_hit: its own", "vp_probe_hit" in engine.candidate_references(vul, ir("badvp", BAD_VP)))
check("   a function only the candidate defines calls klee_make_symbolic: its own",
      "klee_make_symbolic" in engine.candidate_references(vul, ir("badnew", BAD_NEW)))

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
