#!/usr/bin/env python3
"""A callee-return leaf F uses only through a zero/nonzero test is a predicate, so the honest domain is
{0,1}; the other values of its leaf bytes are behaviourally identical to 1 and only inflate the counts. The tool
derives the bound from F's own IR and emits it as a vp_domain_rule klee_assume, as count_bounds does for a count
beside an array. A leaf F reads as a number, an index or a magnitude comparison is not bounded.

  A match or compare callee used only as `if (...)` has a 4-byte return leaf that would range over 2^32 values and
  add violating inputs; bounded to {0,1} those inputs are gone. A loop bound and a length are not predicates and
  stay for the source-cited path.

Needs clang-14 for the compile check (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize as M                                                 # noqa: E402
import harness_check as HC                                              # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

BODY = [
    "%r = call i32 @pred(i8* %x)",
    "%c = icmp ne i32 %r, 0",
    "br i1 %c, label %t, label %f",
    "%n = call i64 @len(i8* %y)",
    "%g = getelementptr inbounds i8, i8* %b, i64 %n",
    "%e = call i32 @eqpred(i8* %z)",
    "%c2 = icmp eq i32 %e, 0",
    "br i1 %c2, label %t, label %f",
    "%w = call i32 @wide(i8* %q)",
    "%c3 = icmp ult i32 %w, 5",
    "%d = call i32 @disc(i8* %p)",
    "call void @sink()",
]
SSA = ("declare i32 @pred(i8*)\ndeclare i64 @len(i8*)\ndeclare i32 @eqpred(i8*)\n"
       "declare i32 @wide(i8*)\ndeclare i32 @disc(i8*)\n")
fns = {"F": ([], BODY, {}, {})}

print("[the predicate test on F's IR]")
check("a return used only as `!= 0` is a predicate", M._predicate_return(BODY, "pred"))
check("a return used only as `== 0` is a predicate", M._predicate_return(BODY, "eqpred"))
check("a return used as an index is not a predicate", not M._predicate_return(BODY, "len"))
check("a return in a magnitude comparison (ult) is not a predicate", not M._predicate_return(BODY, "wide"))
check("a discarded return is not a predicate (never invents a 1)", not M._predicate_return(BODY, "disc"))

print("\n[ret_bounds picks the predicate leaves only, bound {0,1}]")
leaves = [("ret", nm, 10, 4) for nm in ("pred", "len", "eqpred", "wide", "disc")]
rb = M.ret_bounds(fns, None, "F", leaves, SSA)
got = {b["callee"]: b for b in rb}
check("pred and eqpred are bounded, nothing else", set(got) == {"pred", "eqpred"}, str(sorted(got)))
check("the bound is {0,1} (max 1), width 4, rule predicate",
      all(got[n]["max"] == 1 and got[n]["width"] == 4 and got[n]["rule"] == "predicate" for n in got))

print("\n[the emitted assume is a draft domain rule, so the lock admits it]")
emitted = ('    { unsigned long long vp_rv = 0; memcpy(&vp_rv, vp_ret_pred, 4); '
           'klee_assume(vp_rv <= 1ULL); } /* vp_domain_rule: pred predicate */')
draft = "void vp_harness_setup(void){\n" + emitted + "\n}\nint vp_harness_call(void){return 0;}\n"
agent = draft
out = HC.locked_check(draft, agent, "F")
check("locked_check does not flag the kept domain rule", not any("DOMAIN" in x for x in out), str(out))
check("the emitted assume is one of the harness's assumes",
      any("vp_rv <= 1ULL" in a for a in HC.assumes(draft)))
out2 = HC.locked_check("void vp_harness_setup(void){}\nint vp_harness_call(void){return 0;}\n", agent, "F")
check("an assume the draft does not carry is still flagged (the lock is unchanged)",
      any("DOMAIN" in x for x in out2))

print("\n[the emitted C snippet compiles and the assume is a no-op natively]")
cc = shutil.which("clang-14") or shutil.which("cc")
if cc:
    d = tempfile.mkdtemp(prefix="vp_predicate_return_leaf_")
    open(f"{d}/t.c", "w").write(
        "#include <string.h>\nstatic unsigned char vp_ret_pred[8];\n"
        "void klee_assume(unsigned long c){ (void)c; }\n"
        "int main(void){ vp_ret_pred[0]=1;\n" + emitted + "\n return 0; }\n")
    r = subprocess.run([cc, "-O0", "-o", f"{d}/t", f"{d}/t.c"], capture_output=True, text=True)
    check("the snippet compiles", r.returncode == 0, r.stderr[-300:])
    if r.returncode == 0:
        check("it runs (klee_assume weak/no-op natively)", subprocess.run([f"{d}/t"]).returncode == 0)
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skip: no C compiler")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
