#!/usr/bin/env python3
"""A stub for a callee whose return type has spaces of its own is well-formed IR.

llvm-as-14 for the IR (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402,F401
import stubs                                                            # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


rt = getattr(stubs, "ret_type", None)
check("stubs.ret_type exists", rt is not None)
if rt:
    for words, want in ((["i32"], "i32"), ([], "void"), (["%struct.s*"], "%struct.s*"),
                        (["void", "(%struct.bfd*)*"], "void (%struct.bfd*)*"),
                        (["i8*", "(i8*,", "i32)*"], "i8* (i8*, i32)*"),
                        (["{", "i64,", "i64", "}"], "{ i64, i64 }"),
                        (["<2", "x", "float>"], "<2 x float>"),
                        (["[2", "x", "i8]*"], "[2 x i8]*"),
                        (["{", "i64,", "i64", "}", "(i8*)*"], "{ i64, i64 } (i8*)*"),
                        (["align", "8", "i8*"], "i8*"),
                        (["i32", "(...)*"], "i32 (...)*")):
        check(f"ret_type {' '.join(words) or '(none)'}", rt(words) == want, repr(rt(words)))

LL = ("%struct.bfd = type { i32 }\n"
      "declare hidden void (%struct.bfd*)* @fp_ret(%struct.bfd* noundef) #2\n"
      "declare dso_local { i64, i64 } @agg_ret(i32 noundef)\n"
      "declare <2 x float> @vec_ret(i32 noundef)\n"
      "declare noundef i32 @int_ret(i8* noundef)\n"
      "declare void @void_ret(i8* noundef)\n")
NAMES = ["fp_ret", "agg_ret", "vec_ret", "int_ret", "void_ret"]


def assembles(text, tag):
    if not shutil.which("llvm-as-14"):
        print(f"  skip: llvm-as-14 absent ({tag})")
        return
    d = tempfile.mkdtemp()
    p = os.path.join(d, "s.ll")
    open(p, "w").write(text)
    r = subprocess.run(["llvm-as-14", p, "-o", os.path.join(d, "s.bc")], capture_output=True, text=True)
    check(f"{tag} assembles", r.returncode == 0, r.stderr[:300])
    shutil.rmtree(d, ignore_errors=True)


out = stubs.ir_stubs(LL, NAMES)
check("ir_stubs: the function-pointer return whole", "define void (%struct.bfd*)* @fp_ret(" in out, out[:300])
check("ir_stubs: its zero is a null of that type", "ret void (%struct.bfd*)* null" in out, out[:300])
check("ir_stubs: the aggregate return whole", "define { i64, i64 } @agg_ret(" in out, out[:400])
check("ir_stubs: the scalar returns as before", "define i32 @int_ret(" in out and "define void @void_ret(" in out)
assembles(out, "ir_stubs")

out = stubs.ir_stubs_replay(LL, NAMES, ["fp_ret", "int_ret"])
check("ir_stubs_replay: the replayed function-pointer return whole",
      "define void (%struct.bfd*)* @fp_ret(" in out and "inttoptr i64 %v to void (%struct.bfd*)*" in out, out[:500])
assembles(out + "declare void @vp_rr_arg(i32, i32, i64, i32)\n" if "@vp_rr_arg" in out and
          "declare void @vp_rr_arg" not in out else out, "ir_stubs_replay")

MOD = (LL + "define i32 @F(%struct.bfd* %b) {\nentry:\n"
       "  %p = call void (%struct.bfd*)* @fp_ret(%struct.bfd* noundef %b)\n"
       "  %a = call { i64, i64 } @agg_ret(i32 noundef 1)\n  ret i32 0\n}\n")
out = stubs.redirect_frontier(MOD, "F", ["fp_ret", "agg_ret"])
check("redirect_frontier: the function-pointer return whole",
      "(%struct.bfd*)* @" in out and "define (%struct.bfd*)*" not in out, out[-600:])
assembles(out, "redirect_frontier")

if fails:
    print(f"{len(fails)} FAILED")
    for f in fails:
        print("  " + f)
    sys.exit(1)
print("ALL TESTS PASSED")
