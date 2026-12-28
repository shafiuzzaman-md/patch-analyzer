#!/usr/bin/env python3
"""attribute_error decides which side an error belongs to from the frames of the
function under test, <fn>_vul or <fn>_patched. The name comes from the caller. A
guess from the first error's innermost frame would name a helper instead, and every
later error in another helper would then go unattributed.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import engine                                                                     # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

def error(*frames):
    """A KLEE error record whose stack is the given frames, innermost first."""
    stack = "\n".join(f"\t#{i:09d} in {f}(...) at x.c:{i}" for i, f in enumerate(frames))
    return f"Error: memory error: out of bound pointer\nFile: x.c\nLine: 1\nStack:\n{stack}\n"

print("[attribution by the function under test's frame]")
in_helper_p = error("shim_digit_patched", "hextoint_patched", "vp_wrap", "main")
in_helper_v = error("shim_strncpy_vul", "hextoint_vul", "vp_wrap", "main")
under_harness = error("shim_digit_vul", "vp_wrap", "main")
check("a helper's fault under the candidate is the candidate's",
      engine.attribute_error(in_helper_p, [], "hextoint", "t", "ptr")[1] == "candidate")
check("a helper's fault under the vulnerable version is the vulnerable version's",
      engine.attribute_error(in_helper_v, [], "hextoint", "t", "ptr")[1] == "vulnerable")
p, _ = engine.attribute_error(in_helper_v, [], "hextoint", "t", "ptr")
check("without a window record the effects are not claimed to agree",
      p.viol_v and not p.viol_p and not p.eq, str(p))
check("a fault under neither frame is unattributed, not guessed",
      engine.attribute_error(under_harness, [], "hextoint", "t", "ptr")[1] == "unattributed")
guessed = engine._guess_fn(in_helper_p)
check("the guess from the first error names the helper, not the function under test",
      guessed == "shim_digit", str(guessed))
check("under that guess the next error, in another helper, would go unattributed",
      engine.attribute_error(in_helper_v, [], guessed, "t", "ptr")[1] == "unattributed")
check("the named function attributes it",
      engine.attribute_error(in_helper_v, [], "hextoint", "t", "ptr")[1] == "vulnerable")

for kind in ("div", "overshift", "assert", "abort", "model", "exec"):
    check(f"a {kind} error in the candidate's frame is not a bound violation",
          engine.attribute_error(in_helper_p, [], "hextoint", "t", kind) == (None, "unattributed"))
check("a memory error in the candidate's frame still is",
      engine.attribute_error(in_helper_p, [], "hextoint", "t", "ptr")[1] == "candidate")

print("\n[a fault off the object before any changed block ran (a stub's null return)]")
off_obj = (error("parse_primitive_patched", "parse_primitive", "vp_harness_call", "main")
           .replace("Stack:", "Info:\n\taddress: 16\nStack:"))
sink = (1000, 2000)
check("off the object, without same_outside, is unattributed as before",
      engine.attribute_error(off_obj, [], "parse_primitive", "t", "ptr", sink)[1] == "unattributed")
p, where = engine.attribute_error(off_obj, [], "parse_primitive", "t", "ptr", sink, True)
check("with the modules the same outside F and no changed block run, it is both versions'",
      where == "shared" and not p.hit and not p.viol_p and p.eq and p.v_ran, str(p))
check("once a changed block ran (vp_reached), it stays unattributed",
      engine.attribute_error(off_obj, [("vp_reached", b"\x01")], "parse_primitive", "t", "ptr",
                             sink, True)[1] == "unattributed")
off_v = off_obj.replace("parse_primitive_patched", "parse_primitive_vul")
check("a fault off the object in the vulnerable version's frame stays unattributed",
      engine.attribute_error(off_v, [], "parse_primitive", "t", "ptr", sink, True)[1] == "unattributed")

print("\n[the modules the same outside the function under test]")
vul = ('source_filename = "vul.c"\n'
       'define i32 @g(i32 %0) #0 !dbg !10 {\n'
       '  call void @llvm.dbg.declare(metadata i32 %0, metadata !30, metadata !DIExpression())\n'
       '  ret i32 %0, !dbg !11\n}\n'
       'define i32 @f(i32 %0) #0 !dbg !12 {\n  ret i32 0, !dbg !13\n}\n'
       'attributes #0 = { noinline }\n!10 = !{}\n')
cnd_f = vul.replace("vul.c", "patched.c").replace("ret i32 0, !dbg !13", "ret i32 1, !dbg !19") \
           .replace("!dbg !11", "!dbg !21").replace("!30", "!31")
check("a change inside f alone, debug metadata renumbered, is the same outside f",
      engine.same_outside(vul, cnd_f, "f"))
cnd_g = vul.replace("ret i32 %0, !dbg !11", "ret i32 1, !dbg !11")
check("a change to another function is not", not engine.same_outside(vul, cnd_g, "f"))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
