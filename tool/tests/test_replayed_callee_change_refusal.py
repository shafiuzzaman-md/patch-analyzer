#!/usr/bin/env python3
"""A candidate is refused for changing a replayed callee only when it changes one. F calls a callee the
module defines and an undefined one, both replayed, the undefined one as a leaf. The redirect rewrites the
leaf's call inside the defined callee in the vulnerable module, and the comparison with the candidate's
definition allows for that.

Ends with ALL TESTS PASSED.
"""
import os, sys, re, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import stubs, engine, capture                    # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


LL = """declare i64 @rd(i8* noundef, i64 noundef)
declare i8* @malloc(i64)
define internal i8* @alloc_and_read(i64 noundef %0) #0 !dbg !5 {
entry:
  %m = call i8* @malloc(i64 %0)
  %r = call i64 @rd(i8* noundef %m, i64 noundef %0), !dbg !7
  ret i8* %m
}
define dso_local i32 @f(i64 noundef %a) #0 {
entry:
  %b = call i8* @alloc_and_read(i64 %a)
  %n = call i64 @rd(i8* noundef %b, i64 noundef 4)
  %t = trunc i64 %n to i32
  ret i32 %t
}
"""
TMP = tempfile.mkdtemp(prefix="vp_test_replayed_callee_change_refusal_")
H = os.path.join(TMP, "harness.c")
with open(H, "w") as fh:
    # rd's recorded return is an input of F: the harness defines its leaf, and the module only declares rd
    fh.write('const char vp_rr_names[] = "alloc_and_read,rd";\n'
             'unsigned long long vprr__rd(void *vp_p0, unsigned long long vp_p1) { return vp_rr_ret(1); }\n')
T = types.SimpleNamespace(function="f", harness_callbacks=(), directory=TMP, frontier=False)

print("[the case]")
names = stubs.replay_names_in_sources([H])
red, chosen = engine.replay_redirect(T, LL, H)
body = lambda ll, n: re.search(r'^define[^\n]*@' + n + r'\(.*?^\}', ll, re.M | re.S).group(0)
check("both callees are replayed", names == ["alloc_and_read", "rd"] and chosen == ["alloc_and_read", "rd"],
      (names, chosen))
check("the callee the module only declares is redirected inside the callee it defines",
      "@vprr__rd(" in body(red, "alloc_and_read") and "@vprr__rd(" in body(red, "f"), body(red, "alloc_and_read"))
check("so the redirected definition is not the compiled one",
      engine.replayed_changed(red, LL, chosen) == ["alloc_and_read"])

print("\n[both versions redirected]")
cnd = LL.replace("%t = trunc i64 %n to i32", "%u = add i64 %n, 1\n  %t = trunc i64 %u to i32").replace("!dbg !7", "!dbg !9")
try:
    v2, c2 = engine.replay_redirect_both(T, LL, cnd, H)
    err = None
except engine.BuildError as e:
    v2 = c2 = None
    err = str(e)
check("a candidate that changes F alone is not refused", err is None, err)
check("and both modules are redirected alike",
      v2 is not None and v2 == red and "@vprr__rd(" in body(c2, "alloc_and_read")
      and "@vprr__alloc_and_read(" in body(c2, "f") and "%u = add i64 %n, 1" in body(c2, "f"))
bad = LL.replace("%m = call i8* @malloc(i64 %0)", "%m = call i8* @malloc(i64 8)")
try:
    engine.replay_redirect_both(T, LL, bad, H)
    err = None
except engine.BuildError as e:
    err = str(e)
check("a candidate that changes the replayed callee is refused, naming it",
      err is not None and "['alloc_and_read']" in err and "cannot be measured" in err, err)

print("\n[the capture builds through the compiler's crashes]")
n = []


def build():
    n.append(1)
    return ("failed", "Stack dump:") if len(n) < 6 else ("ok", "")


check("a build that crashes five times is built a sixth", capture.build_through_crashes(build)[0] == "ok" and len(n) == 6, len(n))
n.clear()
check("and one that keeps crashing ends as failed",
      capture.build_through_crashes(lambda: (n.append(1), ("failed", "Stack dump:"))[1])[0] == "failed"
      and len(n) == capture.CRASH_BUILDS)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
