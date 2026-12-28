#!/usr/bin/env python3
"""test_replay_defined.py -- a recorded callee the module defines, whose run would leave the
module for zero stubs, is replayed in F like an undefined callee (stubs.replayed_defined,
stubs.redirect_replayed, engine.replay_redirect / replayed_changed).

The case is a static callee of F that calls a function outside the module (a zero stub) and
would die on its null result. The capture records the callee's result and out-parameters, and
the harness replays them in place of the definition.
"""
import os, sys, re, shutil, subprocess, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import stubs                                                                       # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

LL = """declare i32 @ext(i32 noundef)
declare i8* @malloc(i64)
define internal i32 @helper(i32 noundef %0, i32* noundef %1) #0 !dbg !5 {
entry:
  %r = call i32 @ext(i32 %0)
  store i32 %r, i32* %1
  ret i32 %r
}
define internal i32 @pure(i32 noundef %0) #0 {
entry:
  %m = call i8* @malloc(i64 4)
  ret i32 %0
}
define dso_local i32 @f(i32 noundef %a) #0 {
entry:
  %o = alloca i32
  %x = call i32 @helper(i32 %a, i32* %o)
  %y = call i32 @pure(i32 %x)
  ret i32 %y
}
define internal i32 @other(i32 %a) {
entry:
  %x = call i32 @helper(i32 %a, i32* null)
  ret i32 %x
}
"""
print("[which defined callees are replayed]")
ch = stubs.replayed_defined(LL, "f", ["helper", "pure", "ext"])
check("a recorded defined callee reaching a stubbed call is replayed; a self-contained one runs",
      ch == ["helper"], str(ch))
check("a callee reaching only the harness's callbacks runs",
      stubs.replayed_defined(LL, "f", ["helper"], keep=("ext",)) == [])
LLB = LL.replace("%r = call i32 @ext(i32 %0)",
                 "%r = call i32 (i32, ...) bitcast (i32 (...)* @ext to i32 (i32, ...)*)(i32 %0)")
check("a call through a bitcast (an implicitly declared callee) is seen as leaving",
      stubs.leaves_module(LLB, "helper") == ["ext"], str(stubs.leaves_module(LLB, "helper")))
r = stubs.redirect_replayed(LL, "f", ch)
fbody = re.search(r'^define dso_local i32 @f\(.*?^\}', r, re.M | re.S).group(0)
obody = re.search(r'^define internal i32 @other\(.*?^\}', r, re.M | re.S).group(0)
check("F's call goes to the replay, declared with the definition's signature",
      "@vprr__helper(i32 %a, i32* %o)" in fbody
      and "declare i32 @vprr__helper(i32 noundef, i32* noundef)" in r, r)
check("other functions' calls and the definition itself are untouched",
      "@helper(i32 %a, i32* null)" in obody and "define internal i32 @helper(" in r)
st = stubs.ir_stubs_replay(r + '\n@vp_rr_names = constant [11 x i8] c"ext,helper\\00"\n',
                           stubs.undefined_functions(r), ["ext", "helper"])
check("the replay stub of the redirected callee takes its index in vp_rr_names",
      re.search(r'define i32 @vprr__helper\(.*?call i64 @vp_rr_ret\(i32 1\)', st, re.S) is not None, st)

print("\n[a candidate that changes a replayed callee is refused]")
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import engine                                                                     # noqa: E402
cnd = LL.replace("store i32 %r, i32* %1", "store i32 0, i32* %1")
check("a changed body is reported", engine.replayed_changed(LL, cnd, ["helper"]) == ["helper"])
check("metadata and string numbering alone are not a change",
      engine.replayed_changed(LL, LL.replace("!dbg !5", "!dbg !9"), ["helper"]) == [])

print("\n[native: F returns the recorded result, not the stub's zero]")
cc = shutil.which("clang-14")
if not cc:
    print("  skip: no clang-14")
else:
    d = tempfile.mkdtemp(prefix="vp_rrdef_")
    open(f"{d}/m.c", "w").write(
        "int ext(int);\nstatic int helper(int a, int *o) { int r = ext(a); *o = r; return r + 1; }\n"
        "int f(int a) { int o = 0; int x = helper(a, &o); return x * 10 + o; }\n")
    open(f"{d}/h.c", "w").write(
        '#include <stdio.h>\n#include <string.h>\nconst char vp_rr_names[] = "helper";\n'
        "unsigned long long vp_rr_ret(int c) { return 7; }\n"
        "void vp_rr_out(int c, int a, void *p) { if (a == 1 && p) { int v = 3; memcpy(p, &v, 4); } }\n"
        'int f(int);\nint main(void) { printf("%d\\n", f(1)); return 0; }\n')
    subprocess.run([cc, "-O0", "-S", "-emit-llvm", f"{d}/m.c", "-o", f"{d}/m.ll"], check=True)
    ll = open(f"{d}/m.ll").read()
    ch = stubs.replayed_defined(ll, "f", stubs.replay_names_in_sources([f"{d}/h.c"]))
    open(f"{d}/m2.ll", "w").write(stubs.redirect_replayed(ll, "f", ch))
    res, names = stubs.link_native([cc, "-O0", f"{d}/m2.ll", f"{d}/h.c", "-o", f"{d}/a.out"],
                                   [stubs.redirect_replayed(ll, "f", ch)], f"{d}/stubs",
                                   lambda c: subprocess.run(c, capture_output=True, text=True))
    out = subprocess.run([f"{d}/a.out"], capture_output=True, text=True).stdout.strip() if res.returncode == 0 else res.stderr[-400:]
    check("helper is replayed: 7 * 10 + 3", ch == ["helper"] and out == "73", f"{ch} {out}")
    shutil.rmtree(d, ignore_errors=True)

print("\nFAILED: " + ", ".join(fails) if fails else "\nall passed")
sys.exit(1 if fails else 0)
