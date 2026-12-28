#!/usr/bin/env python3
"""test_stubs.py -- what the engine stands in, and what a call may leave the module for.

A function the module declares and never defines gets a typed, zero-returning stub;
the allocator and an abort are the engine's own and get none. Neither is an escape
of the access check: a stub touches nothing, and the engine models the rest.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import stubs, probes                                                               # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

LL = """%struct.ctx = type { i32 }
declare dso_local i32 @other_tu(%struct.ctx* noundef, i64 noundef) #1
declare i8* @strdup(i8* noundef)
declare void @free(i8*)
declare i32 @printf(i8* noundef, ...)
declare void @abort()
declare void @klee_assume(i64)
declare void @cb(i32)
define dso_local i32 @f(i32 %a) {
entry:
  %p = call i8* @strdup(i8* null)
  call void @free(i8* %p)
  %r = call i32 @other_tu(%struct.ctx* null, i64 0)
  call void @cb(i32 0)
  call void @abort()
  ret i32 %r
}
"""
print("[what is stood in]")
und = stubs.undefined_functions(LL, exclude=("cb",))
check("the program's own callees and libc routines the engine does not model are stood in", und == ["other_tu", "strdup", "printf"], str(und))
ir = stubs.ir_stubs(LL, und)
check("a stub is typed from its declaration, a pointer returns null, a variadic stays variadic",
      "define i32 @other_tu(%struct.ctx* noundef, i64 noundef)" in ir and "ret i8* null" in ir and "@printf(i8* noundef, ...)" in ir
      and "%struct.ctx = type opaque" in ir, ir)
print("[what a call may leave the module for]")
esc, counts = probes.module_escapes(LL, ("cb",), stubs.not_escapes(LL, ("cb",)))
check("neither a stubbed callee, nor the allocator, nor an abort, nor a harness callback is an escape", esc == [] and counts == {"cb": 1}, str((esc, counts)))
esc2, _ = probes.module_escapes(LL, ("cb",), ())
check("without the stubs they would be, so the pass is what makes them not", sorted(k for k, _ in esc2) == ["call abort", "call free", "call other_tu", "call strdup"], str(esc2))
print("\n[a libc stand-in is the engine's, so the two versions may differ over it]")
check("shim_ names, the allocator, klee and vp names are the engine's",
      all(stubs.engine_provided(n) for n in ("shim_memcmp", "shim_strlen", "malloc", "free",
                                             "klee_assume", "vp_track", "__asan_report_load1")),
      "one of them was read as the program's")
check("a name of the program under test is not",
      not any(stubs.engine_provided(n) for n in ("rec_kind", "parse_tlv", "get_next_item")))

print("\n[a byte-order conversion is itself, not zero, in both stub units]")
import shutil as _sh, subprocess as _sp, tempfile as _tf
BO = "declare zeroext i16 @ntohs(i16 noundef zeroext)\ndeclare i32 @ntohl(i32 noundef)\n"
for kind, unit in (("zero", stubs.ir_stubs(BO, ["ntohs", "ntohl"])),
                   ("replay", stubs.ir_stubs_replay(BO, ["ntohs", "ntohl"], ["ntohs"]))):
    ok = "llvm.bswap.i16" in unit and "llvm.bswap.i32" in unit and "@vp_rr_ret" not in unit
    if ok and _sh.which("llvm-as-14"):
        d = _tf.mkdtemp(); open(d + "/u.ll", "w").write(unit)
        ok = _sp.run(["llvm-as-14", d + "/u.ll", "-o", d + "/u.bc"], capture_output=True).returncode == 0
    check("ntohs and ntohl swap their bytes (%s unit), and it assembles" % kind, ok, unit)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
