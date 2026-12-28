#!/usr/bin/env python3
"""external_calls names the callees whose effects the observation cannot see. An LLVM
intrinsic acts through its result, so clang -g's llvm.dbg.declare for a local the
patch adds, or the llvm.*.with.overflow behind an overflow-checking builtin, must not
be reported as an unobserved call; the intrinsics that act outside the write set, and
any declared external function, still are.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import engine, probes                                                             # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

def module(*calls):
    decls = "\n".join(f"declare void @{c}()" for c in calls)
    body = "\n".join(f"  call void @{c}()" for c in calls)
    return f"{decls}\ndefine i32 @f(i32 %a) {{\nentry:\n{body}\n  ret i32 %a\n}}\n"

print("[external_calls on hand-written IR]")
seen = engine.external_calls(module("llvm.dbg.declare", "llvm.dbg.value", "llvm.lifetime.start.p0i8",
                                    "llvm.sadd.with.overflow.i32", "llvm.memcpy.p0i8.p0i8.i64"), "f")
check("debug, lifetime, overflow and memcpy intrinsics are observed through their effects",
      seen == set(), str(seen))
seen = engine.external_calls(module("llvm.trap", "llvm.va_start", "llvm.stacksave"), "f")
check("intrinsics that act outside the write set are still reported",
      seen == {"llvm.trap", "llvm.va_start", "llvm.stacksave"}, str(seen))
seen = engine.external_calls(module("puts", "vp_prune", "klee_assume", "__sanitizer_cov_trace_pc"), "f")
check("a declared external function is reported; the tool's own hooks are not",
      seen == {"puts"}, str(seen))
seen = engine.external_calls(module("vp_harness_setup", "vp_helper"), "f")
check("a vp_-prefixed function the runtime does not define is reported",
      seen == {"vp_harness_setup", "vp_helper"}, str(seen))
seen = engine.external_calls(module("memcpy", "memmove", "memset"), "f")
check("a direct call to a libc bulk-memory function is reported; only the intrinsic is interposed",
      seen == {"memcpy", "memmove", "memset"}, str(seen))
check("a function the module defines rather than declares is not an external call",
      engine.external_calls("define void @g() {\n  ret void\n}\ndefine i32 @f() {\n  call void @g()\n  ret i32 0\n}\n", "f") == set())

print("\n[an event before every call that leaves the module]")
ll = ("declare i32 @puts(i8*)\ndeclare void @vp_prune(i32)\ndeclare void @klee_assume(i64)\n"
      "declare void @llvm.dbg.declare(metadata, metadata, metadata)\n"
      "declare void @__sanitizer_cov_trace_pc()\n"
      "define void @g() {\n  ret void\n}\n"
      "define i32 @f(i8* %s, i32 (i8*)* %fp) {\nentry:\n"
      "  call void @__sanitizer_cov_trace_pc()\n  call void @llvm.dbg.declare(metadata i8* %s, metadata !1, metadata !2)\n"
      "  %a = call i32 @puts(i8* %s)\n  call void @g()\n  call void @vp_prune(i32 1)\n  call void @klee_assume(i64 1)\n"
      "  %b = call i32 %fp(i8* %s)\n  ret i32 %a\n}\n")
out, n = probes.splice_call_events(ll)
import zlib
pid = zlib.crc32(b"puts") & 0x7fffffff
check("the external call and the indirect call are events, nothing else is",
      n == 2 and f"call void @vp_call_event(i32 {pid})" in out and "call void @vp_call_event(i32 -1)" in out, out)
check("each event sits right before its call",
      out.index(f"vp_call_event(i32 {pid})") < out.index("@puts(i8* %s)") and
      out.index("vp_call_event(i32 -1)") < out.index("%fp(i8* %s)"))
check("the runtime's function is declared once", out.count("declare void @vp_call_event(i32)") == 1)
check("a module with no such call is untouched", probes.splice_call_events("define void @h() {\n  ret void\n}\n") == ("define void @h() {\n  ret void\n}\n", 0))
check("the id is the same in every process", pid == zlib.crc32(b"puts") & 0x7fffffff)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
