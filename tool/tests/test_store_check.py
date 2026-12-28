#!/usr/bin/env python3
"""Every store the undo log must see is preceded by its __sanitizer_cov_store callback.

The coverage pass skips a function whose entry block ends in `unreachable` (an abort-only stub
such as bfd's _bfd_generic_get_section_contents_in_window without USE_MMAP): its parameter spills
are not instrumented, but control never leaves that block, so they end with the path and the
module is checkable, not ACCESS_NOT_CHECKABLE. A store without its callback
anywhere else is still refused.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import probes  # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

def refused(ll):
    try:
        probes.check_store_instrumentation(ll)
        return None
    except probes.SpliceError as e:
        return str(e)

OK = """define i32 @f(i32* %0) {
  %2 = alloca i32*, align 8
  call void @__sanitizer_cov_store8(i64* null)
  store i32* %0, i32** %2, align 8
  ret i32 0
}
"""
STUB = """define zeroext i1 @stub(i8* %0) {
  %2 = alloca i8*, align 8
  store i8* %0, i8** %2, align 8
  call void @abort_it(i32 1018)
  unreachable
}
"""
BAD = """define i32 @g(i32* %0) {
  %2 = alloca i32*, align 8
  store i32* %0, i32** %2, align 8
  br label %3
3:
  unreachable
}
"""
check("an instrumented store passes", refused(OK) is None)
check("an abort-only function's uninstrumented spills pass", refused(OK + STUB) is None, refused(OK + STUB))
check("an uninstrumented store in a function that branches on is refused",
      (refused(OK + BAD) or "").startswith("g: a store the undo log does not see"), refused(OK + BAD))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
