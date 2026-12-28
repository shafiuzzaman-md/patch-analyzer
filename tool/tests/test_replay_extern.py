#!/usr/bin/env python3
"""A recorded callee the module defines whose body reads an external global nothing defines is
replayed in F (stubs.leaves_module / replayed_defined), as one reaching an undefined callee is:
the link zeroes that global, so the run would be on state the harness never set. A callee reading
only a global the module defines is still run. Host only. Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
import stubs                                                                       # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


LL = """@end = external global i8*, align 8
@mine = dso_local global i8* null, align 8
define internal i8* @alloc(i64 noundef %0) #0 {
entry:
  %e = load i8*, i8** @end, align 8
  %n = sub i64 0, %0
  %p = getelementptr inbounds i8, i8* %e, i64 %n
  ret i8* %p
}
define internal i8* @own(i64 noundef %0) #0 {
entry:
  %e = load i8*, i8** @mine, align 8
  ret i8* %e
}
define dso_local i8* @f(i64 noundef %a) #0 {
entry:
  %x = call i8* @alloc(i64 %a)
  %y = call i8* @own(i64 %a)
  ret i8* %x
}
"""
check("a callee reading an undefined external global leaves the module",
      stubs.leaves_module(LL, "alloc") == ["@end"], stubs.leaves_module(LL, "alloc"))
check("one reading a global the module defines does not", stubs.leaves_module(LL, "own") == [],
      stubs.leaves_module(LL, "own"))
got = stubs.replayed_defined(LL, "f", ["alloc", "own"])
check("the recorded alloc is replayed in F, own is run", got == ["alloc"], got)
out = stubs.redirect_replayed(LL, "f", got)
check("and F's call to it is redirected", "@%salloc(" % stubs.RR_DEFINED in out and "call i8* @own(" in out)

print()
if fails:
    print("%d CHECK(S) FAILED" % len(fails))
    for f in fails:
        print("  " + f)
    sys.exit(1)
print("ALL TESTS PASSED")
