"""An indirect call escapes only if it can land on code the engine cannot see.

An indirect call can reach only a function whose address the program took. It escapes
exactly when some function used as data is declared, never defined, and not stubbed.
A dispatch through `iso_ops->process_fci` is the fixture.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import probes                                                              # noqa: E402

MODULE = """@ops = internal global { i32 (i8*)* } { i32 (i8*)* @own_impl }
define i32 @own_impl(i8* %p) {
  ret i32 0
}
define i32 @f(i8* %p) {
  %fp = load i32 (i8*)*, i32 (i8*)** getelementptr ({ i32 (i8*)* }, { i32 (i8*)* }* @ops, i32 0, i32 0)
  %r = call i32 %fp(i8* %p)
  %s = call i8* @memcpy(i8* %p, i8* %p, i64 1)
  ret i32 %r
}
declare i8* @memcpy(i8*, i8*, i64)
"""
HARNESS = """define void @vp_harness_setup() {
  ret void
}
declare i32 @f(i8*)
"""
ESC = [("indirect call", "f: %r = call i32 %fp(i8* %p)"), ("call memcpy", "f: ...")]


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    check("a table of the module's own functions takes no external's address",
          probes.address_taken_externals([MODULE, HARNESS]), set(), fails)
    check("a direct call is not taking the callee's address",
          "memcpy" in probes.address_taken_externals([MODULE, HARNESS]), False, fails)
    kept, n = probes.drop_resolved_indirect(ESC, [MODULE, HARNESS])
    check("so the indirect call is resolved, and only it", (kept, n), ([ESC[1]], 1), fails)

    table = MODULE.replace("{ i32 (i8*)* @own_impl }", "{ i32 (i8*)* bitcast (i8* (i8*, i8*, i64)* @memcpy to i32 (i8*)*) }")
    check("an external stored as data is found",
          probes.address_taken_externals([table, HARNESS]), {"memcpy"}, fails)
    check("and then the indirect call stays an escape",
          probes.drop_resolved_indirect(ESC, [table, HARNESS])[1], 0, fails)
    check("unless the engine stubs that external",
          probes.drop_resolved_indirect(ESC, [table, HARNESS], stubbed=["memcpy"])[1], 1, fails)

    h2 = HARNESS + "declare void @free(i8*)\n@keep = global void (i8*)* @free\n"
    check("the harness taking the address of a kept allocator counts too",
          probes.address_taken_externals([MODULE, h2]), {"free"}, fails)

    arg = MODULE.replace("%s = call i8* @memcpy(i8* %p, i8* %p, i64 1)",
                         "%s = call i8* @memcpy(i8* bitcast (i8* (i8*, i8*, i64)* @memcpy to i8*), i8* %p, i64 1)")
    check("a callee whose name is also passed as an argument is taken",
          probes.address_taken_externals([arg, HARNESS]), {"memcpy"}, fails)
    check("engine names are never counted",
          probes.address_taken_externals([MODULE + "declare void @vp_track(i8*, i64)\n@t = global void (i8*, i64)* @vp_track\n", HARNESS]),
          set(), fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
