#!/usr/bin/env python3
"""An undefined external global is stood in as an object, not a function.

`link_native` defines whatever the linker reports undefined. A function stub puts a text
symbol where the module wants an object, and a thread-local reference cannot link to it.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
import stubs  # noqa: E402

LL = """@flb_worker_ctx = external thread_local global %struct.flb_worker*, align 8
@plain_g = external global i32, align 4
declare i32 @some_fn(i8*)
"""


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []

    print("[an external global is recognised as one]")
    found = {m.group(1): m.group(2) for m in stubs.GLOBAL.finditer(LL)}
    check("the thread-local one", "thread_local" in found.get("flb_worker_ctx", ""), True, fails)
    check("the plain one", found.get("plain_g", "x").strip(), "", fails)
    check("a function is not one", "some_fn" in found, False, fails)

    print("\n[and is defined as an object, thread-local where it was]")
    out = stubs.ir_globals(LL, ["flb_worker_ctx", "plain_g"])
    check("thread_local is kept",
          "@flb_worker_ctx = thread_local global %struct.flb_worker* zeroinitializer" in out,
          True, fails)
    check("a plain global stays plain",
          "@plain_g = global i32 zeroinitializer" in out, True, fails)
    check("neither is emitted as a function", "define" in out, False, fails)
    check("a named type it mentions is declared opaque",
          "%struct.flb_worker = type opaque" in out, True, fails)

    print("\n[the link routes globals away from the function stub]")
    seen = {}

    def run(cmd):
        class R:
            returncode = 0 if seen else 1
            stderr = "" if seen else "undefined reference to `flb_worker_ctx'\n"
        seen["n"] = seen.get("n", 0) + 1
        return R()

    r, names = stubs.link_native(["clang"], [LL], os.path.join(HERE, "out_stub_globals"), run)
    check("the global was stubbed", names, ["flb_worker_ctx"], fails)
    made = os.path.join(HERE, "out_stub_globals_globals.ll")
    check("as an IR global, not a C function", os.path.exists(made), True, fails)
    if os.path.exists(made):
        check("with no function definition in it", "define" in open(made).read(), False, fails)
        os.remove(made)
    check("and no C stub was written",
          os.path.exists(os.path.join(HERE, "out_stub_globals.c")), False, fails)

    print("\n[the symbolic build zeroes an external global KLEE cannot load, as the native link does]")
    import shutil, subprocess, tempfile
    if shutil.which("llvm-as-14"):
        sys.path.insert(0, os.path.join(HERE, "..", "contract_synthesis"))
        import engine  # noqa: E402
        tmp = tempfile.mkdtemp(prefix="vp_stub_globals_")
        src = ("%struct.vp_ty = type { i64, %struct.vp_in* }\n%struct.vp_in = type { i32 }\n"
               "@vp_sev_g = external global i32, align 4\n@stderr = external global i8*, align 8\n"
               "@vp_st_g = external constant %struct.vp_ty, align 8\n"
               "define i32 @f() {\n  %e = load i8*, i8** @stderr, align 8\n"
               "  %s = getelementptr %struct.vp_ty, %struct.vp_ty* @vp_st_g, i64 0, i32 0\n"
               "  %v = load i32, i32* @vp_sev_g, align 4\n  ret i32 %v\n}\n")
        open(os.path.join(tmp, "m.ll"), "w").write(src)
        subprocess.run(["llvm-as-14", os.path.join(tmp, "m.ll"), "-o", os.path.join(tmp, "m.bc")], check=True)
        got = engine.stub_undefined(os.path.join(tmp, "m.bc"), tmp)
        out = subprocess.run(["llvm-dis-14", os.path.join(tmp, "m.bc"), "-o", "-"],
                             capture_output=True, text=True).stdout
        check("no function was stubbed", got, [], fails)
        check("as a zeroed definition", "@vp_sev_g = global i32 0" in out, True, fails)
        check("a C library global stays external", "@stderr = external global" in out, True, fails)
        check("an external constant of a struct type is zeroed too",
              "@vp_st_g = global %struct.vp_ty zeroinitializer" in out, True, fails)
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
