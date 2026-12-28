#!/usr/bin/env python3
"""The native replay stubs what the symbolic link stubs, the C library's functions included.

  KLEE runs the module with every declared, undefined function a zero stub (stub_undefined);
  natively the C library defines some of them, so a closure stand-in's fclose on a replayed
  FILE copy would run libc's fclose and die (SIGSEGV) where KLEE returns zero.
  native_parity renames such calls in the module and harness IR to a private name that
  link_native stands in: a zero, or the recorded results where the harness replays it.
  Not renamed: byte swaps (pure), names the modules or other linked units define, and the
  engine's own (malloc, vp_*), and a redirected replay (vprr__).

Needs clang-14 for the native part (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
import stubs, engine                                                   # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


MOD = """%struct._IO_FILE = type opaque
define i32 @f(%struct._IO_FILE* %p) {
entry:
  %a = call i32 @fclose(%struct._IO_FILE* %p)
  %b = call i16 @ntohs(i16 1)
  %c = call i8* @malloc(i64 8)
  %d = call i32 @vprr__rd(i32 0)
  %e = call i32 @helper(i32 0)
  %g = call i32 (i8*, ...) @printf(i8* null)
  ret i32 %a
}
declare i32 @fclose(%struct._IO_FILE*)
declare i16 @ntohs(i16)
declare i8* @malloc(i64)
declare i32 @vprr__rd(i32)
declare i32 @helper(i32)
declare i32 @printf(i8*, ...)
"""
HAR = """declare i32 @fclose(%struct._IO_FILE*)
%struct._IO_FILE = type opaque
define i32 @helper(i32 %x) {
entry:
  ret i32 %x
}
"""
libc = engine._host_symbol
(m2, h2), names = stubs.native_parity([MOD, HAR], libc)
check("libc's fclose and printf are renamed, in both units", sorted(names) == ["fclose", "printf"]
      and "@vpz__fclose(%struct._IO_FILE* %p)" in m2 and "declare i32 @vpz__fclose" in h2
      and "@vpz__printf(i8* null)" in m2, (names, m2))
check("not renamed: ntohs, malloc, a redirected replay, a defined helper",
      all(x in m2 for x in ("@ntohs(", "@malloc(", "@vprr__rd(", "@helper(")))
_m3, n3 = stubs.native_parity([MOD, HAR], libc, defined={"fclose"})
check("a name another linked unit defines stays", "fclose" not in n3, n3)
st = stubs.ir_stubs_replay(m2, ["vpz__fclose"], ["fclose"])
check("a replayed libc callee keeps its recorded results under the new name",
      "define i32 @vpz__fclose" in st and "vp_rr_ret(i32 0)" in st, st)

# natively: a module that calls fclose on a pointer that is no FILE
if shutil.which("clang-14"):
    d = tempfile.mkdtemp(prefix="vp_parity_")
    mod = """%struct._IO_FILE = type opaque
define i32 @g(i8* %p) {
entry:
  %f = bitcast i8* %p to %struct._IO_FILE*
  %r = call i32 @fclose(%struct._IO_FILE* %f)
  ret i32 %r
}
declare i32 @fclose(%struct._IO_FILE*)
"""
    main = ("#include <stdio.h>\n#include <string.h>\nint g(void *);\n"
            "int main(void) { char junk[512]; memset(junk, 0x41, sizeof junk);\n"
            "  printf(\"%d\\n\", g(junk)); return 0; }\n")
    (mp,), _ = stubs.native_parity([mod], libc)
    open(f"{d}/m.ll", "w").write(mp)
    open(f"{d}/main.c", "w").write(main)
    r, nm = stubs.link_native(["clang-14", "-O0", f"{d}/m.ll", f"{d}/main.c", "-o", f"{d}/a"], [mp],
                              f"{d}/stubs", lambda c: subprocess.run(c, capture_output=True, text=True))
    run = subprocess.run([f"{d}/a"], capture_output=True, text=True) if r.returncode == 0 else None
    check("the replay calls the stub, not libc's fclose: it returns zero",
          run is not None and run.returncode == 0 and run.stdout.strip() == "0" and nm == ["vpz__fclose"],
          (r.stderr[-300:], nm, run and (run.returncode, run.stdout)))
else:
    print("  skip: no clang-14")

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
