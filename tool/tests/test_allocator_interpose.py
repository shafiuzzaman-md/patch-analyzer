"""Under the object gate the module's allocator calls go to the runtime's window-aware ones.

malloc, calloc, realloc and free become vp_malloc, vp_calloc, vp_realloc and vp_free
(vp_undolog.c). A block allocated while armed is ephemeral, so stores into it are not
outside the registered pre-state, and a free of a pre-existing block waits for the restore.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import probes                                                              # noqa: E402

LL = """define i32 @f(i64 %n) {
  %p = call noalias i8* @malloc(i64 %n)
  %c = call noalias i8* @calloc(i64 1, i64 %n)
  store i8 1, i8* %p
  %q = call i8* @realloc(i8* %p, i64 8)
  call void @free(i8* %q)
  %u = call i64 @malloc_usable_size(i8* %c)
  ret i32 0
}
declare noalias i8* @malloc(i64)
declare noalias i8* @calloc(i64, i64)
declare i8* @realloc(i8*, i64)
declare void @free(i8*)
declare i64 @malloc_usable_size(i8*)
"""


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    out, done = probes.interpose_allocator(LL)
    check("all four allocator calls are pointed at the runtime",
          sorted(done), ["calloc", "free", "malloc", "realloc"], fails)
    for name in ("malloc", "calloc", "realloc", "free"):
        check(f"no call to the real {name} is left",
              f"@{name}(" in out, False, fails)
    check("a name that merely starts with one is left alone",
          "@malloc_usable_size(" in out, True, fails)
    check("the declarations follow, so the module still links against the runtime",
          "declare noalias i8* @vp_malloc(i64)" in out, True, fails)

    own = LL.replace("declare void @free(i8*)",
                     "define void @free(i8* %p) {\n  ret void\n}")
    out2, done2 = probes.interpose_allocator(own)
    check("a module that defines its own free keeps it", "free" in done2, False, fails)
    check("and its calls to it", "call void @free(" in out2, True, fails)

    both = LL + "declare noalias i8* @vp_malloc(i64)\n"
    out3, _ = probes.interpose_allocator(both)
    check("a module already declaring vp_malloc is not left with two declarations",
          out3.count("declare noalias i8* @vp_malloc(i64)"), 1, fails)

    eng = open(os.path.join(os.path.dirname(HERE), "common", "engine.py")).read()
    check("the object-gated module build interposes", eng.count("probes.interpose_allocator(ll)"), 2, fails)
    body = eng[eng.index("def instrument_sink("):eng.index("def instrument_harness(")]
    check("the allocators are redirected before calls become events",
          body.index("probes.interpose_allocator(ll)") < body.index("probes.splice_call_events(ll)"), True, fails)
    import zlib
    evs, n = probes.splice_call_events(probes.interpose_allocator(LL)[0])
    ids = {str(zlib.crc32(x.encode()) & 0x7fffffff) for x in ("malloc", "calloc", "realloc", "free",
                                                              "vp_malloc", "vp_calloc", "vp_realloc", "vp_free")}
    check("a redirected allocator call is not an event", any(i in evs for i in ids), False, fails)
    check("a call the module leaves for is still one", n, 1, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
