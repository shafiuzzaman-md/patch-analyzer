#!/usr/bin/env python3
"""test_freed_block_stays_allocated.py -- a pre-existing block F frees stays allocated for the next version's run.

A contract may hand F, through a callee's out-parameter, a buffer the harness setup allocated, and F frees it. The
free is deferred inside the window, and neither vp_restore nor vp_reset executes it. Otherwise the version run next
from the restored pre-state would write into a freed block. A pre-state block is the harness's, which frees none.
Native, under AddressSanitizer.
Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
RT = os.path.join(SRC, "runtime")

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

cc = shutil.which("clang-14") or shutil.which("clang")
d = tempfile.mkdtemp(prefix="freed_block_stays_allocated_")
try:
    if not cc:
        print("  skip: no clang")
    else:
        shutil.copy(os.path.join(RT, "vp_undolog.h"), d)
        for tag, defs in (("", []), (" (object-gated)", ["-DVP_SINK_OBJECT=1"])):
            print(f"\n[the runtime{tag}]")
            exe = os.path.join(d, "freepre" + ("_sink" if defs else ""))
            r = subprocess.run([cc, "-O0", "-g", "-fsanitize=address", *defs, f"-I{d}", os.path.join(RT, "vp_undolog.c"),
                                os.path.join(RT, "test", "test_free_prestate.c"), "-o", exe],
                               capture_output=True, text=True)
            check("the native driver builds" + tag, r.returncode == 0, r.stderr[-600:])
            if r.returncode == 0:
                r = subprocess.run([exe], capture_output=True, text=True, timeout=60,
                                   env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
                print("\n".join("  " + l for l in r.stdout.splitlines() if l.strip()))
                check("no use after free, and every case holds" + tag,
                      r.returncode == 0 and "ALL TESTS PASSED" in r.stdout and "use-after-free" not in r.stderr,
                      (r.stderr or r.stdout)[-600:])
finally:
    shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
