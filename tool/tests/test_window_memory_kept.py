#!/usr/bin/env python3
"""test_window_memory_kept.py -- memory the window made stays the window's own, though a stub registers it.

A stub may allocate a fresh block on every call and pass it to vp_track. The tracked set describes the
pre-state, so the block's stores would be logged and compared at the first window's address, which the second
window's block never has, and unchanged paths would read as differing (MEASUREMENT_INCONSISTENT). vp_track
declines a range the armed window allocated or owns as a frame, so its stores are skipped as any window block's
are and it compares through the pointers that reach it. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
RT = os.path.join(SRC, "runtime")

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

cc = shutil.which("clang-14") or shutil.which("cc")
d = tempfile.mkdtemp(prefix="window_memory_kept_")
try:
    if not cc:
        print("  skip: no C compiler")
    else:
        shutil.copy(os.path.join(RT, "vp_undolog.h"), d)
        for tag, defs in (("", []), (" (object-gated)", ["-DVP_SINK_OBJECT=1"])):
            print(f"\n[the runtime{tag}]")
            exe = os.path.join(d, "wtrack" + ("_sink" if defs else ""))
            r = subprocess.run([cc, "-O0", "-g", *defs, f"-I{d}", os.path.join(RT, "vp_undolog.c"),
                                os.path.join(RT, "test", "test_window_track.c"), "-o", exe],
                               capture_output=True, text=True)
            check("the native driver builds" + tag, r.returncode == 0, r.stderr[-600:])
            if r.returncode == 0:
                r = subprocess.run([exe], capture_output=True, text=True, timeout=60)
                print("\n".join("  " + l for l in r.stdout.splitlines() if l.strip()))
                check("every case holds" + tag, r.returncode == 0 and "ALL TESTS PASSED" in r.stdout, r.stdout[-600:])
finally:
    shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
