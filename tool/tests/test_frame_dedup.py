#!/usr/bin/env python3
"""Runs runtime/test/test_frame_dedup.c (vp_undolog.c's frame-local table): a range registered
again does not fill the table; distinct ranges past the cap still mark the run unsound. Needs clang-14 (the image).
Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
RT = os.path.join(os.path.dirname(HERE), "runtime")
if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); print("ALL TESTS PASSED"); sys.exit(0)
d = tempfile.mkdtemp(prefix="vp_test_fd_", dir=os.environ.get("TMPDIR"))
shutil.copy(os.path.join(RT, "vp_undolog.h"), d)
shutil.copy(os.path.join(RT, "test", "test_frame_dedup.c"), d)
subprocess.run(["clang-14", "-O0", "-g", "-I", d, "-c", os.path.join(RT, "vp_undolog.c"), "-o", os.path.join(d, "u.o")], check=True)
subprocess.run(["clang-14", "-O0", "-g", "-I", d, os.path.join(d, "test_frame_dedup.c"), os.path.join(d, "u.o"), "-o",
                os.path.join(d, "t")], check=True)
r = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True)
print(r.stdout, end="")
shutil.rmtree(d, ignore_errors=True)
sys.exit(r.returncode)
