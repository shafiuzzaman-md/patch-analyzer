#!/usr/bin/env python3
"""KLEE runs with the stack as large as the hard limit allows: it frees a long update list
recursively, and a store at a symbolic address into a large object (the undo
log) overflows the default 8 MiB, killing the run after one path."""
import os, resource, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "common"), os.path.join(HERE, "..", "contract_synthesis")]
import engine  # noqa: E402

hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
want = "unlimited" if hard == resource.RLIM_INFINITY else str(hard // 1024)
got = subprocess.run(["sh", "-c", "ulimit -s"], preexec_fn=engine._klee_preexec,
                     capture_output=True, text=True).stdout.strip()
ok = got == want
print("  %s KLEE's stack is the hard limit (%s)" % ("ok:  " if ok else "FAIL:", got))
print("ALL TESTS PASSED" if ok else "1 FAILED")
sys.exit(0 if ok else 1)
