#!/usr/bin/env python3
"""test_overflow_class.py -- the sanitizer error class the harness validation compares
(contract._overflow_class): the object's storage aside, and the engine's poisoned padding on
either side of its object (use-after-poison) the same class as an overflow or an underflow.

The report is a stack-buffer-underflow of F's local; the engine's object stands in
for the local and the PoC reads its left padding: use-after-poison at the report's line.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import contract                                                                    # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

c = contract._overflow_class
check("a stack underflow and the engine's poisoned padding are one class",
      c("stack-buffer-underflow") == c("use-after-poison") == c("heap-buffer-overflow"))
check("a heap, stack or global overflow are one class",
      c("heap-buffer-overflow") == c("stack-buffer-overflow") == c("global-buffer-overflow"))
check("a use after free is another class", c("heap-use-after-free") != c("heap-buffer-overflow"))
check("a SEGV is another class", c("SEGV") != c("heap-buffer-overflow"))

print("\nFAILED: " + ", ".join(fails) if fails else "\nall passed")
sys.exit(1 if fails else 0)
