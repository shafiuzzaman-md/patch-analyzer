#!/usr/bin/env python3
"""A symbolic value the engine silently concretized is lost domain.

KLEE fixes a symbolic value it cannot reason about (a digit fed to floating point in mruby's
mrb_str_len_to_dbl) to one of its values and goes on: the inputs that differ in it
are dropped on that path, so the paths no longer partition the domain. The run is path loss
(INCOMPLETE), so the count is a lower bound (COUNT_INCOMPLETE) and not a contradiction of the
verdict (COUNT_MISMATCH).
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import kleefacts  # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

d = tempfile.mkdtemp(prefix="vp_conc_")
try:
    open(os.path.join(d, "info"), "w").write("PID: 1\n")
    open(os.path.join(d, "messages.txt"), "w").write("KLEE: done: completed paths = 56\n")
    w = os.path.join(d, "warnings.txt")
    open(w, "w").write("KLEE: WARNING: executable has module level assembly (ignoring)\n")
    f0 = kleefacts.facts(d)
    check("no concretization: no path loss from it", not f0["path_loss"], f0["reasons"])
    open(w, "a").write("KLEE: WARNING ONCE: silently concretizing (reason: floating point) expression "
                       "(Add w32 4294967248\n          (SExt w32 (Read w8 8 vp_input))) to value 8 (string.c:3117)\n")
    f1 = kleefacts.facts(d)
    check("a silent concretization is path loss", f1["path_loss"], f1["reasons"])
    check("and says why", any("concretized a symbolic value (floating point)" in r for r in f1["reasons"]),
          f1["reasons"])
finally:
    shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
