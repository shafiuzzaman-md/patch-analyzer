#!/usr/bin/env python3
"""A .ktest the grace-period kill left unreadable is a lost path, never a traceback:
the run reads as incomplete with the file named, and the paths beside it are read.
The same fake engine carries a record whose return could not be compared (ret_eq 2),
which blocks the run under RETURN_NOT_OBSERVED rather than counting as a difference.
"""
import os, shutil, stat, struct, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import engine, ktest                                                              # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

def build(objs):
    """One .ktest as KLEE writes it: version 3, one argv word, the objects in order."""
    b = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", 1) + struct.pack(">I", 4) + b"a.bc"
    b += struct.pack(">I", 0) + struct.pack(">I", 0)
    b += struct.pack(">I", len(objs))
    for name, data in objs:
        b += struct.pack(">I", len(name)) + name.encode() + struct.pack(">I", len(data)) + data
    return b

def rec(hit, viol_v, viol_p, eq, ret_eq):
    return struct.pack("<I8B", ktest.VP_MAGIC, hit, viol_v, viol_p, eq, 0, 1, ret_eq, 1)

print("[a fake engine leaving one intact, one empty and one truncated ktest]")
tmp = tempfile.mkdtemp(prefix="vp_trunc_")
try:
    stage = os.path.join(tmp, "stage"); os.makedirs(stage)
    with open(os.path.join(stage, "test000001.ktest"), "wb") as fh:
        fh.write(build([("nptr", b"ab"), ("vp_rec", rec(1, 0, 0, 0, 2))]))
    open(os.path.join(stage, "test000002.ktest"), "wb").close()
    with open(os.path.join(stage, "test000003.ktest"), "wb") as fh:
        fh.write(build([("nptr", b"ab"), ("vp_rec", rec(1, 1, 0, 1, 1))])[:-5])
    with open(os.path.join(stage, "info"), "w") as fh:
        fh.write("klee\n")
    fake = os.path.join(tmp, "klee")
    with open(fake, "w") as fh:
        fh.write(f'#!/bin/sh\nout="${{1#--output-dir=}}"; mkdir -p "$out"; cp {stage}/* "$out"/\n')
    os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
    engine.KLEE = fake
    facts, paths, notes = engine.run_klee("/dev/null", os.path.join(tmp, "out"), max_time=5, fn="f")
    check("the intact path was read", len(paths) == 1, str(paths))
    check("two files were unreadable", notes["unreadable"] == 2, str(notes))
    check("each is named in the run's reasons",
          sum(".ktest could not be read" in r for r in facts["reasons"]) == 2, str(facts["reasons"]))
    check("the run reads as lost paths, not complete", facts["path_loss"] and not facts["exploration_completed"])
    check("a return the observation does not cover is counted", notes["ret_unobserved"] == 1, str(notes))
    blocked = engine.blocking_signals({"calls_added": [], "escapes_c": []}, notes, False)
    check("and blocks the run under RETURN_NOT_OBSERVED",
          any(s == "RETURN_NOT_OBSERVED" for s, _ in blocked), str(blocked))
    check("its path is not read as an effects difference", paths[0].eq is False and paths[0].hit is True)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
