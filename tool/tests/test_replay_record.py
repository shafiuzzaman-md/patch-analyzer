#!/usr/bin/env python3
"""The replay record's shape, which its readers index by name.

Pins the fields of the tuple _replay_lines yields, so a new field cannot shift one silently.
"""
import os, stat, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "contract_synthesis"))
import contract  # noqa: E402

# declared faulted first_off in_obj off_obj excluded assumes, then the backtrace
LINE = "1 1 12 3 4 0 2 bt=0x401136,0x401180"


def fake_driver(d):
    """A stand-in for the replay binary: it prints one record per input line."""
    p = os.path.join(d, "driver")
    with open(p, "w") as f:
        f.write("#!/bin/sh\nwhile read _l; do echo '%s'; done\n" % LINE)
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    return p


def main():
    fails = []
    with tempfile.TemporaryDirectory() as d:
        drv = fake_driver(d)

        print("[the short record]")
        rec, = contract._replay_lines(drv, ["00"], os.path.join(d, "w1"))
        for name, want in (("declared", 1), ("faulted", 1), ("excluded", 0),
                           ("assumes", 2), ("first_off", 12)):
            got = getattr(rec, name)
            ok = got == want
            print("  %-5s %s = %r" % ("ok:" if ok else "FAIL:", name, got))
            if not ok:
                fails.append("Rec.%s was %r, wanted %r" % (name, got, want))
        if len(rec) != 6:
            fails.append("Rec has %d fields, wanted 6" % len(rec))

        print("\n[the full record, which the search path reads]")
        full, = contract._replay_lines(drv, ["00"], os.path.join(d, "w2"), full=True)
        if len(full) != 9:
            fails.append("FullRec has %d fields, wanted 9" % len(full))
        # frames are iterable, not the offset int beside them
        try:
            addrs = sorted({a for fr in [full.frames] for a in fr})
            print("  ok:   frames is iterable: %s" % [hex(a) for a in addrs])
        except TypeError as e:
            fails.append("frames is not iterable: %s" % e)
            print("  FAIL: frames is not iterable: %s" % e)
        # a return address points after its call, so every frame but the first steps back
        if full.frames != [0x401136, 0x401180 - 1]:
            fails.append("frames were %r" % (full.frames,))
        for name, want in (("in_obj", 3), ("off_obj", 4), ("first_off", 12)):
            got = getattr(full, name)
            ok = got == want
            print("  %-5s %s = %r" % ("ok:" if ok else "FAIL:", name, got))
            if not ok:
                fails.append("FullRec.%s was %r, wanted %r" % (name, got, want))

        print("\n[the two readers agree with what is yielded]")
        # crash_witness unpacks all nine in order; the search loop reads four by name
        try:
            declared, faulted, excluded, na, off, at_obj, frames, in_obj, off_obj = full
            print("  ok:   the nine-way unpack in crash_witness matches")
        except ValueError as e:
            fails.append("the nine-way unpack no longer matches: %s" % e)
            print("  FAIL: %s" % e)
        for name in ("frames", "in_obj", "off_obj", "faulted", "excluded"):
            if not hasattr(full, name):
                fails.append("the search loop reads .%s, which is gone" % name)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
