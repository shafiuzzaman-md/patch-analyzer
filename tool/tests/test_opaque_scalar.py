#!/usr/bin/env python3
"""A type the module does arithmetic on is stood in as an integer, not an opaque struct.

Stand-ins are `typedef struct vp_opaque_X X;`, which suffices where the module only
passes the value around. libtiff's tsize_t and toff_t are integers, and an integer is
as opaque as a struct to code that only carries it.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("..", "../common", "../contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, p))
import from_task  # noqa: E402


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []
    hdr = from_task._opaque_text(["TIFF", "tsize_t", "thandle_t"], set())

    print("[clang naming the type is read straight off]")
    err = ("tiffio.c:215:24: error: operand of type 'thandle_t' (aka "
           "'struct vp_opaque_thandle_t') where arithmetic or pointer type is required")
    check("the operand form", from_task._scalar_complaints(err, hdr), ["thandle_t"], fails)

    err2 = ("h.c:39:93: error: used type 'tsize_t' (aka 'struct vp_opaque_tsize_t') "
            "where arithmetic or pointer type is required")
    check("the used-type form", from_task._scalar_complaints(err2, hdr), ["tsize_t"], fails)

    print("\n[the wording arvo:21435 actually emits, which a guessed pattern missed]")
    real = ("tiffio.c:211:1: error: incomplete result type 'tsize_t' "
            "(aka 'struct vp_opaque_tsize_t') in function definition\n"
            "tiffio.c:211:27: error: variable has incomplete type 'thandle_t' "
            "(aka 'struct vp_opaque_thandle_t')")
    check("both names are found", from_task._scalar_complaints(real, hdr),
          ["tsize_t", "thandle_t"], fails)
    check("an incomplete field is caught too",
          from_task._scalar_complaints(
              "x.c:9:5: error: field has incomplete type 'toff_t' (aka 'struct vp_opaque_toff_t')",
              from_task._opaque_text(["toff_t"], set())), ["toff_t"], fails)
    check("a parameter likewise",
          from_task._scalar_complaints(
              "x.c:9:5: error: parameter has incomplete type 'toff_t' (aka 'struct vp_opaque_toff_t')",
              from_task._opaque_text(["toff_t"], set())), ["toff_t"], fails)
    check("an incomplete type that is not one of ours is ignored",
          from_task._scalar_complaints(
              "x.c:9:5: error: variable has incomplete type 'struct other'", hdr), [], fails)

    print("\n[the form that names no type is resolved by the line it points at]")
    line = hdr.split("\n").index("typedef struct vp_opaque_tsize_t tsize_t;") + 1
    err3 = "stubs/vp_opaque.h:%d:34: error: 'long struct' is invalid" % line
    check("the declaration form", from_task._scalar_complaints(err3, hdr), ["tsize_t"], fails)

    print("\n[nothing is invented]")
    check("a clean build complains of nothing",
          from_task._scalar_complaints("", hdr), [], fails)
    check("an unrelated error is not a scalar complaint",
          from_task._scalar_complaints("x.c:1:1: error: expected ';'", hdr), [], fails)
    check("a line past the header is ignored",
          from_task._scalar_complaints("stubs/vp_opaque.h:999:1: error: 'long struct' is invalid",
                                       hdr), [], fails)

    print("\n[the header says struct until a name is known to be counted with]")
    check("struct by default", "typedef struct vp_opaque_tsize_t tsize_t;" in hdr, True, fails)
    moved = from_task._opaque_text(["TIFF", "tsize_t", "thandle_t"], {"tsize_t"})
    check("an integer once it is", "typedef long tsize_t;" in moved, True, fails)
    check("and only that one", "typedef struct vp_opaque_thandle_t thandle_t;" in moved,
          True, fails)
    check("the others are untouched", "typedef struct vp_opaque_TIFF TIFF;" in moved,
          True, fails)
    check("the guard is still there", "#ifndef VP_OPAQUE_H" in moved, True, fails)

    print("\n[each name appears once, whichever shape it has]")
    check("no duplicate declaration", moved.count("tsize_t;"), 1, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
