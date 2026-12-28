#!/usr/bin/env python3
"""Counting with an object the harness makes symbolic on some paths only (p_len under
`if (format[2] == 'P')`, s_len under `== 's'`). Projected onto as an input, such an object multiplies the cells
of the paths that never made it by its whole range, so the cells overshoot the domain (COUNT_MISMATCH: 2^128
against 2^32). It is counted as a havoc stub's value is: projected out, each input in its worst cell.

Synthetic run: a 1-byte input x and an object p (1 byte) made symbolic only when x >= 200. Path A (remaining)
x >= 200 and p == 0; path B (equivalent) x >= 200 and p != 0; path C (equivalent) x < 200, no p. With p
projected, C alone counts 200 x 256 and the cells sum past the domain of 256; counted as a havoc value, the
cells are remaining 56, equivalent 200.

Needs the counting interpreter (z3, ganak): the image's /opt/counting/bin/python.
"""
import io, os, struct, sys, tempfile
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
import vp_layout as L                                                      # noqa: E402
sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)
try:
    import count                                                           # noqa: E402
except SystemExit as e:
    print(f"SKIPPED: {e}")
    sys.exit(0)

FAILS = []


def check(name, got, want):
    ok = got == want
    if not ok:
        FAILS.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if ok else "  FAIL: ") + name)


def ktest_bytes(objs):
    """A .ktest file (KLEE's format, version 3) holding `objs`, [(name, bytes)]."""
    out = b"KTEST" + struct.pack(">i", 3) + struct.pack(">i", 0) + struct.pack(">i", 0) + struct.pack(">i", 0)
    out += struct.pack(">i", len(objs))
    for name, data in objs:
        out += struct.pack(">i", len(name)) + name.encode() + struct.pack(">i", len(data)) + data
    return out


HEAD = "(set-logic QF_AUFBV )\n(declare-fun vp_input () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
HEAD_P = HEAD + "(declare-fun p () (Array (_ BitVec 32) (_ BitVec 8) ) )\n"
X = "(select vp_input (_ bv0 32) )"
P = "(select p (_ bv0 32) )"
PATHS = {"test000001": (HEAD_P, f"(assert (bvuge {X} (_ bv200 8) ) )\n(assert (= {P} (_ bv0 8) ) )\n",
                        "candidate_violates_bound", [("vp_input", b"\xc8"), ("p", b"\x00")]),
         "test000002": (HEAD_P, f"(assert (bvuge {X} (_ bv200 8) ) )\n(assert (not (= {P} (_ bv0 8) ) ) )\n",
                        "effects_agree", [("vp_input", b"\xc8"), ("p", b"\x01")]),
         "test000003": (HEAD, f"(assert (bvult {X} (_ bv200 8) ) )\n", "effects_agree", [("vp_input", b"\x00")])}


def main():
    tmp = tempfile.mkdtemp(prefix="vp_test_path_dependent_", dir=os.environ.get("TMPDIR"))
    out = os.path.join(tmp, "kleeout")
    os.makedirs(out)
    for k, (head, body, _c, objs) in PATHS.items():
        with open(os.path.join(out, k + ".smt2"), "w") as fh:
            fh.write(head + body + "(check-sat)\n(exit)\n")
        with open(os.path.join(out, k + ".ktest"), "wb") as fh:
            fh.write(ktest_bytes(objs + [("vp_rec", bytes(12))] if k != "test000003" else objs))
    handoff = {"verdict": {"verdict": "Incomplete fix", "completeness": "EXHAUSTIVE"},
               "paths": [{"ktest": k, "class": c, "regression": False, "v_ran": True}
                         for k, (_h, _b, c, _o) in PATHS.items()],
               "domain": 256, "space": 256}
    arrays = count.declared_arrays(out)
    check("the objects of the run: the input, p, the engine's records", sorted(arrays),
          ["p", "vp_input", "vp_rec", "vp_win"])
    check("p is symbolic on some paths only; the engine's records are not counted as such",
          count.path_dependent(out), {"p"})
    count.PATH_DEPENDENT = set()
    buf = io.StringIO()
    with redirect_stdout(buf):
        per, fb, *_ = count.impact(out, arrays, handoff)
    check("projected onto as an input, p makes the cells overshoot the domain (the defect)",
          getattr(fb, "signal", None), "COUNT_MISMATCH")
    count.PATH_DEPENDENT = count.path_dependent(out)
    check("counted as a havoc value: not an input of the count", sorted(count.input_arrays(arrays)), ["vp_input"])
    check("and told apart as a havoc stub's value is", count.havoc_arrays(arrays), {"p"})
    buf = io.StringIO()
    with redirect_stdout(buf):
        per, fb, unknown, unmeasured, estimated = count.impact(out, arrays, handoff)
    check("no COUNT_MISMATCH: the cells partition the domain", fb, None)
    check("remaining: the inputs some value of p makes violate", per and per["remaining"], 56)
    check("equivalent: the rest", per and per["equivalent"], 200)
    check("the assignment is the worst cell", count.ASSIGNMENT, "worst_cell")
    buf = io.StringIO()
    with redirect_stdout(buf):
        count.report(per, 256, unknown, "ganak", 256, unmeasured, estimated)
    text = buf.getvalue()
    check("the report names p as symbolic on some paths only", "makes p symbolic on some paths only" in text, True)
    check("and says V is an upper bound", "V is an upper bound" in text, True)
    # a run whose every path holds every object: nothing is path-dependent, the count is unchanged
    out2 = os.path.join(tmp, "kleeout2")
    os.makedirs(out2)
    for k in ("test000001", "test000002"):
        with open(os.path.join(out2, k + ".ktest"), "wb") as fh:
            fh.write(ktest_bytes([("vp_input", b"\x01"), ("p", b"\x02")]))
    check("every path holds p: nothing is path-dependent", count.path_dependent(out2), set())
    count.PATH_DEPENDENT = set()
    print("\nALL TESTS PASSED" if not FAILS else f"\n{len(FAILS)} FAILED:\n  " + "\n  ".join(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
