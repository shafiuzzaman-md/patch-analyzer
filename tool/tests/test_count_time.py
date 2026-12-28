#!/usr/bin/env python3
"""VP_COUNT_TIME bounds the whole count of a path, not just a counter binary.

count_path runs the encoding, the split and the counter in a child process killed at the
limit, so a counter that ignores its own timeout (the pyganak module) still stops. The
path comes back uncounted with a time-limit reason. Run under the counting interpreter,
the one with z3.
"""
import os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
try:
    import z3                                                   # noqa: F401
    import bvcount
    import count
except (ImportError, SystemExit) as e:
    print(f"SKIPPED: {e}")
    sys.exit(0)

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def spin():
    while True:
        pass


def raises(fn, *args):
    t = time.time()
    try:
        return fn(*args), time.time() - t
    except BaseException as e:
        return e, time.time() - t


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().split()[2] != "Z"
    except FileNotFoundError:
        return False


def sink_path(width=146):
    """A 64-bit big-endian length at bytes 96..103, at most 129, and
    the byte at 8 + length nonzero; bytes 0..7 and 138.. pinned to zero."""
    b1 = "((_ zero_extend 56) (select s (_ bv96 32)))"
    for k in range(97, 104):
        b1 = f"(bvor (bvshl {b1} (_ bv8 64)) ((_ zero_extend 56) (select s (_ bv{k} 32))))"
    pins = "".join(f"(assert (= (select s (_ bv{k} 32)) (_ bv0 8)))\n"
                   for k in list(range(8)) + list(range(138, width)))
    return ("(declare-fun s () (Array (_ BitVec 32) (_ BitVec 8)))\n" + pins +
            f"(assert (not (bvult (_ bv129 64) {b1})))\n"
            f"(assert (not (= (_ bv0 8) (select s ((_ extract 31 0) (bvadd (_ bv8 64) {b1}))))))\n")


# 130 lengths; the header's eight bytes are the length, so 122 bytes stay free. The read
# is nonzero in 255 of 256 values, except where it lands on the header: at 96..102 it
# reads a zero byte of the length, and at 103 (length 95) it reads the 95 itself.
SINK_COUNT = 122 * 255 * 256 ** 121 + 256 ** 122


def main():
    print("[bounded holds a limit on work that never returns to the interpreter]")
    e, took = raises(bvcount.bounded, 1, spin)
    check("a busy loop is stopped at the limit", isinstance(e, subprocess.TimeoutExpired)
          and took < 5, f"{e!r} after {took:.1f}s")
    e, took = raises(bvcount.bounded, 1, time.sleep, 60)
    check("so is a call into native code", isinstance(e, subprocess.TimeoutExpired)
          and took < 5, f"{e!r} after {took:.1f}s")

    with tempfile.TemporaryDirectory() as d:
        pidf = os.path.join(d, "pid")

        def starts_a_counter():
            p = subprocess.Popen(["sleep", "60"])
            open(pidf, "w").write(str(p.pid))
            p.wait()
        e, took = raises(bvcount.bounded, 1, starts_a_counter)
        pid = int(open(pidf).read())
        deadline = time.time() + 5
        while alive(pid) and time.time() < deadline:
            time.sleep(0.1)
        check("a counter process it started is killed with it", not alive(pid), str(pid))

    e, took = raises(bvcount.bounded, 30, bvcount.bounded, 1, spin)
    check("a limit inside a limit holds", isinstance(e, subprocess.TimeoutExpired)
          and took < 5, f"{e!r} after {took:.1f}s")

    def refuse():
        raise bvcount.Unsupported("a construct")
    e, _ = raises(bvcount.bounded, 10, refuse)
    check("a refusal in the child is raised here", isinstance(e, bvcount.Unsupported), repr(e))
    e, _ = raises(bvcount.bounded, 10, os._exit, 3)
    check("a child that dies is a CounterDied", isinstance(e, bvcount.CounterDied), repr(e))
    v, _ = raises(bvcount.bounded, 10, pow, 2, 5000)
    check("and a count comes back whole", v == 2 ** 5000)

    print("[count_path returns at VP_COUNT_TIME, whatever part of it runs long]")
    saved_env, saved_count = os.environ.get("VP_COUNT_TIME"), count._count
    os.environ["VP_COUNT_TIME"] = "2"
    try:
        count._count = lambda *a: spin()
        (n, why), took = raises(count.count_path, "/nonexistent.smt2", {"s": 1})
        check("a count that runs long is uncounted at the limit", n is None and took < 10,
              f"{n} {why} after {took:.1f}s")
        check("with the reason the report counts as a time limit",
              "did not return in time" in why, why)
        count._count = lambda *a: (_ for _ in ()).throw(bvcount.Unsupported("a store"))
        n, why = count.count_path("/nonexistent.smt2", {"s": 1})
        check("a refusal is still a reason, not a traceback",
              n is None and why.startswith("Unsupported"), why)
    finally:
        count._count = saved_count
        if saved_env is None:
            os.environ.pop("VP_COUNT_TIME", None)
        else:
            os.environ["VP_COUNT_TIME"] = saved_env

    try:
        import pyganak                                          # noqa: F401
    except ImportError:
        print("  no pyganak in this interpreter; the counter checks are skipped")
    else:
        print("[the path shape that held the phase for hours]")
        with tempfile.TemporaryDirectory() as d:
            smt2, cnf = os.path.join(d, "path.smt2"), os.path.join(d, "path.cnf")
            open(smt2, "w").write(sink_path())
            f = bvcount.load_formula(smt2)
            saved = bvcount.SYMBOLIC_INDEX_CAP
            bvcount.SYMBOLIC_INDEX_CAP = 256
            try:
                bvcount.bitblast(f, {"s": 146}, cnf, [])      # the one ite chain
            finally:
                bvcount.SYMBOLIC_INDEX_CAP = saved
            r, took = raises(bvcount.run_ganak_py, cnf, 3)
            check("pyganak on its ite chain returns at its timeout",
                  took < 10 and (isinstance(r, subprocess.TimeoutExpired)
                                 or (isinstance(r, tuple) and r[0] == SINK_COUNT)),
                  f"{r!r:.80} after {took:.1f}s")
            os.environ["VP_COUNT_TIME"] = "300"
            try:
                (n, why), took = raises(count.count_path, smt2, {"s": 146}, "ganak", cnf)
            finally:
                if saved_env is None:
                    os.environ.pop("VP_COUNT_TIME", None)
                else:
                    os.environ["VP_COUNT_TIME"] = saved_env
            check(f"split on the length, the path is counted exactly ({took:.0f}s)",
                  n == SINK_COUNT, f"{n} {why[:120]}")

    print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
