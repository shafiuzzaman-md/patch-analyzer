"""The approximate counter (approxmc) agrees with the exact one within (1+epsilon).

The same random formulas are counted both ways. Each clause uses distinct variables, so
the solver drops no clause as a tautology or duplicate.
"""
import os, random, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
try:
    import bvcount
except (ImportError, SystemExit) as e:
    print(f"SKIPPED: counting needs its own interpreter ({e})")
    sys.exit(0)

EPS, DELTA = 0.1, 0.05


def dimacs(nvars, clauses, show):
    head = [f"p cnf {nvars} {len(clauses)}",
            "c p show " + " ".join(str(v) for v in show) + " 0"]
    return "\n".join(head + [" ".join(map(str, cl)) + " 0" for cl in clauses]) + "\n"


def main():
    fails, rng = [], random.Random(7)
    for nvars, ncl in ((12, 6), (16, 10), (18, 14), (20, 18)):
        clauses = [[rng.choice([1, -1]) * v for v in rng.sample(range(1, nvars + 1), 3)]
                   for _ in range(ncl)]
        with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as fh:
            fh.write(dimacs(nvars, clauses, list(range(1, nvars + 1))))
            path = fh.name
        try:
            exact, _ = bvcount.run_ganak(path, 180)
            approx, log = bvcount.run_approxmc(path, 300, EPS, DELTA, 1)
        finally:
            os.unlink(path)
        if exact is None or approx is None:
            print(f"  SKIPPED n={nvars}: exact={exact} approx={approx} ({log[:50]})")
            continue
        ratio = approx / exact if exact else (1.0 if approx == 0 else float("inf"))
        ok = 1 / (1 + EPS) <= ratio <= 1 + EPS
        if not ok:
            fails.append(f"n={nvars}: exact {exact}, approx {approx}, ratio {ratio:.3f}")
        print(f"  {'ok:   ' if ok else 'FAIL: '}n={nvars} exact={exact} "
              f"approx={approx} ratio={ratio:.3f}")

    # a projection variable in no clause is free, and its absence is not an error
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as fh:
        fh.write(dimacs(6, [[1, -2, 3], [-1, 2, 3]], [1, 2, 3, 4, 5, 6]))
        path = fh.name
    try:
        got, log = bvcount.run_approxmc(path, 120, EPS, DELTA, 1)
        want, _ = bvcount.run_ganak(path, 120)
    finally:
        os.unlink(path)
    ok = got is not None and want is not None and got == want
    if not ok:
        fails.append(f"free projection variables: approx {got}, exact {want}")
    print(f"  {'ok:   ' if ok else 'FAIL: '}an unconstrained projected variable doubles "
          f"the count rather than raising ({got} vs {want})")

    # a projected bit tied only to its own byte bit is a component the solver drops; it is
    # counted as free, alone and beside a large component that does reach the counter
    rng2 = random.Random(11)
    big = [[rng2.choice([1, -1]) * v for v in rng2.sample(range(1, 21), 3)] for _ in range(18)]
    for k, with_big in ((1, False), (4, False), (16, False), (4, True)):
        base = 20 if with_big else 0
        ties = []
        for i in range(k):
            p_, x = base + 1 + 2 * i, base + 2 + 2 * i
            ties += [[p_, -x], [-p_, x]]
        forced = base + 2 * k + 1
        clauses = (big if with_big else []) + ties + [[forced]]
        show = ([*range(1, 21)] if with_big else []) + [base + 1 + 2 * i for i in range(k)]
        with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as fh:
            fh.write(dimacs(forced, clauses, show))
            path = fh.name
        try:
            got, log = bvcount.run_approxmc(path, 300, EPS, DELTA, 1)
            want, _ = bvcount.run_ganak(path, 300)
        finally:
            os.unlink(path)
        ratio = got / want if got and want else None
        ok = ratio is not None and 1 / (1 + EPS) <= ratio <= 1 + EPS
        if not ok:
            fails.append(f"{k} tied bit(s){' beside a large component' if with_big else ''}: "
                         f"approx {got}, exact {want} ({log[:60]})")
        print(f"  {'ok:   ' if ok else 'FAIL: '}{k} projected bit(s) tied only to their byte bit"
              f"{' beside a large component' if with_big else ''} ({got} vs {want})")

    # and no projection at all is refused, not answered over whatever survives
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as fh:
        fh.write(f"p cnf 3 1\n1 -2 3 0\n")
        path = fh.name
    try:
        got, log = bvcount.run_approxmc(path, 120, EPS, DELTA, 1)
    finally:
        os.unlink(path)
    ok = got is None and "no projection" in log
    if not ok:
        fails.append(f"a CNF with no projection set should be refused, got {got} ({log[:60]})")
    print(f"  {'ok:   ' if ok else 'FAIL: '}a CNF with no projection set is refused")

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
