#!/usr/bin/env python3
"""A select at an index the path did not fix is counted over the positions the path admits.

The exact count splits the path into one leaf per feasible tuple of index values, and a
single formula expands the read over [lo, hi]. Every count is checked against brute
force, evaluated with z3's array semantics. Run under the counting interpreter, the one
with z3.
"""
import itertools, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "patch_impact_analysis"))
try:
    import z3
    import bvcount
except (ImportError, SystemExit) as e:
    print(f"SKIPPED: {e}")
    sys.exit(0)

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def sel(k):
    return f"(select a (_ bv{k} 32))"


def path(width, pins, body, small=None):
    """A path over array `a`: the pinned bytes, every other byte k below small.get(k, 3),
    and body."""
    small = small or {}
    conj = [f"(= {sel(k)} (_ bv{v} 8))" for k, v in pins.items()]
    conj += [f"(bvult {sel(k)} (_ bv{small.get(k, 3)} 8))" for k in range(width) if k not in pins]
    conj.append(body)
    text = ("(declare-fun a () (Array (_ BitVec 32) (_ BitVec 8)))\n"
            + "".join(f"(assert {c})\n" for c in conj))
    domain = [[pins[k]] if k in pins else list(range(small.get(k, 3))) for k in range(width)]
    return text, domain


def brute(f, width, domain):
    """Models of f over the bytes of `a`, by evaluating f on every concrete array."""
    a = z3.Array("a", z3.BitVecSort(32), z3.BitVecSort(8))
    n = 0
    for vals in itertools.product(*domain):
        arr = z3.K(z3.BitVecSort(32), z3.BitVecVal(0, 8))
        for k, v in enumerate(vals):
            arr = z3.Store(arr, k, v)
        r = z3.simplify(z3.substitute(f, (a, arr)))
        assert z3.is_true(r) or z3.is_false(r), r
        n += z3.is_true(r)
    return n


def counts(f, arrays, d):
    """(exact over the leaves, ganak over the single ite-chain formula, leaves)."""
    cnf = os.path.join(d, "p.cnf")
    leaves = len(bvcount.index_leaves(f, arrays, [])[0])
    exact, log = bvcount.count_exact(f, arrays, cnf, [], timeout=120)
    bvcount.bitblast(f, arrays, cnf, [])
    chain, _ = bvcount.run_ganak(cnf, 120)
    return exact, chain, leaves, log


# i = a[0] as a 32-bit index; j = a[1] a[2] big-endian, as KLEE builds a wider field
I = f"((_ zero_extend 24) {sel(0)})"
J = f"(bvor (bvshl ((_ zero_extend 24) {sel(1)}) (_ bv8 32)) ((_ zero_extend 24) {sel(2)}))"
CASES = [
    # name, width, pins, body, expected leaves (None: not checked), bounds on bytes
    ("one read, index confined by the path",
     7, {}, f"(and (bvule {I} (_ bv3 32)) (= (select a (bvadd (_ bv2 32) {I})) (_ bv1 8)))", 3),
    ("reads at i and i+1 together",
     7, {}, f"(and (bvult {I} (_ bv3 32)) (not (= (select a (bvadd (_ bv3 32) {I})) "
            f"(select a (bvadd (_ bv4 32) {I})))))", 3),
    ("a read whose value is the next read's index",
     6, {}, f"(and (bvule {I} (_ bv2 32)) (= (select a ((_ zero_extend 24) "
            f"(select a (bvadd (_ bv1 32) {I})))) (_ bv2 8)))", None),
    ("positions pinned to one value inside the range",
     8, {3: 0, 4: 0, 5: 0}, f"(and (bvult {I} (_ bv7 32)) (= (select a (bvadd (_ bv1 32) {I})) "
                            f"(_ bv0 8)))", None, {0: 8}),
    ("an index built from two bytes, confined by a wider comparison",
     7, {}, f"(and (bvule {J} (_ bv2 32)) (not (= (select a (bvadd (_ bv3 32) {J})) (_ bv0 8))))", 3),
    ("an index the path fixes to one value",
     6, {}, f"(and (= {sel(0)} (_ bv1 8)) (= (select a (bvadd (_ bv2 32) {I})) (_ bv2 8)))", 1),
    ("a path with no model",
     5, {}, f"(and (bvugt {I} (_ bv8 32)) (= (select a {I}) (_ bv0 8)))", 0),
]


def random_cases(n, seed=11):
    """Paths with one to three reads at indices offset from input bytes, compared with a
    constant or with each other, some reading the value another read returned."""
    import random
    rng, out = random.Random(seed), []
    for c in range(n):
        width = 6
        reads = []
        for _ in range(rng.randint(1, 3)):
            base = sel(rng.randrange(width)) if not reads or rng.random() < 0.7 else reads[-1]
            reads.append(f"(select a (bvadd (_ bv{rng.randrange(3)} 32) ((_ zero_extend 24) {base})))")
        conj = [f"(bvult ((_ zero_extend 24) {sel(0)}) (_ bv{rng.randint(1, 3)} 32))"]
        for r in reads:
            op = rng.choice(["=", "distinct", "bvult", "bvuge"])
            rhs = rng.choice([f"(_ bv{rng.randrange(3)} 8)", sel(rng.randrange(width))])
            conj.append(f"({op} {r} {rhs})")
        out.append((f"random path {c}", width, {}, f"(and {' '.join(conj)})", None))
    return out


def main():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "path.smt2")
        print("[the count over the feasible positions agrees with brute force]")
        for name, width, pins, body, want_leaves, *small in CASES + random_cases(8):
            text, domain = path(width, pins, body, *small)
            open(p, "w").write(text)
            f = bvcount.load_formula(p)
            want = brute(f, width, domain)
            exact, chain, leaves, log = counts(f, {"a": width}, d)
            check(f"{name}: split count {exact} is brute force's {want}", exact == want, log[-200:])
            check(f"{name}: and so is the ite chain's", chain == want, str(chain))
            if want_leaves is not None:
                check(f"{name}: {want_leaves} leaves, one per feasible index value",
                      leaves == want_leaves, str(leaves))

        print("[the cap applies to the feasible positions, not the declared width]")
        # Needle_len n is 1 by the path, and the read at 8 + n lands on
        # byte 9 of an 83-byte object whose other bytes the path pins
        W = 83
        pins = "".join(f"(assert (= (select vp_sink (_ bv{k} 32)) (_ bv0 8)))\n"
                       for k in list(range(8)) + list(range(10, W)))
        n64 = "((_ zero_extend 56) (select needle_len (_ bv0 32)))"
        for neg, want in ((False, 1), (True, 255)):
            read = f"(= (_ bv44 8) (select vp_sink ((_ extract 31 0) (bvadd (_ bv8 64) {n64}))))"
            open(p, "w").write(
                "(declare-fun needle_len () (Array (_ BitVec 32) (_ BitVec 8)))\n"
                "(declare-fun vp_sink () (Array (_ BitVec 32) (_ BitVec 8)))\n" + pins +
                f"(assert (= (select vp_sink (_ bv8 32)) (_ bv97 8)))\n"
                f"(assert (not (= (select needle_len (_ bv0 32)) (_ bv0 8))))\n"
                f"(assert (not (bvult (_ bv1 64) {n64})))\n"
                f"(assert {'(not ' + read + ')' if neg else read})\n")
            f = bvcount.load_formula(p)
            saved, bvcount.SYMBOLIC_INDEX_CAP = bvcount.SYMBOLIC_INDEX_CAP, 4
            try:
                got, log = bvcount.count_exact(f, {"needle_len": 1, "vp_sink": W},
                                               os.path.join(d, "p.cnf"), [], timeout=120)
            except bvcount.Unsupported as e:
                got, log = None, str(e)
            finally:
                bvcount.SYMBOLIC_INDEX_CAP = saved
            check(f"an 83-byte object read at a one-position index counts under a cap of 4 "
                  f"({'not ' if neg else ''}44 there: {want})", got == want, f"{got} {log[-120:]}")

        text, _ = path(10, {}, f"(= (select a (bvadd (_ bv3 32) {I})) (_ bv1 8))")
        open(p, "w").write(text)
        f = bvcount.load_formula(p)
        saved, bvcount.SYMBOLIC_INDEX_CAP = bvcount.SYMBOLIC_INDEX_CAP, 2
        try:
            for route, call in (("split", lambda: bvcount.index_leaves(f, {"a": 10}, [])),
                                ("chain", lambda: bvcount.substitute_selects(f, {"a": 10}, []))):
                try:
                    call()
                    refused = ""
                except bvcount.Unsupported as e:
                    refused = str(e)
                check(f"three feasible positions are refused under a cap of 2 ({route})",
                      "cap" in refused, refused)
        finally:
            bvcount.SYMBOLIC_INDEX_CAP = saved

    print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
