#!/usr/bin/env python3
"""test_separation_on_run_paths.py -- separation is decided on the paths that ran, and a domain where every explored path violates M
is reported even when the run stopped at its limit.

Where every explored path violates M, no safe input is found and the functionality ratio has no denominator.
Two things would keep that from being reported:

1. a separation that counts the engine's leftovers. A state that terminated early or hit an engine limit
   writes a.smt2 like any other, so files > violating can hold on .early states that never ran to a decision.
2. the contract's own all-violating test is guarded by exploration_completed, so a derivation stopped at its
   time limit skips it.

1. path_counts separates the paths that ran from the artifacts, by error kind and by a .early file.
2. separation rests on the clean count, so a run whose only non-violating paths are artifacts does not separate.
3. the keys other test files stub stay as they are, and the clean and excluded counts are added beside them.
4. diagnose reports an all-violating domain on a run that did not complete, as a lower bound, naming what cannot be
   measured.
5. it reports the completed case with that branch's own text.
6. it is a report and not a refusal: the signal is one the differential phase already knows.
Ends with ALL TESTS PASSED.
"""
import inspect, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import widen as WD, synthesize as SY, kleefacts                                # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

def kleeout(spec):
    """A run's output directory: spec maps a stem to None (ran), or an error kind, or "early"."""
    d = tempfile.mkdtemp()
    for stem, kind in spec.items():
        open(os.path.join(d, stem + ".smt2"), "w").write("(assert true)")
        if kind == "early":
            open(os.path.join(d, stem + ".early"), "w").write("Memory limit exceeded")
        elif kind:
            open(os.path.join(d, stem + "." + kind + ".err"), "w").write("an error")
    return d

print("[1. path_counts]")
d = kleeout({"test000001": None, "test000002": None, "test000003": "early",
             "test000004": kleefacts.ENGINE_LIMIT[0], "test000005": "vpm"})
errs = kleefacts.error_paths(d)
paths, clean, excluded = WD.path_counts(d, errs)
check("every path condition is counted as a path", paths == 5, (paths, clean, excluded))
check("an early termination is not a path that ran", "early" in excluded, excluded)
check("nor is an engine limit", kleefacts.ENGINE_LIMIT[0] in excluded, excluded)
check("a violating path did run, so it is clean", clean == 3, (clean, excluded))
check("and the excluded kinds are counted", sum(excluded.values()) == 2, excluded)
check("an empty directory counts nothing", WD.path_counts(kleeout({}), {}) == (0, 0, {}))

print("[2. separation rests on the clean count]")
src = inspect.getsource(WD.run) if hasattr(WD, "run") else ""
check('"safe" is clean > viol, not files > viol', '"safe": clean > viol' in src and '"safe": files > viol' not in src,
      [l.strip() for l in src.splitlines() if '"safe"' in l])
check("and the counts come from path_counts", "files, clean, excluded = path_counts(kout, errs)" in src, src[:300])
# the shape: 95 non-violating paths, every one an artifact
d2 = kleeout(dict({"t%06d" % i: "vpm" for i in range(5)}, **{"e%06d" % i: "early" for i in range(95)}))
p2, c2, x2 = WD.path_counts(d2, kleefacts.error_paths(d2))
check("on that shape the old count separated", p2 > 5, (p2, c2))
check("and the new one does not", not (c2 > 5), (p2, c2, x2))

print("[3. the keys other tests stub are unchanged]")
for k in ('"violating": viol', '"paths": files', '"completed"', '"used": sorted(used)', '"witness": wit'):
    check("still returned: %s" % k, k in src)
for k in ('"clean": clean', '"excluded": excluded'):
    check("added beside them: %s" % k, k in src)

print("[4. an all-violating domain on a run that did not complete]")
# diagnose reads these directly, so the stubs carry them all
def contract(paths, viol):
    """The shape of a contract on disk whose run did not complete: by sanitizer, full false and
    fires_on == replayed == 1, so the completed-exploration branch cannot fire on it."""
    return {"domain": {"paths": paths, "exploration_completed": False, "inputs": None, "queries": 10},
            "violation": {"present": True, "paths": viol, "witness": [1, 2], "raw_paths": viol},
            "bound_validation": {"checked": True, "by": "sanitizer", "sanitizer": {}, "scope": "the report",
                                 "replayed": 1, "full": False, "fires_on": 1, "missed": 0, "spurious": 0,
                                 "first_missed": [], "first_spurious": [], "per_path_mismatch": 0,
                                 "witness_replayed": 0, "assumes": False, "declared_span": 802,
                                 "object_bytes": 18},
            "observation": {"bytes": [1], "source": "undo log write set"},
            "coverage": {"blocks": 320, "reached": 128, "fraction": 0.4},
            "escapes_v": [], "refusal": None, "harness_unsound": None, "stubs": [], "callbacks": []}
C = contract(24559, 24559)
FACTS = {"exploration_completed": False, "queries": 10, "reasons": ["the time limit"], "undefined": []}
NOTES = {"unsound": [], "kinds": {}}
sig, detail = SY.diagnose(C, FACTS, 24559, NOTES)
check("it is reported", sig == "DOMAIN_ALL_CRASHING", (sig, detail[:200]))
check("the detail names the count and that it is a lower bound",
      "24559" in detail and "lower bound" in detail, detail)
check("and says the functionality ratio has no denominator",
      "no denominator" in detail, detail)
check("and that a verdict rests on the violating paths alone", "violating paths alone" in detail, detail)

print("[5. the completed case keeps its own text]")
sig2, detail2 = SY.diagnose(C, dict(FACTS, exploration_completed=True), 24559, NOTES)
check("still reported", sig2 == "DOMAIN_ALL_CRASHING", (sig2, detail2[:160]))
check("with the branch that was already there",
      "no input is left to" in detail2 and "lower bound" not in detail2, detail2[:300])
sep = SY.diagnose(contract(213, 178), FACTS, 213, NOTES)
check("a domain that separates is not reported as all crashing",
      not (isinstance(sep, tuple) and sep[0] == "DOMAIN_ALL_CRASHING"), sep)

print("[6. a contract on disk names it when read back]")
check("diagnose_contract reads exploration_completed out of the contract",
      "exploration_completed" in inspect.getsource(SY.diagnose_contract), inspect.getsource(SY.diagnose_contract))
check("the signal is one the differential phase already knows",
      "DOMAIN_ALL_CRASHING" in SY.SIGNALS, sorted(SY.SIGNALS)[:6])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
