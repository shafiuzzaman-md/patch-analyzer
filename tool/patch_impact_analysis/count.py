#!/usr/bin/env python3
"""count.py -- turn path classes into input counts.

Each path's constraints are model-counted over the input bytes into six cells that partition
the domain. VP_COUNTER=ganak counts every cell exactly; split counts every functionality cell
with approxmc. A divergent or equivalent path whose exact count times out is left uncounted, unless
VP_APPROX_FALLBACK=1 asks for approxmc (see FALLBACK). crosscheck/enumerate.py checks small domains
by brute force.

Needs an interpreter with z3, named by $VP_PYTHON if the environment sets one:

    ../.venv-count/bin/python count.py [candidate] [N]
"""
from __future__ import annotations
import re, time
import glob, json, os, subprocess, sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
VP   = os.path.dirname(HERE)
try:
    import bvcount                                          # needs z3
except ImportError as _e:                                   # pragma: no cover
    sys.exit(f"counting needs z3 ({_e}). Run this under $VP_PYTHON, or "
             f"{VP}/.venv-count/bin/python, or install z3-solver.")
import targetspec, engine, ktest, kleefacts                   # noqa: E402
import contract as contract_mod                             # noqa: E402
import classify as C                                       # noqa: E402
import signals as SIG                                       # noqa: E402


# Objects the harness makes symbolic on some paths only (a klee_make_symbolic under a branch):
# no fixed domain holds them, so a count treats them as it treats the havoc stubs' values.
PATH_DEPENDENT = set()


def path_dependent(outdir):
    """The objects one path's test holds and another's lacks, the engine's own records aside."""
    every, seen = None, set()
    for k in sorted(glob.glob(os.path.join(outdir, "*.ktest"))):
        try:
            names = {nm for nm, _ in ktest.read(k)}
        except ValueError:
            continue
        seen |= names
        every = names if every is None else every & names
    return {n for n in seen - (every or set()) if n not in ktest.RECORD_OBJECTS}


# KLEE names the k-th object a path makes under a name it already used "<name>_<k>" in the path's
# constraints (vp_hvr: one marker per havoc call), while the ktest keeps the plain name; such an array
# is declared under KLEE's name and is the same kind of object as the name it repeats
ALIAS = {}


def base(n):
    """The object's own name: the name a repeated object repeats (ALIAS), else n."""
    return ALIAS.get(n, n)


def input_arrays(arrays):
    """The harness's objects, which is what a count is a count of. A havoc stub's value and a patch variable
     are not inputs of the domain, so they are projected out and a cell holds an input where SOME value of
    them puts it there."""
    return {n for n in arrays if base(n) not in ktest.RECORD_OBJECTS and not base(n).startswith(ktest.HAVOC_PREFIX)
            and not base(n).startswith(ktest.PATCH_VAR_PREFIX) and n not in PATH_DEPENDENT}


def declared_arrays(outdir):
    """Every symbolic object any path of the run created, with its largest size, plus the
    engine's two record objects at the size the composed callee gives them."""
    arrays = {}
    for k in sorted(glob.glob(os.path.join(outdir, "*.ktest"))):
        try:
            objs = ktest.read(k)
        except ValueError:
            continue            # a file the engine left unreadable declares nothing
        seen = {}
        for nm, b in objs:
            k = seen.get(nm, 0)
            seen[nm] = k + 1
            name = nm if k == 0 else f"{nm}_{k}"
            if k:
                ALIAS[name] = nm
            arrays[name] = max(arrays.get(name, 0), len(b))
    for nm in ("vp_rec", "vp_win"):
        arrays.setdefault(nm, ktest.RECORD_BYTES)
    return arrays


# ApproxMC's estimate is within a factor 1+EPSILON of the count with probability 1-DELTA.
EPSILON = float(os.environ.get("VP_APPROX_EPSILON", "0.1"))
DELTA = float(os.environ.get("VP_APPROX_DELTA", "0.05"))
# A divergent or equivalent path whose exact count times out can be counted approximately
# instead, with VP_APPROX_FALLBACK=1. Off by default. pyapproxmc is not used: it discards variables
# its own preprocessing finds unconstrained and counts over the rest, which bvcount cannot see, so it
# returns 1 for twenty free projected variables standing for 2 ** 20. An uncounted path is honest, a
# count that low is not. The fallback needs the approxmc binary that bvcount.APPROXMC names.
FALLBACK = os.environ.get("VP_APPROX_FALLBACK", "0") != "0"
# The criteria of the fallback. With VP_APPROX_FALLBACK=1 a path is counted approximately only when
#   (a) its cell is a functionality cell (ESTIMABLE: divergent, equivalent, trivially equivalent); remaining,
#       introduced and removed are never estimated, since one remaining or introduced input decides the verdict
#       and removed is the vulnerability space's size;
#   (b) its exact count stopped at the counter's time limit (not an unsupported formula, a counter that died,
#       or a path the phase's time never reached), and the phase still has time;
#   (c) a trusted approxmc binary is installed (bvcount.approxmc_trusted: it passes a self-test on the shapes
#       pyapproxmc got wrong), and at most APPROX_MAX paths of the run need it;
#   (d) the binary agrees within (1+EPSILON) with the exact counter on up to APPROX_CALIBRATE of this run's own
#       exactly counted functionality paths (the largest ones); with none to compare, or one outside the
#       bound, the paths stay uncounted;
#   (e) under havoc stubs an estimated path enters a cell only as a path that shares no input with another
#       (a group of one in worst_cells); a union is never estimated, since a cell is a difference of unions.
# Each of the k estimates runs at confidence 1 - DELTA / k, so all of them hold together with probability at
# least 1 - DELTA. An estimate never changes a verdict: the verdict is the handoff's.
APPROX_MAX = int(os.environ.get("VP_APPROX_MAX_PATHS", "16"))
APPROX_CALIBRATE = int(os.environ.get("VP_APPROX_CALIBRATE", "3"))
# what the fallback did in the last impact(): {"paths", "delta_each", "calibrated", "refused"}
APPROX_LOG = {}
# the confidence parameter and the time of the approximate count in progress (set by impact, read in the child)
_APPROX_DELTA = None
_APPROX_BUDGET = None
TIMED_OUT = "did not return in time"


def approx_ready():
    """(True, how) when the fallback's counter can be trusted (criterion c), else (False, why)."""
    return bvcount.approxmc_trusted(EPSILON)


def within_bound(estimate, exact):
    """Whether an estimate lies within (1+EPSILON) of an exact count (0 only for 0)."""
    if exact == 0 or estimate == 0:
        return exact == estimate
    f = 1 + Fraction(str(EPSILON))
    return Fraction(exact) / f <= estimate <= Fraction(exact) * f


def _set_approx(delta, deadline):
    """The confidence parameter and the time limit of the next approximate count: the counter's own limit
    (VP_APPROX_TIME, by default VP_COUNT_TIME), cut to what the phase has left."""
    global _APPROX_DELTA, _APPROX_BUDGET
    _APPROX_DELTA = delta
    if delta is None:
        _APPROX_BUDGET = None
        return
    own = int(os.environ.get("VP_APPROX_TIME") or os.environ.get("VP_COUNT_TIME", "600"))
    _APPROX_BUDGET = max(1, min(own, int(deadline - time.time()))) if deadline else own


def total_range(total, approx):
    """The fewest and the most inputs that cells summing to `total` stand for, when `approx`
    of that total is approxmc's estimate. In fractions, since a domain can outgrow a float."""
    f = 1 + Fraction(str(EPSILON))
    return total - approx + approx / f, total - approx + approx * f


def counter_for(cell, mode):
    """The counter for a cell: ganak, except approxmc for cells outside EXACT_CELLS in split
    mode. An empty cell is exact either way, since approxmc returns 0 only when unsatisfiable."""
    return "ganak" if mode != "split" or cell in EXACT_CELLS else "approxmc"


def count_path(smt2, arrays, counter="ganak", cnf=None):
    """How many inputs satisfy this path's constraints.

    Every symbolic object is declared, not just the input, so a select on any of
    them can be read; the count is projected onto the input objects alone. A shape
    the counter cannot handle comes back as (None, reason), never as an exception.

    VP_COUNT_TIME bounds encoding and counting together, in a child killed on expiry,
    since pyganak ignores timeouts.
    """
    out = cnf or (smt2 + ".cnf")
    budget = int(os.environ.get("VP_COUNT_TIME", "600"))
    if counter == "approxmc" and _APPROX_BUDGET:
        budget = int(_APPROX_BUDGET)
    try:
        return bvcount.bounded(budget, _count, smt2, arrays, counter, out, budget)
    # ValueError as well: the counters raise it for a formula they will not take.
    except (bvcount.Unsupported, bvcount.z3.Z3Exception, ValueError, bvcount.CounterDied) as e:
        return None, f"{type(e).__name__}: {e}"
    except subprocess.TimeoutExpired:
        return None, "the counter did not return in time"


def _count(smt2, arrays, counter, out, budget):
    """count_path's work, run in the bounded child."""
    f = bvcount.load_formula(smt2)
    if counter == "ganak":
        return bvcount.count_exact(f, arrays, out, [], project=input_arrays(arrays),
                                   timeout=budget)
    bvcount.bitblast(f, arrays, out, [], project=input_arrays(arrays))
    return bvcount.run_approxmc(out, budget, EPSILON, _APPROX_DELTA or DELTA, 1)


def count_conj(smt2, extra, arrays, counter="ganak"):
    """count_path for the conjunction of a path's constraints with one more path condition
    given as SMT-LIB text. The extra text's arrays other than the input objects are renamed
    apart first: its record and havoc objects (vp_mfail, vp_rec, vp_hv_*) belong to another run and
    are existential, never the path's own. The count is projected onto the input objects."""
    budget = int(os.environ.get("VP_COUNT_TIME", "600"))
    keep = input_arrays(arrays)
    decl = r"\(declare-fun\s+(\w+)\s+\(\)\s+\(Array"
    for nm in set(re.findall(decl, extra)):
        if nm not in keep:
            extra = re.sub(r"\b%s\b" % re.escape(nm), nm + "__other", extra)
    arr = dict(arrays)
    for nm in re.findall(decl, extra):
        if nm in arr:
            continue
        idx = [int(k) for k in re.findall(r"\(select\s+" + re.escape(nm) + r"\s+\(_ bv(\d+) 32\)", extra)]
        arr[nm] = max(idx) + 1 if idx else ktest.RECORD_BYTES
    try:
        return bvcount.bounded(budget, _count_conj, smt2, extra, arr, counter, smt2 + ".conj.cnf", budget, keep)
    except (bvcount.Unsupported, bvcount.z3.Z3Exception, ValueError, bvcount.CounterDied) as e:
        return None, f"{type(e).__name__}: {e}"
    except subprocess.TimeoutExpired:
        return None, "the counter did not return in time"


def _count_conj(smt2, extra, arrays, counter, out, budget, keep=None):
    f = bvcount.z3.And(bvcount.load_formula(smt2), bvcount.z3.And(*bvcount.z3.parse_smt2_string(extra)))
    project = {n for n in arrays if base(n) not in ktest.RECORD_OBJECTS and n in input_arrays(arrays)
               and (keep is None or n in keep)}
    if counter == "ganak":
        return bvcount.count_exact(f, arrays, out, [], project=project, timeout=budget)
    bvcount.bitblast(f, arrays, out, [], project=project)
    return bvcount.run_approxmc(out, budget, EPSILON, DELTA, 1)


# The havoc stubs' values (the havoc runtime, vp_hv_*): symbolic results of calls the PoC run never made.
HAVOC_PREFIX = getattr(ktest, "HAVOC_PREFIX", "vp_hv_")
# Where a stub's symbolic result decides a cell, one input can sit on paths of several cells; it is
# counted once, in its worst cell, in this order (V an upper bound, the equivalent share a lower one).
WORST_ORDER = ("remaining", "introduced", "divergent", "environment_incomplete", "stub_inconsistent",
               "candidate_off_object", "removed",
               "capacity_set_aside", "equivalent", "trivially_equivalent")
# the near-null paths off the object (envfault.py): their own cell, in neither V nor R
ENV = "environment_incomplete"
# the candidate's pointer errors off the target object (cand_witness.py): their own cell, in neither V nor R
OFF = "candidate_off_object"
# the paths the undo log's overflow left unmeasured (capacity.py): their own cell, in neither V nor R
CAP = "capacity_set_aside"
# the paths on which the candidate fails M only under a stub (stub_aside.py): their own cell, in neither V nor R
STUB = "stub_inconsistent"


# how impact() last assigned inputs to cells: None (each path's own) or "worst_cell" (havoc stubs)
ASSIGNMENT = None
# {cell: how many of its paths went uncounted}. A cell that is zero only because its own paths were
# never counted must not print as a measured zero.
UNCOUNTED_BY_CELL = {}
# {cell: inputs}: violating paths the vulnerable version never ran on and the count could not split, filed
# under remaining, by the reading of the vulnerable version replayed alone on their witness
UNSPLIT_WITNESS = {}


def havoc_arrays(arrays):
    """The havoc stubs' arrays among a run's symbolic objects, and the objects symbolic on some paths only."""
    return {n for n in arrays if base(n).startswith(HAVOC_PREFIX) or n in PATH_DEPENDENT}


def count_union(smt2s, arrays, counter="ganak"):
    """How many inputs satisfy at least one of the paths, projected onto the input objects (a havoc
    value is existential: the input is on some path for some stub result)."""
    # the worst-cell unions under havoc can take longer than one path (VP_COUNT_UNION_TIME, default the per-path time)
    budget = int(os.environ.get("VP_COUNT_UNION_TIME") or os.environ.get("VP_COUNT_TIME", "600"))
    try:
        return bvcount.bounded(budget, _count_union, list(smt2s), arrays, counter,
                               smt2s[0] + ".union.cnf", budget)
    except (bvcount.Unsupported, bvcount.z3.Z3Exception, ValueError, bvcount.CounterDied) as e:
        return None, f"{type(e).__name__}: {e}"
    except subprocess.TimeoutExpired:
        return None, "the counter did not return in time"


def _count_union(smt2s, arrays, counter, out, budget):
    f = bvcount.z3.Or(*[bvcount.load_formula(s) for s in smt2s])
    project = input_arrays(arrays) - havoc_arrays(arrays)
    if counter == "ganak":
        return bvcount.count_exact(f, arrays, out, [], project=project, timeout=budget)
    bvcount.bitblast(f, arrays, out, [], project=project)
    return bvcount.run_approxmc(out, budget, EPSILON, DELTA, 1)


def _renamed_apart(f, arrays, keep):
    """f with every array outside `keep` (the input objects) renamed, so two paths can be conjoined with their
    havoc, bookkeeping and path-dependent values independent: their projections overlap iff the conjunction is
    satisfiable."""
    z3 = bvcount.z3
    sort = z3.ArraySort(z3.BitVecSort(32), z3.BitVecSort(8))
    pairs = [(z3.Const(n, sort), z3.Const(n + "__other", sort)) for n in arrays if n not in keep]
    return z3.substitute(f, *pairs) if pairs else f


def overlap(a, b, arrays, keep, seconds=None):
    """Whether two paths share an input (projected onto `keep`): True, False, or True where z3 cannot tell."""
    z3 = bvcount.z3
    sv = z3.Solver()
    sv.set("timeout", int(1000 * (seconds or int(os.environ.get("VP_COUNT_OVERLAP_TIME", "20")))))
    sv.add(bvcount.load_formula(a), _renamed_apart(bvcount.load_formula(b), arrays, keep))
    r = sv.check()
    return r != z3.unsat


def components(smt2s, arrays, keep):
    """The paths grouped so that no input lies on paths of two groups (union-find over pairwise overlap)."""
    parent = {s: s for s in smt2s}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for i, a in enumerate(smt2s):
        for b in smt2s[i + 1:]:
            if find(a) == find(b):
                continue
            try:
                hit = bvcount.bounded(60, overlap, a, b, arrays, keep)
            except Exception:
                hit = True                       # cannot tell: kept together, so nothing is counted twice
            if hit:
                parent[find(b)] = find(a)
    groups = {}
    for x in smt2s:
        groups.setdefault(find(x), []).append(x)
    return list(groups.values())


def _conjuncts(f):
    """The path condition's constraints in KLEE's order (its smt2 is one left-nested and-chain), iteratively."""
    z3 = bvcount.z3
    out, stack = [], [f]
    while stack:
        x = stack.pop()
        if z3.is_and(x):
            stack.extend(reversed(x.children()))
        else:
            out.append(x)
    return out


_ARR = re.compile(r"\(select\s+([A-Za-z_][\w.]*)")


def components_fast(smt2s, arrays, keep, deadline=None):
    """components() from the fork tree: two paths of one exploration first differ at the branch that split them,
    so where the two differing constraints read only the input objects and contradict each other, no input lies on
    both. Every other pair (a split on a havoc, stub or bookkeeping value, or a shape this cannot read) falls back
    to the full overlap check, which keeps them together when it cannot tell. Returns (groups, stats); raises
    TimeoutError past `deadline` (the pairs are quadratic in the paths)."""
    z3 = bvcount.z3
    parts = {}
    for sm in smt2s:
        cs = _conjuncts(bvcount.load_formula(sm))
        parts[sm] = (cs, [c.sexpr() for c in cs])
    parent = {x: x for x in smt2s}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    stats = {"by_prefix": 0, "by_fallback": 0, "together": 0}
    for i, a in enumerate(smt2s):
        for b in smt2s[i + 1:]:
            if find(a) == find(b):
                continue
            if deadline is not None and time.time() > deadline:
                raise TimeoutError(f"{stats['by_prefix'] + stats['by_fallback']} pair(s) of {len(smt2s)} path(s) "
                                   f"compared")
            ca, sa = parts[a]
            cb, sb = parts[b]
            k = next((j for j in range(min(len(sa), len(sb))) if sa[j] != sb[j]), None)
            disjoint = False
            if k is not None:
                reads = set(_ARR.findall(sa[k])) | set(_ARR.findall(sb[k]))
                if reads and reads <= keep:
                    sv = z3.Solver()
                    sv.set("timeout", 2000)
                    sv.add(ca[k], cb[k])
                    disjoint = sv.check() == z3.unsat
            if disjoint:
                stats["by_prefix"] += 1
                continue
            stats["by_fallback"] += 1
            try:
                hit = bvcount.bounded(60, overlap, a, b, arrays, keep)
            except Exception:
                hit = True
            if hit:
                stats["together"] += 1
                parent[find(b)] = find(a)
    groups = {}
    for x in smt2s:
        groups.setdefault(find(x), []).append(x)
    return list(groups.values()), stats


WORST_LOG = {}


def worst_cells(paths_by_cell, arrays, counter="ganak", single=None, deadline=None, est=()):
    """The cells with each input in its worst cell (WORST_ORDER), never counting an input twice. The paths are
    split into groups that share no input (pairwise overlap, projected onto the input objects); a group of one path
    is its own count, and a larger group's cells are the differences of its cumulative unions in WORST_ORDER, exact
    (ganak) where it returns, else approxmc (an estimate). Returns (per, None, estimated cells, failed) where failed
    lists the groups no counter could take: their inputs are left out, so every cell is a lower bound and the
    caller reports them as uncounted, never as overlapping sums; or (None, why, set(), []) when nothing could be
    grouped. Past `deadline` the grouping stops (None, why) and the groups not yet counted are failed ones."""
    import time as _t
    t0 = _t.time()
    keep = input_arrays(arrays) - havoc_arrays(arrays)
    cell_of_path = {}
    for cell in WORST_ORDER:
        for sm in paths_by_cell.get(cell, []):
            cell_of_path.setdefault(sm, cell)
    allp = list(cell_of_path)
    per = {c: 0 for c in WORST_ORDER}
    estimated, failed = set(), []
    try:
        groups, gstats = components_fast(allp, arrays, keep, deadline)
    except TimeoutError as e:
        return None, f"grouping the paths did not return in time (the phase's {phase_budget()}s are spent; {e})", \
            set(), []
    except Exception as e:
        return None, f"grouping the paths failed: {type(e).__name__}: {str(e)[:80]}", set(), []
    WORST_LOG.clear()
    WORST_LOG.update(groups=len(groups), sizes=sorted((len(g) for g in groups), reverse=True)[:8],
                     grouping_s=round(_t.time() - t0, 1), pairs=gstats)
    approx_sum = 0
    for g in groups:
        if len(g) == 1 and single is not None and g[0] in single:
            per[cell_of_path[g[0]]] += single[g[0]]
            if g[0] in est:             # an estimate stands only for a path that shares no input
                estimated.add(cell_of_path[g[0]])
                approx_sum += single[g[0]]
            continue
        if deadline is not None and _t.time() > deadline:
            failed.append({"paths": len(g), "cells": sorted({cell_of_path[x] for x in g}),
                           "upper_bound": sum(single.get(x, 0) for x in g) if single else None,
                           "why": f"did not return in time (the phase's {phase_budget()}s are spent)"})
            continue
        seen, prev, ok = [], 0, True
        part = {}
        for cell in WORST_ORDER:
            mine = [x for x in g if cell_of_path[x] == cell]
            if not mine:
                continue
            seen += mine
            # a union is never estimated (criterion e): a cell here is a difference of cumulative unions,
            # and the difference of an estimate and a count is within no bound of the cell
            n, log = count_union(seen, arrays, counter)
            if n is None:
                ok = False
                break
            part[cell], prev = max(0, n - prev), max(n, prev)
        if ok:
            for c, v in part.items():
                per[c] += v
        else:
            failed.append({"paths": len(g), "cells": sorted({cell_of_path[x] for x in g}),
                           "upper_bound": sum(single.get(x, 0) for x in g) if single else None})
    WORST_LOG["seconds"] = round(_t.time() - t0, 1)
    WORST_LOG["approx"] = approx_sum
    return per, None, estimated, failed


def split_by_spec(smt2, n, split, arrays):
    """A candidate path the vulnerable version never ran on, split by the vulnerable
    version's own run: inputs it excluded are outside the domain, inputs on which it
    violates M are remaining, the rest are introduced. None when a count fails."""
    excl = 0
    for t in split["excluded"]:
        c, _ = count_conj(smt2, t, arrays)
        if c is None:
            return None
        excl += c
    rem = 0
    for t in split["violating"]:
        c, _ = count_conj(smt2, t, arrays)
        if c is None:
            return None
        rem += c
    return {"excluded": excl, "remaining": rem, "introduced": n - excl - rem}


def counts_by_class(outdir, arrays, counter="ganak", verbose=False):
    errs = kleefacts.error_paths(outdir)
    per = {}
    unknown = 0
    for k in sorted(glob.glob(os.path.join(outdir, "*.ktest"))):
        stem = os.path.basename(k)[:-len(".ktest")]
        smt2 = os.path.join(outdir, stem + ".smt2")
        if not os.path.exists(smt2):
            continue
        try:
            objs = ktest.read(k)
        except ValueError:
            unknown += 1        # a file the engine left unreadable is an uncounted path
            continue
        if stem in errs:
            kind, text = errs[stem]
            if kind == "early" or kind in kleefacts.ENGINE_LIMIT:
                continue
            # The same attribution differential analysis makes, from the error kind and
            # text and the candidate's window record.
            p, _ = engine.attribute_error(text, objs, None, stem, kind, cuts=engine.saved_cuts(outdir))
            if p is None:
                unknown += 1
                continue
            name = C.CLASS_NAME[C.classify(p)]
        else:
            rec = ktest.record(objs)
            if rec is None:
                unknown += 1
                continue
            # An epilogue record means both windows ran.
            p = C.Path(hit=rec["hit"], viol_v=rec["viol_v"], viol_p=rec["viol_p"],
                       eq=rec["eq"], v_ran=True)
            name = C.CLASS_NAME[C.classify(p)]
        n, log = count_path(smt2, arrays, counter)
        if n is None:
            unknown += 1
            if verbose:
                print(f"  {stem}: no count ({log[:60]})")
            continue
        per[name] = per.get(name, 0) + n
        if verbose:
            print(f"  {stem}: {name} -> {n}")
    return per, unknown


# The two families split the domain by whether the vulnerable version violated the
# bound there. `introduced` sits in the functionality family because its inputs did
# not crash before.
VULN_CELLS = (("removed",   "crashing inputs the patch removes"),
              ("remaining", "crashing inputs that remain, the fix is incomplete"))
FUNC_CELLS = (("introduced", "clean inputs it makes violate the bound"),
              ("divergent",  "the observable effects differ"),
              ("equivalent", "observationally equivalent"))
# Paths where no changed block ran count into equivalent and are reported beside it.
TRIVIAL = "trivially_equivalent"

# The ranking surfaces. `introduced` is lost safe space, not residual vulnerability.
#   safe space   = introduced + divergent + equivalent + trivially_equivalent
#   preserved    = equivalent + trivially_equivalent          (maximised)
#   lost         = introduced + divergent
VULN_SURFACE = ("remaining",)
FUNC_SURFACE = ("equivalent", TRIVIAL)
SAFE_SPACE = ("introduced", "divergent", "equivalent", TRIVIAL)
# `removed` is counted exactly too, since the completeness claim rests on it.
EXACT_CELLS = frozenset(VULN_SURFACE) | {"removed"}
# The fallback estimates only these, and the domain check bounds only their estimates; a violation
# cell is counted exactly, so split's estimate of `introduced` is held to equality there.
ESTIMABLE = frozenset({"divergent", "equivalent", TRIVIAL})


def cell_of(class_name, regression, v_ran=True):
    """Which of the six cells one classified path belongs to.

    A violating path the vulnerable version never ran on (v_ran clear) is filed
    under `remaining`, the reading that attributes nothing to the patch; the
    verdict carries VULNERABLE_NOT_RUN and names the count.
    """
    if class_name == "candidate_violates_bound":
        if not v_ran:
            return "remaining"
        return "introduced" if regression else "remaining"
    return {"crash_removed":     "removed",
            "effects_differ":    "divergent",
            "effects_agree":     "equivalent",
            "patch_not_reached": TRIVIAL}.get(class_name)


def phase_budget():
    """Seconds for the whole count: VP_COUNT_TOTAL, by default four paths' VP_COUNT_TIME."""
    return int(os.environ.get("VP_COUNT_TOTAL") or 4 * int(os.environ.get("VP_COUNT_TIME", "600")))


def count_order(outdir, paths):
    """The order to count the classified paths in: (cell, record) pairs, cheapest work first.

    Taking the paths as differential analysis wrote them lets one expensive cell spend the whole
    phase budget and leave a cheap one unmeasured. Two rules:

      1. the cells a verdict and V rest on go first. `remaining` carries the vulnerability surface
         and `removed` the crash-removal evidence, and a complete-fix claim is only as good as
         their exactness, while the functionality ratios are computed over the counted inputs and
         so tolerate a lower bound.
      2. within a tier the cheaper cell first, and within a cell the cheaper path first, so a cheap
         cell is never starved by an expensive one and the budget buys the most paths.

    Cost is estimated by the size of a path's constraints file, which costs one stat and no solver
    call. It decides ORDER only. Every count is still exact, an uncounted path still leaves its
    cell a lower bound, and UNCOUNTED_BY_CELL still records which cell lost paths, so what the
    report may claim is unchanged; what changes is how much of it is measured.
    """
    sized = []
    for i, rec in enumerate(paths):
        cell = cell_of(rec["class"], rec.get("regression", False), rec.get("v_ran", True))
        try:
            size = os.path.getsize(os.path.join(outdir, rec["ktest"] + ".smt2"))
        except OSError:
            size = 0                        # no constraints: impact() files it as uncounted, free
        sized.append((cell, size, i, rec))
    per_cell = {}
    for cell, size, _i, _rec in sized:
        per_cell[cell] = per_cell.get(cell, 0) + size

    def key(item):
        cell, size, i, _rec = item
        # tier 0: the cells that must be exact. tier 1: everything else, ratios over what was
        # counted. The index last keeps the order of equal-cost paths as the handoff wrote them.
        return (0 if cell in EXACT_CELLS else 1, per_cell.get(cell, 0), cell or "", size, i)

    return [(cell, rec) for cell, _s, _i, rec in sorted(sized, key=key)]


def impact(outdir, arrays, handoff, counter="ganak", verbose=False):
    """Count the classified paths into the six cells.

    `handoff` is what differential analysis wrote, the verdict and the classified paths; both are
    read, neither is recomputed. A run that produced feedback instead of a verdict
    is not counted at all.
    """
    global ASSIGNMENT, UNCOUNTED_BY_CELL, UNSPLIT_WITNESS
    ASSIGNMENT = None
    UNCOUNTED_BY_CELL = {}
    UNSPLIT_WITNESS = {}
    if "verdict" not in handoff:
        fb = handoff.get("feedback", {})
        return None, C.Feedback(fb.get("signal", "MEASUREMENT_INCONSISTENT"),
                                fb.get("detail", "differential analysis reached no verdict")), 0, 0, set()
    v = handoff["verdict"]
    per = {name: 0 for name, _ in VULN_CELLS + FUNC_CELLS}
    per[TRIVIAL] = 0
    per[ENV] = 0
    per[OFF] = 0
    per[CAP] = 0
    per[STUB] = 0
    unknown, unmeasured = 0, 0
    excluded_by_f = 0           # inputs of a candidate path the vulnerable version excludes
    uncounted = []
    estimated = set()           # cells whose number is a PAC estimate, not a count
    approx = 0                  # how much of the ESTIMABLE cells those estimates make up
    by_cell = {}                # each counted path's constraints, by cell (havoc: worst cells)
    single = {}                 # each counted path's own count, by its constraints file
    split_moved = {"introduced": 0, "excluded": 0}   # what split_by_spec moved off the split paths' remaining
    deferred = []               # functionality paths whose exact count timed out, for the fallback
    est_paths = set()           # the constraints files counted approximately
    # the phase as a whole is bounded too
    deadline = time.time() + phase_budget()
    for cell, rec in count_order(outdir, handoff["paths"]):
        smt2 = os.path.join(outdir, rec["ktest"] + ".smt2")
        if cell is None or not os.path.exists(smt2):
            unknown += 1
            uncounted.append(f"{rec['ktest']}: "
                             + ("no cell for its class" if cell is None
                                else "no constraints were written for it"))
            continue
        if time.time() > deadline:
            unknown += 1
            UNCOUNTED_BY_CELL[cell] = UNCOUNTED_BY_CELL.get(cell, 0) + 1
            # the counter did not time out on this path, the phase ran out before reaching it
            uncounted.append(f"{rec['ktest']}: not counted, the phase's {phase_budget()}s were "
                             f"spent before this path")
            continue
        which = counter_for(cell, counter)
        n, log = count_path(smt2, arrays, which)
        if (n is None and which == "ganak" and cell in ESTIMABLE and FALLBACK and TIMED_OUT in str(log)):
            # criteria (a) and (b): a functionality path whose exact count timed out waits for the fallback
            deferred.append((cell, rec, smt2, log))
            continue
        if n is None:
            unknown += 1
            UNCOUNTED_BY_CELL[cell] = UNCOUNTED_BY_CELL.get(cell, 0) + 1
            uncounted.append(f"{rec['ktest']}: {log.strip()[:100]}")
            if verbose:
                print(f"  {rec['ktest']}: no count ({log[:60]})")
            continue
        split = handoff.get("spec_split") or {}
        if (rec["class"] == "candidate_violates_bound" and not rec.get("v_ran", True)
                and split.get("complete") and which == "ganak"):
            parts = split_by_spec(smt2, n, split, arrays)
            if parts is not None and parts["introduced"] >= 0:
                per["remaining"] += parts["remaining"]
                per["introduced"] += parts["introduced"]
                excluded_by_f += parts["excluded"]
                # the worst-cell count takes the whole path as remaining (its first cell); the split's
                # introduced and excluded inputs are moved off it after, so the split paths stay in
                # the worst-cell unions
                by_cell.setdefault("remaining", []).append(smt2)
                split_moved["introduced"] += parts["introduced"]
                split_moved["excluded"] += parts["excluded"]
                if verbose:
                    print(f"  {rec['ktest']}: split by the vulnerable version's run -> {parts}")
                continue
        per[cell] += n
        single[smt2] = n
        by_cell.setdefault(cell, []).append(smt2)
        if which == "approxmc":
            estimated.add(cell)
            approx += n if cell in ESTIMABLE else 0
        if rec["class"] == "candidate_violates_bound" and not rec.get("v_ran", True):
            unmeasured += n
            if rec.get("viol_w") is not None:
                k = "remaining" if rec["viol_w"] else "introduced"
                UNSPLIT_WITNESS[k] = UNSPLIT_WITNESS.get(k, 0) + n
        if verbose:
            print(f"  {rec['ktest']}: {cell} -> {n}")

    # the fallback, under its criteria
    APPROX_LOG.clear()
    if deferred:
        refused = None
        ready, how = approx_ready()
        if not ready:
            refused = f"the approximate counter is not trusted ({how})"
        elif len(deferred) > APPROX_MAX:
            refused = f"{len(deferred)} paths timed out, more than the {APPROX_MAX} the fallback takes"
        elif time.time() > deadline:
            refused = f"the phase's {phase_budget()}s are spent"
        cal = []
        if refused is None and APPROX_CALIBRATE > 0:
            pool = sorted(((single[s], s) for c in ESTIMABLE for s in by_cell.get(c, []) if single.get(s, 0) > 0),
                          reverse=True)[:APPROX_CALIBRATE]
            if not pool:
                refused = "no exactly counted functionality path of this run to calibrate the estimate on"
            for exact, s in pool:
                if refused is not None:
                    break
                _set_approx(DELTA / max(1, len(pool)), deadline)
                est, _log = count_path(s, arrays, "approxmc")
                cal.append((os.path.basename(s)[:-len(".smt2")], exact, est))
                if est is None or not within_bound(est, exact):
                    refused = (f"calibration failed on {cal[-1][0]}: the exact count is {exact}, the estimate "
                               f"{est}")
        k = len(deferred)
        done = 0
        for cell, rec, smt2, log in deferred:
            n = None
            if refused is None and time.time() <= deadline:
                _set_approx(DELTA / k, deadline)
                n, log2 = count_path(smt2, arrays, "approxmc")
                log = log2 if n is not None else f"{TIMED_OUT} and the approximate count gave none ({str(log2).strip()[:50]})"
            if n is None:
                unknown += 1
                UNCOUNTED_BY_CELL[cell] = 1 + UNCOUNTED_BY_CELL.get(cell, 0)      # a timed-out path, as in the loop above
                uncounted.append(f"{rec['ktest']}: the counter {TIMED_OUT}"
                                 + (f"; no estimate: {refused}" if refused else f"; {str(log).strip()[:60]}"))
                continue
            per[cell] += n
            single[smt2] = n
            by_cell.setdefault(cell, []).append(smt2)
            estimated.add(cell)
            approx += n
            est_paths.add(smt2)
            done += 1
        _set_approx(None, None)
        APPROX_LOG.update(paths=done, timed_out=k, delta_each=DELTA / k, calibrated=cal, refused=refused)
        print(f"  approximate fallback: {done} of {k} timed-out functionality path(s) estimated"
              + (f" within a factor of {1 + EPSILON:g}, each at confidence 1 - {DELTA / k:g}; calibrated on "
                 f"{len(cal)} exactly counted path(s)" if done else "")
              + (f"; refused: {refused}" if refused else ""))

    for stem in handoff.get("env_paths") or []:
        smt2 = os.path.join(outdir, stem + ".smt2")
        n, log = count_path(smt2, arrays, "ganak") if os.path.exists(smt2) else (None, "no constraints")
        if n is None:
            unknown += 1
            uncounted.append(f"{stem}: {str(log).strip()[:100]}")
            continue
        per[ENV] += n
        single[smt2] = n
        by_cell.setdefault(ENV, []).append(smt2)
    for stem in handoff.get("cand_off_paths") or []:
        smt2 = os.path.join(outdir, stem + ".smt2")
        n, log = count_path(smt2, arrays, "ganak") if os.path.exists(smt2) else (None, "no constraints")
        if n is None:
            unknown += 1
            uncounted.append(f"{stem}: {str(log).strip()[:100]}")
            continue
        per[OFF] += n
        single[smt2] = n
        by_cell.setdefault(OFF, []).append(smt2)
    for stem in handoff.get("stub_inconsistent_paths") or []:
        smt2 = os.path.join(outdir, stem + ".smt2")
        n, log = count_path(smt2, arrays, "ganak") if os.path.exists(smt2) else (None, "no constraints")
        if n is None:
            unknown += 1
            uncounted.append(f"{stem}: {str(log).strip()[:100]}")
            continue
        per[STUB] += n
        single[smt2] = n
        by_cell.setdefault(STUB, []).append(smt2)
    for stem in handoff.get("capacity_aside_paths") or []:
        smt2 = os.path.join(outdir, stem + ".smt2")
        n, log = count_path(smt2, arrays, "ganak") if os.path.exists(smt2) else (None, "no constraints")
        if n is None:
            unknown += 1
            uncounted.append(f"{stem}: {str(log).strip()[:100]}")
            continue
        per[CAP] += n
        single[smt2] = n
        by_cell.setdefault(CAP, []).append(smt2)
    if excluded_by_f:
        print(f"  {excluded_by_f} input(s) of candidate paths are outside the domain: the "
              f"vulnerable version's own run excludes them (an access past the redzone)")
    # A havoc stub's symbolic result can put one input on paths of several cells: each input is
    # counted once, in its worst cell, so V is an upper bound and the equivalent share a lower one.
    # an estimated path keeps its own count only as a group of one; a group that holds one beside other
    # paths is counted exactly as a union or left out, so the split mode's per-path estimates still skip this
    if havoc_arrays(arrays) and not unknown and (not estimated or (est_paths and counter != "split")):
        worst, why, w_est, w_failed = worst_cells(by_cell, arrays, counter_for("equivalent", counter), single=single,
                                                  deadline=deadline, est=est_paths)
        if est_paths and worst is not None:
            # only the estimates that stood as groups of one are in the cells
            estimated, approx = set(), WORST_LOG.get("approx", 0)
        if worst is None:
            unknown += 1
            uncounted.append(f"the worst-cell count under the havoc stubs failed: {why[:100]}")
            per = {c: 0 for c in per}          # no per-path sums: they would count an input twice
        else:
            for c in per:
                per[c] = worst.get(c, 0)
            per["remaining"] -= split_moved["introduced"] + split_moved["excluded"]
            per["introduced"] += split_moved["introduced"]
            ASSIGNMENT = "worst_cell"
            estimated |= w_est
            for f in w_failed:
                unknown += f["paths"]
                uncounted.append(f"a group of {f['paths']} path(s) sharing inputs in {', '.join(f['cells'])} "
                                 + (f"was not counted: the counter {f['why']}" if f.get("why") else
                                    "could not be counted by either counter")
                                 + f"; its inputs are left out (at most {f['upper_bound']})")
        print(f"  worst-cell assignment: {WORST_LOG}")
    # With uncounted paths the cells are lower bounds, returned beside a signal.
    domain, total = handoff["domain"], sum(per.values())
    if unknown:
        # a path the counter timed out on, and a path the phase never reached, are both a time
        # limit; the per-path note says which, and this count must not rest on either wording
        skipped = sum("spent before this path" in u for u in uncounted)
        timed_out = sum("did not return in time" in u for u in uncounted) + skipped
        return per, C.Feedback("COUNT_INCOMPLETE",
                               f"{unknown} of {len(handoff['paths'])} path(s) could not be "
                               f"counted, {timed_out} at the counter's time limit"
                               + (f" ({skipped} of them never reached)" if skipped else "") + ": "
                               + "; ".join(uncounted[:3])
                               + (" ..." if len(uncounted) > 3 else "")), unknown, unmeasured, estimated
    # With no recorded domain the cells are the measure, so there is nothing to compare.
    if domain is None:
        return per, None, unknown, unmeasured, estimated
    v = (handoff.get("verdict") or handoff.get("feedback") or {})
    # The tag as classify spells it, never a literal: a shortfall on a partial run is COUNT_INCOMPLETE,
    # which keeps the cells as lower bounds, and not COUNT_MISMATCH, which withdraws them.
    cut_short = v.get("completeness") == C.INCOMPLETE
    # An estimate in an ESTIMABLE cell is held to its error bound, never to equality.
    lo, hi = total_range(total, approx)
    # An overshoot contradicts, and so does a shortfall after a complete exploration.
    if lo > domain or (domain > hi and not cut_short):
        held = sorted(estimated - ESTIMABLE)
        return None, C.Feedback("COUNT_MISMATCH",
                                f"the cells account for {total} inputs"
                                + (f", {approx} of them estimated within a factor of "
                                   f"{1 + EPSILON:g}" if approx else "")
                                + f", the domain holds {domain}"
                                + (f"; {', '.join(held)} is estimated, and a violation cell "
                                   f"is compared as if exact" if held else "")), \
            unknown, unmeasured, estimated
    # After a partial one, only exact cells that sum to the domain show that it was covered.
    if cut_short and (estimated or total < domain):
        return per, C.Feedback("COUNT_INCOMPLETE",
                               (f"the exploration stopped before its domain was covered, so "
                                f"the cells account for {total} of {domain} input(s) and "
                                f"every one of them is a lower bound") if not estimated else
                               (f"the exploration stopped early, so the cells, {total} against "
                                f"a domain of {domain} with {', '.join(sorted(estimated))} "
                                f"estimated, need not cover it. Every exact cell is a lower "
                                f"bound and every estimated one estimates a lower bound")), \
            unknown, unmeasured, estimated
    return per, None, unknown, unmeasured, estimated


def _pct(part, whole):
    """A percentage to two places over integers that can outgrow a float."""
    return round(int(part) * 10000 // int(whole) / 100, 2) if whole else None


def report(per, domain, unknown, counter, space=None, unmeasured=0, estimated=(), fitted=None):
    """Print the two families and check that the six cells sum to the domain, an ESTIMABLE
    cell's estimate within its bound; `estimated` names the cells counted approximately.
    `fitted` is fit.record() where the cells are a bounded contract's counts fitted at the real
    size; under a bound t in force the machine line is `cells_at_t t=<t>`."""
    estimated = set(estimated)
    # Only FITTED is printed as a mode: it names a derivation, and the covered share states any shortfall.
    mode = ""
    if fitted:
        mode = "FITTED"
        print(f"  fitted at the real size (t={fitted['t_real']}) from the counts at "
              f"t={','.join(map(str, fitted['fit_t']))}, checked at t={fitted['check_t']}: "
              f"every cell and share below is a fitted count")
    total = sum(per.values())
    measured_here = domain is None
    if measured_here:
        domain = total
        print(f"  the domain is the {domain} inputs the harness admits, of {space}, "
              f"counted here: every path's constraint carries the harness's klee_assume")
    elif space is not None and domain < space:
        print(f"  the domain is the {domain} inputs the harness admits, of {space}")
    for title, cells in (("vulnerability impact", VULN_CELLS),
                         ("functionality impact", FUNC_CELLS)):
        print(f"  {title}")
        for name, gloss in cells:
            n = per[name] + (per.get(TRIVIAL, 0) if name == "equivalent" else 0)
            how = "  (estimate)" if name in estimated else ""
            if fitted:
                how = f"  (fitted, degree {fitted['degrees'].get(name)})"
            # a zero that only means none of its paths was counted is not a measured zero
            miss = UNCOUNTED_BY_CELL.get(name, 0)
            if miss:
                how += (f"  (unmeasured, {miss} path(s) uncounted)" if not n
                        else f"  (a lower bound, {miss} path(s) uncounted)")
            print(f"    {name:16s} {n:12d}{how}   {gloss}")
            if name == "equivalent" and per.get(TRIVIAL):
                print(f"    {'':16s} {per[TRIVIAL]:12d}   of them trivially, no changed block ran")
    if per.get(ENV):
        print(f"  {ENV}")
        print(f"    {ENV:16s} {per[ENV]:12d}   paths that die on a null pointer off the target object (the "
              f"environment left it null): in neither V nor R")
    if per.get(OFF):
        print(f"  {OFF}")
        print(f"    {OFF:16s} {per[OFF]:12d}   paths the candidate ends with a pointer error off the target object "
              f"(M holds natively on the witness): in neither V nor R")
    if per.get(STUB):
        print(f"  {STUB}")
        print(f"    {STUB:16s} {per[STUB]:12d}   paths on which the candidate fails M only under a stub (M holds on "
              f"the witness with the callee's own code): in neither V nor R")
    if per.get(CAP):
        print(f"  {CAP}")
        print(f"    {CAP:16s} {per[CAP]:12d}   paths on which the undo log overflowed (the engine's capacity) and "
              f"the comparison was not measured: in neither V nor R")
    if ASSIGNMENT == "worst_cell":
        print("    a havoc stub's symbolic result decides some cells: each input is counted once, in its "
              "worst cell (remaining, introduced, divergent, removed, equivalent), so V is an upper "
              "bound and the equivalent share a lower bound")
        if PATH_DEPENDENT:
            print(f"    the harness makes {', '.join(sorted(PATH_DEPENDENT))} symbolic on some paths only, so "
                  f"they are counted as a havoc stub's results are, not as inputs")
    if unmeasured:
        print(f"    of remaining, {unmeasured} input(s) never ran the vulnerable version, "
              f"so whether they crashed before was not measured")
        if UNSPLIT_WITNESS.get("introduced"):
            print(f"    {UNSPLIT_WITNESS['introduced']} of them lie on paths whose witness the vulnerable version "
                  f"passes when replayed alone, which the verdict reads as introduced; the count keeps them "
                  f"under remaining, since its own run of the vulnerable version cannot split those paths")
    if unknown:
        print(f"    {unknown} path(s) not counted, so every {'exact ' if estimated else ''}cell "
              f"is a lower bound and the cells do not sum to the domain")
    # What the counts cover, as a figure: the covered share says precisely how much went uncounted.
    if fitted:
        print(f"    {'total':16s} {total:12d}   {mode.lower()} at the real size")
    elif domain and total == domain and not estimated:
        print(f"    {'total':16s} {total:12d}   the whole domain, counted exactly")
    else:
        print(f"    {'total':16s} {total:12d}   {_pct(total, domain)}% of the domain counted"
              + ("; some cells are estimates" if estimated else "")
              + "; an absence claim reaches no further")
    if estimated:
        print(f"    the vulnerability cells are exact; {', '.join(sorted(estimated))} "
              f"{'is an estimate' if len(estimated) == 1 else 'are estimates'} within "
              f"a factor of {1 + EPSILON:g} with probability {1 - DELTA:g}. A cell is "
              f"zero only when its formula has no model, so an empty cell is exact.")
    # Share of non-crashing inputs that behave as before, trivially equivalent ones included;
    # a lower bound when paths go uncounted.
    pct = None
    if domain:
        denom = domain - per["removed"] - per["remaining"] - per.get(ENV, 0) - per.get(OFF, 0) - per.get(CAP, 0) - per.get(STUB, 0)
        eq = per["equivalent"] + per.get(TRIVIAL, 0)
        if denom > 0:
            pct = round(eq * 10000 // denom / 100, 2)
            print(f"  of the {denom} input(s) that do not crash, {pct}%"
                  + (" or more" if unknown else "")
                  + " behave as they did before the patch"
                  + (f", to within a factor of {1 + EPSILON:g}" if estimated else ""))
    # V, the share of the domain that remains or is introduced, and the vulnerability space's share,
    # which every candidate's domain shares: a candidate's own variables never decide f's violation.
    vpct = vshare = None
    if domain:
        vpct = round((per["remaining"] + per["introduced"]) * 1000000 // domain / 10000, 4)
        vshare = round((per["removed"] + per["remaining"]) * 1000000 // domain / 10000, 4)
        print(f"  V = {vpct}% of the domain remains or is introduced; the vulnerability space is "
              f"{vshare}% of it")
    # removed and remaining as shares of the candidate's own domain (own_harness.py: the same input
    # locations as the vulnerable contract), so candidates judged on their own harnesses compare
    rshare = None
    if domain:
        rshare = tuple(round(per[c] * 1000000 // domain / 10000, 4) for c in ("removed", "remaining"))
        print(f"  shares of the candidate's own domain: removed {rshare[0]}%, remaining {rshare[1]}%")
    # One machine-readable line, so a checker never has to parse the prose above. Under a bound t
    # it is that t's line (fit.py reads it); the real-size line is the fitted one.
    bt = os.environ.get("VP_BOUND_T", "").strip() if not fitted else ""
    fit_note = (f" fit_t={','.join(map(str, fitted['fit_t']))} fit_check_t={fitted['check_t']} "
                f"t_real={fitted['t_real']} fit_degree="
                f"{max((d for d in fitted['degrees'].values() if d is not None), default=0)}"
                if fitted else "")
    print((f"cells_at_t t={bt} " if bt else "cells ") + " ".join(f"{n}={per[n] + (per.get(TRIVIAL, 0) if n == 'equivalent' else 0)}"
                              for n, _ in VULN_CELLS + FUNC_CELLS)
          + f" {TRIVIAL}={per.get(TRIVIAL, 0)} {ENV}={per.get(ENV, 0)} {OFF}={per.get(OFF, 0)} {CAP}={per.get(CAP, 0)}"
          + (f" {STUB}={per[STUB]}" if per.get(STUB) else "")
          + f" total={total} domain={domain} uncounted={unknown}"
          + (f" equivalent_pct={pct}" if pct is not None else "")
          + (f" v_pct={vpct} vul_share_pct={vshare}" if vpct is not None else "")
          + (f" removed_pct={rshare[0]} remaining_pct={rshare[1]}" if rshare is not None else "")
          + f" counting={'enumerated' if counter == 'enumerated' else 'fitted' if fitted else 'exact' if not estimated else 'split' if counter == 'split' else 'fallback'}"
          + (f" epsilon={EPSILON:g} delta={DELTA:g}" if estimated else "") + fit_note
          + (" assignment=worst_cell" if ASSIGNMENT == "worst_cell" else ""))
    # each ESTIMABLE estimated cell taken whole, a bound at least as wide as impact()'s
    lo, hi = total_range(total, sum(per[c] for c in estimated & ESTIMABLE))
    return lo <= domain <= hi and not unknown


def main_fitted(path):
    """The real-size report of a bounded contract's judge, from the record verify.py wrote."""
    with open(path) as fh:
        rec = json.load(fh)
    per = {c: rec["cells"][c] for c in rec["cells"] if c != "domain"}
    for name, _ in VULN_CELLS + FUNC_CELLS:
        per.setdefault(name, 0)
    per.setdefault(TRIVIAL, 0)
    ok = report(per, rec["cells"].get("domain"), 0, os.environ.get("VP_COUNTER", "ganak"),
                rec.get("space"), 0, (), fitted=rec)
    return 0 if ok else 1


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--fitted":
        return main_fitted(sys.argv[2])
    t_phase = time.time()
    cand = sys.argv[1] if len(sys.argv) > 1 else "patched"
    N = int(sys.argv[2]) if len(sys.argv) > 2 else None
    # ganak or exact counts every cell exactly; split counts the functionality cells with approxmc.
    counter = os.environ.get("VP_COUNTER", "ganak")
    if counter not in ("ganak", "exact", "split"):
        sys.exit(f"VP_COUNTER={counter}: the modes are 'ganak' (all cells exact) and "
                 f"'split' (vulnerability exact, functionality approximate). Counting "
                 f"the vulnerability cells approximately is refused: an estimate is "
                 f"two-sided and those two cells are claims.")
    target = targetspec.TARGETS[targetspec.default_target()]
    if N is None:
        N = L.input_bytes_on_disk(target.name, bool(os.environ.get("VP_SINK_OBJECT")))
    # The zero-slack run is the one whose domain is exactly the declared input, so
    # the count is a number of inputs and not of pre-states.
    work = os.environ.get("VP_WORK") or L.work_tree(target.name, cand, N, zero_slack=True)
    outdir = os.path.join(work, "kleeout")
    try:                                    # cells differential analysis enumerated natively, nothing to count
        with open(os.path.join(work, "handoff.json")) as fh:
            enumerated = "enumerated" in json.load(fh)
    except (OSError, ValueError):
        enumerated = False
    if not os.path.isdir(outdir) and not enumerated:     # an enumeration up front ran no KLEE
        sys.exit(f"no run at {outdir}. Produce one with:\n"
                 f"  VP_ZERO_SLACK=1 VP_TARGET={target.name} python3 run.py {cand} "
                 f"PATCH_VERIFIED {N}")
    arrays = {} if enumerated else declared_arrays(outdir)
    global PATH_DEPENDENT
    PATH_DEPENDENT = set() if enumerated else path_dependent(outdir)
    if enumerated:
        print(f"target {target.name}, candidate {cand}, counting by enumeration: every input of the live domain "
              f"was run natively in differential analysis (enumerate_native.py)")
    else:
        print(f"target {target.name}, candidate {cand}, counting with "
              + (f"ganak for the vulnerability cells and approxmc "
                 f"(within {1 + EPSILON:g}, probability {1 - DELTA:g}) for the rest"
                 if counter == "split" else "ganak"
                 + (f", and approxmc for a divergent or equivalent path whose exact count times out"
                    if FALLBACK else "")) + " over "
              + ", ".join(f"{n}:{b}B" for n, b in sorted(arrays.items()))
              + f"; projected onto {', '.join(sorted(input_arrays(arrays)))}"
              + (f"; symbolic on some paths only, counted as a havoc stub's values are: "
                 f"{', '.join(sorted(PATH_DEPENDENT))}" if PATH_DEPENDENT else ""))

    # The handoff is the supported path; without it the classes are re-derived
    # from the run directory, which only re-decides what differential analysis already decided.
    hpath = os.path.join(os.path.dirname(outdir), "handoff.json")
    if os.path.exists(hpath):
        with open(hpath) as fh:
            handoff = json.load(fh)
        if handoff.get("enumerated") and "verdict" in handoff:
            # every input of the live domain classified natively (enumerate_native.py): the cells are counts
            per, fb, unknown, unmeasured, estimated = dict(handoff["enumerated"]["per"]), None, 0, 0, set()
            counter = "enumerated"
        else:
            per, fb, unknown, unmeasured, estimated = impact(outdir, arrays, handoff, counter)
        if per is None:
            # The experiment went wrong, not the patch, so the differential run's form is used.
            print(f"\nNO IMPACT: {fb.signal}")
            print(f"  {fb.detail}")
            print(f"  {SIG.text(fb.signal)}")
            return 0 if fb.signal not in ("COUNT_INCOMPLETE", "COUNT_MISMATCH") else 1
        print(f"verdict {handoff['verdict']['verdict']} "
              f"[{handoff['verdict']['completeness']}], "
              + (f"{handoff['enumerated']['domain']} enumerated input(s)" if counter == "enumerated" else
                 f"{len(handoff['paths'])} classified path(s)") + " from differential analysis")
        # Said beside the table so `remaining` is not read as a count of inputs
        # known to have crashed before.
        ok = report(per, handoff["domain"], unknown, counter, handoff.get("space"),
                    unmeasured, estimated)
        print(f"counting time: {time.time() - t_phase:.1f}s, {os.environ.get('VP_COUNT_TIME', '600')}s allowed per path, {phase_budget()}s in all")
        if fb is not None:
            # The verdict stands; only the numbers are partial. Uncounted paths at the
            # counter's time limit are a budget; otherwise the shortfall is the exploration's.
            budget = unknown > 0 and not re.search(
                r", 0 at the counter's time limit", fb.detail)
            print(f"\n{'COUNT_BUDGET_EXHAUSTED' if budget else 'COUNT_INCOMPLETE'}: {fb.detail}")
            print(f"  {SIG.text(fb.signal)}")
            return 0
        return 0 if ok else 1

    # No handoff means no verdict, so the per-class listing below is a diagnostic
    # and not an impact.
    print("\nNO IMPACT: no handoff.json, so no verdict to count under")
    per, unknown = counts_by_class(outdir, arrays, counter)
    print("  raw path classes in the run directory (a diagnostic, not an impact):")
    for k in sorted(per):
        print(f"    {k:26s} {per[k]:12d}")
    print(f"    {'total':26s} {sum(per.values()):12d}")
    if unknown:
        print(f"  {unknown} path(s) could not be counted")
    print(f"  produce a verdict first: VP_TARGET={target.name} python3 run.py {cand} - {N}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
