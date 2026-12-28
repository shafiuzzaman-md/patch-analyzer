#!/usr/bin/env python3
"""Model-count a QF_BV / QF_AUFBV formula over fixed-width input arrays.

Bit-blast route for the counting post-pass. The formula (typically a KLEE
``.smt2``) is parsed with z3, every ``(select arr k)`` with a constant index on
a declared input array is replaced by a named 8-bit variable ``arr!k``, one
named boolean per input bit is tied to the formula, and the goal is
bit-blasted to DIMACS with a ``c p show`` projection line over exactly those
input bits. The CNF is then handed to ganak (exact) or approxmc (PAC).

A ``select`` at an index the path did not fix is read over the positions the
path admits for that index, found with the solver, not over the declared width.
The exact count splits the path on those positions (``index_leaves``); a single
formula expands the read as an ``ite`` chain over them (``substitute_selects``).

Soundness guards. Any construct that would break the input-tuple reading of a
model is refused rather than counted: a ``store`` outside a read through it, an
array that was not declared on the command line, a select index outside the
declared width, more feasible index values than ``VP_SYMBOLIC_INDEX_CAP``, or
free non-array symbols (unless ``--allow-free`` lists them; those bits are then
part of the counted domain).

Usage
  bvcount.py FORMULA.smt2 --array kind:4 --array offset:4 [--counter ganak|approxmc]
  bvcount.py FORMULA.smt2 --array x:1 --enumerate 1000   # z3 cross-check
"""
from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import shutil
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import z3

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.environ.get("BVCOUNT_TOOLS", os.path.dirname(HERE))
GANAK = os.environ.get("GANAK", os.path.join(TOOLS, "ganak", "ganak"))
APPROXMC = os.environ.get("APPROXMC", os.path.join(TOOLS, "approxmc", "approxmc"))


# Most feasible values an unfixed select index may take before the path is refused;
# the exact count makes one counter call per feasible tuple.
SYMBOLIC_INDEX_CAP = int(os.environ.get("VP_SYMBOLIC_INDEX_CAP", "1024"))


class Unsupported(Exception):
    """The formula contains a construct this route cannot count soundly."""


class CounterDied(Exception):
    """The process doing the count ended without a result (killed for memory, say)."""


_BOUNDED = False        # set inside a bounded child, whose own children share its group


def bounded(seconds, fn, *args):
    """fn(*args) in a forked child, killed with everything it started once `seconds` pass.

    The one limit that holds for work that never returns to the interpreter: z3's
    tactics and the pyganak and pyapproxmc counters run in native code and ignore any
    timeout. Expiry raises subprocess.TimeoutExpired, as a counter binary's does; an
    exception in the child is raised again here.
    """
    ctx = multiprocessing.get_context("fork")
    recv, send = ctx.Pipe(duplex=False)
    nested = _BOUNDED

    def child():
        global _BOUNDED
        _BOUNDED = True
        if not nested:
            os.setsid()                 # one group, so a killpg also takes a counter binary
        try:
            out = ("ok", fn(*args))
        except BaseException as e:
            out = ("err", e)
        try:
            send.send(out)
        except Exception:               # an exception that does not pickle
            send.send(("err", RuntimeError(f"{type(out[1]).__name__}: {out[1]}")))

    p = ctx.Process(target=child)
    p.start()
    send.close()
    try:
        if not recv.poll(max(seconds, 0)):
            raise subprocess.TimeoutExpired(getattr(fn, "__name__", "count"), seconds)
        try:
            status, value = recv.recv()
        except EOFError:
            p.join()
            raise CounterDied(f"the counting process ended with exit code {p.exitcode}")
    finally:
        if p.is_alive():
            if not nested:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:      # killed before it had its own group
                    pass
            p.kill()
        p.join()
        recv.close()
    if status == "err":
        raise value
    return value


@dataclass
class Blasted:
    cnf_path: str
    n_vars: int
    n_clauses: int
    show: List[int]
    input_bits: int
    arrays: Dict[str, int]
    free_bits: int = 0
    notes: List[str] = field(default_factory=list)


def parse_arrays(specs: List[str]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for s in specs:
        name, _, width = s.partition(":")
        if not width.isdigit() or int(width) <= 0:
            raise SystemExit(f"--array wants NAME:BYTES, got {s!r}")
        out[name] = int(width)
    return out


def load_formula(path: str) -> z3.BoolRef:
    assertions = z3.parse_smt2_file(path)
    if len(assertions) == 0:
        return z3.BoolVal(True)
    return z3.And(*assertions) if len(assertions) > 1 else assertions[0]


def _deeply(fn, arg):
    """Run `fn` on a thread with a large stack, so a deep formula does not exhaust the
    interpreter's. A pinned domain conjoins one constraint per byte outside it, and the
    object the report names can be hundreds of bytes, which nests deeper than the default
    limit allows."""
    out = {}

    def run():
        try:
            out["value"] = fn(arg)
        except BaseException as e:                       # carried back to the caller's thread
            out["error"] = e

    limit, stack = sys.getrecursionlimit(), threading.stack_size()
    try:
        try:
            threading.stack_size(256 * 1024 * 1024)
        except (ValueError, RuntimeError):
            pass
        sys.setrecursionlimit(max(limit, 1 << 20))
        t = threading.Thread(target=run)
        t.start()
        t.join()
    finally:
        sys.setrecursionlimit(limit)
        try:
            threading.stack_size(stack)
        except (ValueError, RuntimeError):
            pass
    if "error" in out:
        raise out["error"]
    return out["value"]


def constant_arrays(formula: z3.BoolRef, arrays: Dict[str, int]) -> Dict[str, List[int]]:
    """The arrays the path pins element by element, with their bytes.

    KLEE writes a table the program reads at a symbolic index as an array of its own
    (`const_arr1`) and asserts every element: `(select const_arr1 k) = v` for each k.
    Such an array is not an input and adds no freedom, so its reads are its constants.
    Only an array asserted at every position from 0 to its highest is taken.
    """
    out = {}
    for name, elems in _pinned(formula).items():
        width = max(elems) + 1
        if name not in arrays and len(elems) == width:
            out[name] = [elems[k] for k in range(width)]
    return out


def _pinned(formula: z3.BoolRef) -> Dict[str, Dict[int, int]]:
    """Every byte a top-level conjunct `(select A k) = v` sets, by array and position."""
    conj = [formula]
    seen: Dict[str, Dict[int, int]] = {}
    while conj:
        e = conj.pop()
        if z3.is_and(e):
            conj.extend(e.children())
            continue
        if not z3.is_eq(e):
            continue
        a, b = e.arg(0), e.arg(1)
        if z3.is_bv_value(a) and not z3.is_bv_value(b):
            a, b = b, a
        if not (z3.is_select(a) and z3.is_bv_value(b) and z3.is_bv_value(a.arg(1))):
            continue
        arr = a.arg(0)
        if not (z3.is_const(arr) and arr.decl().kind() == z3.Z3_OP_UNINTERPRETED):
            continue
        if b.sort().size() != 8:
            continue
        seen.setdefault(arr.decl().name(), {})[a.arg(1).as_long()] = b.as_long()
    return seen


def abstract(formula: z3.BoolRef, arrays: Dict[str, int], allow_free: List[str]):
    """Replace selects on declared arrays with byte variables. Returns (new_formula,
    bytes_by_array, free_symbols, range_conditions, reads). A constant index becomes that
    byte; an unfixed one becomes a fresh byte listed in `reads` as (array, index, variable),
    and `index < width` is returned for the caller to conjoin, so the count never
    overcounts. A read through stores is taken exactly; any other store is refused."""
    bytes_by_array: Dict[str, List[z3.BitVecRef]] = {
        name: [z3.BitVec(f"{name}!{k}", 8) for k in range(width)]
        for name, width in arrays.items()
    }
    free: Dict[str, z3.ExprRef] = {}
    cache: Dict[int, z3.ExprRef] = {}
    ranges: List[z3.BoolRef] = []
    reads: List[Tuple[str, z3.BitVecRef, z3.BitVecRef]] = []
    consts = constant_arrays(formula, arrays)

    def walk(e: z3.ExprRef) -> z3.ExprRef:
        key = e.get_id()
        if key in cache:
            return cache[key]
        if z3.is_app(e):
            decl = e.decl()
            kind = decl.kind()
            if kind == z3.Z3_OP_SELECT and z3.is_store(e.arg(0)):
                # A path that writes an array at a position it computed reads it back
                # through the writes: select(store(A, i, v), j) is v where i = j and
                # A[j] otherwise. Walked down the chain without recursion, since a
                # chain can run to thousands of stores, then built from the base up.
                j = e.arg(1)
                chain, arr = [], e.arg(0)
                while z3.is_store(arr):
                    chain.append((arr.arg(1), arr.arg(2)))
                    arr = arr.arg(0)
                jw = walk(j)
                res = walk(z3.Select(arr, j))
                for i, v in reversed(chain):
                    res = z3.If(walk(i) == jw, walk(v), res)
                cache[key] = res
                return res
            if kind == z3.Z3_OP_SELECT:
                arr, idx = e.arg(0), e.arg(1)
                if not (z3.is_const(arr) and arr.decl().kind() == z3.Z3_OP_UNINTERPRETED):
                    raise Unsupported(f"select on a non-constant array: {arr}")
                name = arr.decl().name()
                if name in consts and e.sort().size() == 8:
                    vals = consts[name]
                    if z3.is_bv_value(idx):
                        k = idx.as_long()
                        if k >= len(vals):
                            raise Unsupported(f"select index {k} outside the {len(vals)} "
                                              f"elements of constant array {name!r}")
                        res = z3.BitVecVal(vals[k], 8)
                    else:
                        # the same shape and the same range condition as a symbolic
                        # index into an input, over constants: no new variable
                        j = walk(idx)
                        res = z3.BitVecVal(vals[-1], 8)
                        for k in range(len(vals) - 2, -1, -1):
                            res = z3.If(j == z3.BitVecVal(k, j.sort().size()),
                                        z3.BitVecVal(vals[k], 8), res)
                        ranges.append(z3.ULT(j, z3.BitVecVal(len(vals), j.sort().size())))
                    cache[key] = res
                    return res
                if name not in arrays:
                    raise Unsupported(f"select on undeclared array {name!r}; pass --array {name}:N")
                if e.sort().size() != 8:
                    raise Unsupported(f"array {name!r} range is not 8 bits: {e.sort()}")
                width = arrays[name]
                if not z3.is_bv_value(idx):
                    j = walk(idx)
                    res = z3.BitVec(f"{name}!read{len(reads)}", 8)
                    reads.append((name, j, res))
                    ranges.append(z3.ULT(j, z3.BitVecVal(width, j.sort().size())))
                else:
                    k = idx.as_long()
                    if k >= width:
                        raise Unsupported(f"select index {k} outside declared width {width} of {name!r}")
                    res: z3.ExprRef = bytes_by_array[name][k]
            elif kind == z3.Z3_OP_STORE:
                raise Unsupported("store is not supported")
            elif kind == z3.Z3_OP_UNINTERPRETED and e.num_args() == 0:
                if z3.is_array(e):
                    raise Unsupported(f"array {decl.name()!r} used outside select")
                if decl.name() not in allow_free:
                    raise Unsupported(f"free symbol {decl.name()!r} (use --allow-free {decl.name()} to count it)")
                free[decl.name()] = e
                res = e
            else:
                args = [walk(e.arg(i)) for i in range(e.num_args())]
                res = decl(*args) if args else e
        else:
            raise Unsupported(f"non-application term: {e}")
        cache[key] = res
        return res

    return _deeply(walk, formula), bytes_by_array, free, ranges, reads


def _bound(solver: z3.Solver, j: z3.BitVecRef, top: bool, width: int) -> int:
    """The unsigned maximum (top) or minimum of j under the solver's assertions, fixed
    one bit at a time from the most significant. The assertions must be satisfiable and
    hold `j < width`, which zeroes every bit above the ones width needs."""
    n, val = j.sort().size(), 0
    for b in range(min(n, max(width - 1, 1).bit_length()) - 1, -1, -1):
        trial = (val << 1) | int(top)
        solver.push()
        solver.add(z3.Extract(n - 1, b, j) == z3.BitVecVal(trial, n - b))
        r = solver.check()
        solver.pop()
        if r == z3.unknown:
            raise Unsupported(f"no bound on a select index: {solver.reason_unknown()}")
        val = trial if r == z3.sat else trial ^ 1
    return val


def substitute_selects(formula: z3.BoolRef, arrays: Dict[str, int],
                       allow_free: List[str]):
    """`abstract`, with each read defined as an `ite` chain over the positions its
    index can take on the path, [lo, hi] from the solver. Exact: every model of the
    path has the index in [lo, hi], so the conjoined bounds remove none, and inside
    them the chain is the select. A byte a top-level conjunct pins is its constant
    in the chain, and a run of positions pinned to one value is one comparison.

    Returns (new_formula, bytes_by_array, free_symbols, range_conditions).
    """
    core, bytes_by_array, free, ranges, reads = abstract(formula, arrays, allow_free)
    if not reads:
        return core, bytes_by_array, free, ranges
    s = z3.SolverFor("QF_BV")
    s.add(core, *ranges)
    if s.check() == z3.unsat:
        return z3.BoolVal(False), bytes_by_array, free, []
    pins = _pinned(formula)
    defs = []
    for name, j, v in reads:
        lo, hi = _bound(s, j, False, arrays[name]), _bound(s, j, True, arrays[name])
        if hi - lo + 1 > SYMBOLIC_INDEX_CAP:
            raise Unsupported(f"index not fixed on {name!r}, {hi - lo + 1} feasible positions "
                              f"of {arrays[name]}, beyond the cap of {SYMBOLIC_INDEX_CAP}")
        n, pin = j.sort().size(), pins.get(name, {})
        runs: List[List[int]] = []                     # [first, last, pinned value or None]
        for k in range(lo, hi + 1):
            if runs and k in pin and runs[-1][2] == pin[k]:
                runs[-1][1] = k
            else:
                runs.append([k, k, pin.get(k)])
        byte = lambda r: bytes_by_array[name][r[0]] if r[2] is None else z3.BitVecVal(r[2], 8)
        res = byte(runs[-1])
        for r in reversed(runs[:-1]):
            # reached only past the runs before it, so its last position decides
            res = z3.If(z3.ULE(j, z3.BitVecVal(r[1], n)), byte(r), res)
        defs.append(v == res)
        ranges += [z3.ULE(z3.BitVecVal(lo, n), j), z3.ULE(j, z3.BitVecVal(hi, n))]
    return z3.And(core, *defs), bytes_by_array, free, ranges


def index_leaves(formula: z3.BoolRef, arrays: Dict[str, int], allow_free: List[str],
                 cap: Optional[int] = None):
    """The path split on the values of the select indices it did not fix.

    One formula per feasible tuple of values, each index fixed to its value and each
    read to the byte there, so the counter sees single bytes. An `ite` chain instead
    ties every byte in range to the index, which counts far slower. The tuples are
    disjoint and cover every model, so the leaves' projected counts sum to the path's
    exactly. Each index is bounded with the solver under the values fixed before it,
    and a value the path does not admit is dropped. More than `cap` leaves is refused.

    Returns (leaves, bytes_by_array, free_symbols); no leaves means no model.
    """
    cap = SYMBOLIC_INDEX_CAP if cap is None else cap
    core, bytes_by_array, free, ranges, reads = abstract(formula, arrays, allow_free)
    base = z3.And(core, *ranges) if ranges else core
    if not reads:
        return [base], bytes_by_array, free
    s = z3.SolverFor("QF_BV")
    s.add(base)
    if s.check() == z3.unsat:
        return [], bytes_by_array, free
    leaves: List[z3.BoolRef] = []

    def at(read, k):
        name, j, v = read
        return [j == z3.BitVecVal(k, j.sort().size()), v == bytes_by_array[name][k]]

    def descend(fix, then):
        s.push()
        s.add(*fix)
        r = s.check()
        if r == z3.unknown:
            raise Unsupported(f"no bound on a select index: {s.reason_unknown()}")
        if r == z3.sat:
            then()
        s.pop()

    def leaf(fixed):
        if len(leaves) >= cap:
            raise Unsupported(f"more than {cap} feasible tuples of select index values "
                              f"(the cap is VP_SYMBOLIC_INDEX_CAP)")
        leaves.append(z3.And(base, *fixed))

    def split(i: int, fixed: List[z3.BoolRef]):
        if i == len(reads):
            return leaf(fixed)
        # the state is satisfiable here; a model gives one value for every index left
        s.check()
        m = s.model()
        vals = [m.eval(j, model_completion=True).as_long() for _, j, _ in reads[i:]]
        s.push()
        s.add(z3.Or(*[j != z3.BitVecVal(k, j.sort().size())
                      for (_, j, _), k in zip(reads[i:], vals)]))
        fixed_all = s.check() == z3.unsat
        s.pop()
        if fixed_all:
            # the values fixed so far fix the rest, as a scan at base + 1, + 2, ... does
            fix = [c for r, k in zip(reads[i:], vals) for c in at(r, k)]
            descend(fix, lambda: leaf(fixed + fix))
            return
        name, j, _ = reads[i]
        lo, hi = _bound(s, j, False, arrays[name]), _bound(s, j, True, arrays[name])
        for k in range(lo, hi + 1):
            fix = at(reads[i], k)
            descend(fix, lambda: split(i + 1, fixed + fix))

    split(0, [])
    return leaves, bytes_by_array, free


def bitblast(formula: z3.BoolRef, arrays: Dict[str, int], out_cnf: str,
             allow_free: List[str], project=None) -> Blasted:
    """Bit-blast to projected DIMACS.

    `project` names the arrays whose bits the count is projected onto; None means
    all of them. An array declared but not projected may be selected on by the
    formula, and is then counted as functionally determined or as free structure
    that the projection collapses, whichever it is on this path. That is what lets
    a caller declare every symbolic object any path creates (an engine record
    object, say) without a path that never constrained one multiplying its count
    by 2 to the object's bits.
    """
    core, bytes_by_array, free, ranges = substitute_selects(formula, arrays, allow_free)
    if ranges:
        # asserted, not assumed: see abstract
        core = z3.And(core, *ranges)
    return blast(core, bytes_by_array, free, arrays, out_cnf, project)


def blast(core: z3.BoolRef, bytes_by_array, free, arrays: Dict[str, int], out_cnf: str,
          project=None) -> Blasted:
    """Bit-blast a formula whose selects are already bytes, as `abstract` leaves them."""
    projected = list(arrays) if project is None else [n for n in arrays if n in project]

    # One named boolean per input bit; these survive to DIMACS by name.
    show_names: List[str] = []
    ties: List[z3.BoolRef] = []
    for name in projected:
        for k, byte in enumerate(bytes_by_array[name]):
            for i in range(8):
                p = z3.Bool(f"pb!{name}!{k}!{i}")
                ties.append(p == (z3.Extract(i, i, byte) == z3.BitVecVal(1, 1)))
                show_names.append(p.decl().name())
    free_bits = 0
    for fname, sym in free.items():
        if z3.is_bv(sym):
            w = sym.sort().size()
            for i in range(w):
                p = z3.Bool(f"pf!{fname}!{i}")
                ties.append(p == (z3.Extract(i, i, sym) == z3.BitVecVal(1, 1)))
                show_names.append(p.decl().name())
            free_bits += w
        elif z3.is_bool(sym):
            p = z3.Bool(f"pf!{fname}")
            ties.append(p == sym)
            show_names.append(p.decl().name())
            free_bits += 1
        else:
            raise Unsupported(f"free symbol {fname!r} of sort {sym.sort()}")

    goal = z3.Goal()
    goal.add(core)
    for t in ties:
        goal.add(t)
    # No solve-eqs or propagate-values here, they may eliminate the named
    # projection bits; the counters cope with the extra structure.
    tactic = z3.Then("simplify", "bit-blast", "tseitin-cnf")
    result = tactic(goal)
    if len(result) != 1:
        raise Unsupported(f"tactic produced {len(result)} subgoals")
    sub = result[0]
    if sub.inconsistent():
        # Trivially unsat, emit a CNF with an empty clause.
        with open(out_cnf, "w") as f:
            f.write("p cnf 1 1\n0\n")
        return Blasted(out_cnf, 1, 1, [], 8 * sum(arrays[n] for n in projected), arrays,
                       free_bits, ["formula simplified to false"])
    text = sub.dimacs(include_names=True)

    name_to_var: Dict[str, int] = {}
    header = None
    body_lines: List[str] = []
    for line in text.splitlines():
        if line.startswith("c "):
            parts = line.split()
            if len(parts) == 3 and parts[1].isdigit():
                name_to_var[parts[2]] = int(parts[1])
            continue
        if line.startswith("p cnf"):
            header = line
            continue
        if line.strip():
            body_lines.append(line)
    if header is None:
        raise Unsupported("z3 dimacs output had no header")
    _, _, nv, nc = header.split()
    n_vars, n_clauses = int(nv), int(nc)
    # tseitin-cnf can leave a constant in a clause (Or(k!136, Not(True))) and
    # dimacs names it as a plain variable, which frees the clause; pin it to its value
    for const, lit in (("true", 1), ("false", -1)):
        if const in name_to_var:
            body_lines.append(f"{lit * name_to_var[const]} 0")
            n_clauses += 1

    notes: List[str] = []
    show: List[int] = []
    missing = 0
    for nm in show_names:
        if nm in name_to_var:
            show.append(name_to_var[nm])
        else:
            # A projection bit that simplify made vacuous (unconstrained) has no
            # CNF variable; give it a fresh one so it is still counted as free.
            missing += 1
            n_vars += 1
            show.append(n_vars)
    if missing:
        notes.append(f"{missing} input bits absent from CNF, added as free projected vars")

    with open(out_cnf, "w") as f:
        f.write(f"p cnf {n_vars} {n_clauses}\n")
        f.write("c p show " + " ".join(str(v) for v in sorted(show)) + " 0\n")
        for line in body_lines:
            f.write(line + "\n")
    return Blasted(out_cnf, n_vars, n_clauses, sorted(show),
                   8 * sum(arrays[n] for n in projected), arrays, free_bits, notes)


_GANAK_RE = re.compile(r"^(?:c s exact (?:arb|quadruple|double) (?:int|prec)\s+|s mc\s+)(\d+)", re.M)
_GANAK_S = re.compile(r"^s (SATISFIABLE|UNSATISFIABLE)", re.M)
# approxmc 4.x prints the final estimate on an "s mc N" line; the earlier
# "c [appmc] Number of solutions is: a*2**b*c" line is diagnostic only.
_AMC_RE = re.compile(r"^(?:s mc|c s approx arb int)\s+(\d+)", re.M)


def _read_dimacs(cnf: str):
    """Clauses and the projection set, back out of the DIMACS the blaster wrote."""
    clauses, show = [], []
    with open(cnf) as fh:
        for line in fh:
            if line.startswith("c p show"):
                show = [int(x) for x in line.split()[3:] if x != "0"]
            elif line.strip() == "0":
                clauses.append([])          # the empty clause of a formula simplified to false
            elif line and line[0] not in "cp%0" or line.startswith("-"):
                lits = [int(x) for x in line.split()]
                if lits and lits[-1] == 0:
                    clauses.append(lits[:-1])
    return clauses, show


def run_ganak_py(cnf: str, timeout: int) -> Tuple[Optional[int], str]:
    """Exact projected count through the pyganak module, used when no ganak binary is found."""
    try:
        import pyganak
    except ImportError as e:
        return None, f"pyganak not available: {e}"
    clauses, show = _read_dimacs(cnf)
    if [] in clauses:
        return 0, "pyganak not run: the CNF has the empty clause"

    def count():
        c = pyganak.Counter()
        if show:
            c.set_sampling_set(show)
        for cl in clauses:
            c.add_clause(cl)
        return int(c.count())
    # the module ignores any time limit, so it runs where one can be enforced
    return bounded(timeout, count), f"pyganak, {len(clauses)} clauses, |show|={len(show)}"


def run_approxmc_py(cnf: str, timeout: int, epsilon: float, delta: float,
                    seed: int) -> Tuple[Optional[int], str]:
    """Approximate projected count, within (1+epsilon) with probability 1-delta."""
    try:
        import pyapproxmc
    except ImportError as e:
        return None, f"pyapproxmc not available: {e}"
    clauses, show = _read_dimacs(cnf)
    if [] in clauses:
        return 0, "pyapproxmc not run: the CNF has the empty clause"
    if not show:
        # Without a projection the counter counts over whatever variables survive its
        # own preprocessing, which is not the domain and is silently smaller than it.
        return None, "pyapproxmc: no projection set in the CNF, so a count would not be one"
    # approxmc refuses projection variables that appear in no clause; each is free, so
    # count over the rest and multiply by 2^free.
    present = {abs(l) for cl in clauses for l in cl}
    over = [v for v in show if v in present]
    free = len(show) - len(over)
    if not over:
        return 2 ** free, f"pyapproxmc, every projected variable is unconstrained ({free})"
    # pyapproxmc's preprocessing drops a small independent component, such as a projected
    # bit tied only to its own byte bit, without counting it. Small components are counted
    # here by enumeration and multiplied in; only the large ones reach the counter.
    factor, big_clauses, big_over = 1, [], []
    for comp_vars, comp_clauses in _components(clauses):
        proj = [v for v in over if v in comp_vars]
        if len(comp_vars) <= SMALL_COMPONENT:
            n = _count_small(comp_vars, comp_clauses, proj)
            if n == 0:
                return 0, "pyapproxmc not run: an independent component has no model"
            factor *= n
        else:
            big_clauses += comp_clauses
            big_over += proj
    note = f" free={free}" if free else ""
    if not big_clauses:
        return factor * (2 ** free), f"counted by enumeration, every component is small{note}"
    # a large component without projected variables still has to be satisfiable
    probe = big_over or [abs(big_clauses[0][0])]

    def count():
        c = pyapproxmc.Counter(epsilon=epsilon, delta=delta, seed=seed)
        for cl in big_clauses:
            c.add_clause(cl)
        return c.count(probe)
    cell, hashes = bounded(timeout, count)
    big = int(cell) * (2 ** int(hashes))
    if not big_over:
        big = 1 if big else 0
    return big * factor * (2 ** free), \
        f"pyapproxmc, cells={cell} hashes={hashes} small-factor={factor}" + note


SMALL_COMPONENT = 16


def _components(clauses: List[List[int]]):
    """The clauses grouped into independent components: (variables, clauses) pairs whose
    variable sets are disjoint."""
    parent: Dict[int, int] = {}

    def find(v):
        while parent.setdefault(v, v) != v:
            parent[v] = parent[parent[v]]
            v = parent[v]
        return v
    for cl in clauses:
        vs = [abs(l) for l in cl]
        for v in vs[1:]:
            parent[find(v)] = find(vs[0])
        if vs:
            find(vs[0])
    groups: Dict[int, Tuple[set, list]] = {}
    for cl in clauses:
        if not cl:
            continue
        g = groups.setdefault(find(abs(cl[0])), (set(), []))
        g[0].update(abs(l) for l in cl)
        g[1].append(cl)
    return list(groups.values())


def _count_small(comp_vars: set, comp_clauses: List[List[int]], proj: List[int]) -> int:
    """Exact projected count of one small component, by enumerating its assignments."""
    order = sorted(comp_vars)
    pos = {v: i for i, v in enumerate(order)}
    seen = set()
    for bits in range(1 << len(order)):
        if all(any(((bits >> pos[abs(l)]) & 1) == (l > 0) for l in cl) for cl in comp_clauses):
            seen.add(tuple((bits >> pos[v]) & 1 for v in proj))
    return len(seen)


def run_ganak(cnf: str, timeout: int) -> Tuple[Optional[int], str]:
    # --mode 0 is the non-probabilistic exact mode; prob mode (default) is
    # exact too but hashes component caches with a tiny error probability.
    if not shutil.which(GANAK):
        return run_ganak_py(cnf, timeout)
    cmd = [GANAK, "--mode", "0", cnf]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = p.stdout + p.stderr
    m = _GANAK_RE.search(out)
    if m:
        return int(m.group(1)), out
    s = _GANAK_S.search(out)
    if s and s.group(1) == "UNSATISFIABLE":
        return 0, out
    return None, out


def run_approxmc(cnf: str, timeout: int, epsilon: float, delta: float, seed: int) -> Tuple[Optional[int], str]:
    if not shutil.which(APPROXMC):
        return run_approxmc_py(cnf, timeout, epsilon, delta, seed)
    return run_approxmc_bin(cnf, timeout, epsilon, delta, seed)


def _approxmc_call(cnf: str, timeout: int, epsilon: float, delta: float, seed: int) -> Tuple[Optional[int], str]:
    cmd = [APPROXMC, "--epsilon", str(epsilon), "--delta", str(delta), "--seed", str(seed), cnf]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = p.stdout + p.stderr
    m = _AMC_RE.search(out)
    if m:
        return int(m.group(1)), out
    if "s UNSATISFIABLE" in out:
        return 0, out
    return None, out


def run_approxmc_bin(cnf: str, timeout: int, epsilon: float, delta: float, seed: int) -> Tuple[Optional[int], str]:
    """Approximate projected count by the approxmc binary. The projection set is passed explicitly: the
    CNF handed to the binary carries `c p show` over the projected variables that occur in a clause, and a
    projected variable that occurs in none is free, so the count is multiplied by 2 for each (the binary is never
    asked to count a variable it cannot see). A CNF whose projection occurs in no clause is 2^free if it is
    satisfiable and 0 otherwise, which one call on a probe variable decides."""
    clauses, show = _read_dimacs(cnf)
    if [] in clauses:
        return 0, "approxmc not run: the CNF has the empty clause"
    if not show:
        return None, "approxmc: no projection set in the CNF, so a count would not be one"
    present = {abs(l) for cl in clauses for l in cl}
    over = [v for v in show if v in present]
    free = len(show) - len(over)
    if not clauses:
        return 2 ** free, f"approxmc not run: no clause, {free} free projected variable(s)"
    probe = over or [abs(clauses[0][0])]
    nvars = max(max(present), max(show))
    tmp = cnf + ".amc.cnf"
    with open(tmp, "w") as fh:
        fh.write(f"p cnf {nvars} {len(clauses)}\n")
        fh.write("c p show " + " ".join(str(v) for v in sorted(probe)) + " 0\n")
        for cl in clauses:
            fh.write(" ".join(map(str, cl)) + " 0\n")
    try:
        n, out = _approxmc_call(tmp, timeout, epsilon, delta, seed)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if n is None:
        return None, out
    if not over:
        n = 1 if n else 0
    return n * (2 ** free), out + (f"\nc projected: {free} free projected variable(s) multiplied in" if free else "")


_AMC_TRUST = None


def _brute(nvars, clauses, show):
    """The exact projected count of a tiny CNF by enumeration (the self-test's oracle)."""
    seen = set()
    for bits in range(1 << nvars):
        if all(any(((bits >> (abs(l) - 1)) & 1) == (l > 0) for l in cl) for cl in clauses):
            seen.add(tuple((bits >> (v - 1)) & 1 for v in show))
    return len(seen)


def _selftest_cases():
    """(name, nvars, clauses, show, exact): the shapes pyapproxmc 4.3.3 got wrong (projected variables that occur
    in a clause yet are unconstrained, small independent components), an unsatisfiable formula, a projection
    smaller than the variable set, and free projected variables that occur in no clause."""
    import random
    rng = random.Random(65)
    cases = []
    k = 20                                   # p_i or a_i: every p_i is unconstrained, the count is 2^20
    cases.append(("unconstrained-in-clause", 2 * k, [[i, k + i] for i in range(1, k + 1)], list(range(1, k + 1)), 2 ** k))
    eq = [c for i in range(1, 21, 2) for c in ([-i, i + 1], [i, -(i + 1)])]       # p1=p2, p3=p4, ...: 2^10
    cases.append(("paired-equal", 20, eq, list(range(1, 21)), 2 ** 10))
    cases.append(("unsatisfiable", 4, [[1], [-1], [2, 3]], [1, 2, 3, 4], 0))
    cl = [[rng.choice([1, -1]) * v for v in rng.sample(range(1, 17), 3)] for _ in range(30)]
    cases.append(("random-projected", 16, cl, list(range(1, 13)), _brute(16, cl, list(range(1, 13)))))
    cases.append(("free-outside-clauses", 30, eq, list(range(1, 31)), 2 ** 10 * 2 ** 10))
    return cases


def approxmc_trusted(epsilon: float = 0.1) -> Tuple[bool, str]:
    """(True, version) when an approxmc binary is installed and counts the self-test formulas within (1+epsilon)
    of their exact counts; (False, why) otherwise. Only a binary that passes is used by the fallback:
    pyapproxmc 4.3.3 discards variables its preprocessing finds unconstrained and is never trusted. Decided once
    per process."""
    global _AMC_TRUST
    if _AMC_TRUST is not None:
        return _AMC_TRUST
    if not shutil.which(APPROXMC):
        _AMC_TRUST = (False, f"no approxmc binary at {APPROXMC}")
        return _AMC_TRUST
    import tempfile
    for name, nvars, clauses, show, exact in _selftest_cases():
        with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as fh:
            fh.write(f"p cnf {nvars} {len(clauses)}\n" + "c p show " + " ".join(map(str, show)) + " 0\n"
                     + "".join(" ".join(map(str, c)) + " 0\n" for c in clauses))
            path = fh.name
        try:
            n, log = run_approxmc_bin(path, 120, epsilon, 0.001, 1)
        except (subprocess.TimeoutExpired, OSError) as e:
            n, log = None, f"{type(e).__name__}: {e}"
        finally:
            os.unlink(path)
        ok = n is not None and (n == 0 if exact == 0 else exact / (1 + epsilon) <= n <= exact * (1 + epsilon))
        if not ok:
            _AMC_TRUST = (False, f"the approxmc binary fails its self-test on {name}: {n} for an exact {exact}"
                                 + (f" ({str(log).strip()[-80:]})" if n is None else ""))
            return _AMC_TRUST
    _AMC_TRUST = (True, APPROXMC)
    return _AMC_TRUST


def count_exact(formula: z3.BoolRef, arrays: Dict[str, int], out_cnf: str,
                allow_free: List[str], project=None,
                timeout: float = 3600) -> Tuple[Optional[int], str]:
    """Exact projected count with ganak, summed over `index_leaves`.

    The leaves' counter calls share `timeout`, measured from the start, but the split
    itself is not interrupted, so a caller that must hold a limit on the whole runs this
    under `bounded`.
    """
    deadline = time.monotonic() + timeout
    leaves, bytes_by_array, free = index_leaves(formula, arrays, allow_free)
    total, log = 0, "no model: every tuple of select index values is infeasible"
    for g in leaves:
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired("ganak", timeout)
        b = blast(g, bytes_by_array, free, arrays, out_cnf, project)
        if "formula simplified to false" in b.notes:
            continue
        n, log = run_ganak(out_cnf, left)
        if n is None:
            return None, log
        total += n
    if len(leaves) > 1:
        log = f"{len(leaves)} leaves, one per feasible tuple of select index values\n" + log
    return total, log


def enumerate_z3(formula: z3.BoolRef, arrays: Dict[str, int], allow_free: List[str],
                 cap: int) -> Tuple[int, bool]:
    """Independent cross-check: enumerate models over the input bytes with z3.

    Returns (count, complete). Stops at ``cap`` models, in which case the count
    is a lower bound and complete is False.
    """
    core, bytes_by_array, free, ranges = substitute_selects(formula, arrays, allow_free)
    if ranges:
        # asserted, not assumed: see abstract
        core = z3.And(core, *ranges)
    vars_ = [b for name in arrays for b in bytes_by_array[name]] + list(free.values())
    s = z3.Solver()
    s.add(core)
    n = 0
    while n < cap:
        if s.check() != z3.sat:
            return n, True
        m = s.model()
        n += 1
        block = [v != m.eval(v, model_completion=True) for v in vars_]
        s.add(z3.Or(*block))
    return n, False


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("formula")
    ap.add_argument("--array", action="append", default=[], help="NAME:BYTES, repeatable")
    ap.add_argument("--allow-free", action="append", default=[], help="non-array symbol to count over")
    ap.add_argument("--counter", choices=["ganak", "approxmc", "none"], default="ganak")
    ap.add_argument("--cnf", help="where to write the projected DIMACS (default: temp file)")
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--epsilon", type=float, default=0.8)
    ap.add_argument("--delta", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--enumerate", type=int, default=0, metavar="CAP",
                    help="also enumerate up to CAP models with z3 as a cross-check")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--keep-log", action="store_true", help="include the counter's raw output")
    args = ap.parse_args(argv)

    arrays = parse_arrays(args.array)
    report: Dict[str, object] = {"formula": args.formula, "arrays": arrays,
                                 "input_bits": 8 * sum(arrays.values())}
    try:
        formula = load_formula(args.formula)
        cnf = args.cnf or tempfile.NamedTemporaryFile(
            prefix="bvcount_", suffix=".cnf", dir=os.environ.get("TMPDIR"), delete=False).name
        blasted = bitblast(formula, arrays, cnf, args.allow_free)
    except Unsupported as e:
        report.update({"status": "UNSUPPORTED", "reason": str(e)})
        print(json.dumps(report, indent=2) if args.json else f"UNSUPPORTED: {e}")
        return 2
    report.update({"cnf": blasted.cnf_path, "cnf_vars": blasted.n_vars,
                   "cnf_clauses": blasted.n_clauses, "projected_vars": len(blasted.show),
                   "free_bits": blasted.free_bits, "notes": blasted.notes})

    if args.counter == "ganak":
        try:
            count, log = bounded(args.timeout, count_exact, formula, arrays, blasted.cnf_path,
                                 args.allow_free, None, args.timeout)
        except (Unsupported, subprocess.TimeoutExpired, CounterDied) as e:
            count, log = None, f"{type(e).__name__}: {e}"
        report.update({"counter": "ganak", "exact": True, "count": count})
    elif args.counter == "approxmc":
        try:
            count, log = run_approxmc(blasted.cnf_path, args.timeout, args.epsilon, args.delta,
                                      args.seed)
        except (subprocess.TimeoutExpired, CounterDied) as e:
            count, log = None, f"{type(e).__name__}: {e}"
        report.update({"counter": "approxmc", "exact": False, "count": count,
                       "epsilon": args.epsilon, "delta": args.delta})
    else:
        count, log = None, ""
        report.update({"counter": None, "count": None})
    if args.counter != "none" and count is None:
        report["status"] = "COUNTER_FAILED"
        report["log_tail"] = log[-2000:]
    else:
        report["status"] = "OK"
    if args.keep_log:
        report["log"] = log
    if count is not None and blasted.input_bits + blasted.free_bits > 0:
        report["fraction"] = count / float(2 ** (blasted.input_bits + blasted.free_bits))

    if args.enumerate:
        n, complete = enumerate_z3(formula, arrays, args.allow_free, args.enumerate)
        report["z3_enumeration"] = {"count": n, "complete": complete, "cap": args.enumerate}
        if complete and count is not None:
            report["cross_check"] = "AGREE" if n == count else "DISAGREE"

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"count={count} exact={report.get('exact')} counter={report.get('counter')} "
              f"input_bits={blasted.input_bits} status={report['status']}")
        if "z3_enumeration" in report:
            print(f"z3_enumeration={report['z3_enumeration']} cross_check={report.get('cross_check')}")
    return 0 if report["status"] == "OK" else 1


if __name__ == "__main__":
    sys.exit(main())
