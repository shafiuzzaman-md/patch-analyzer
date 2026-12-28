#!/usr/bin/env python3
"""fit.py -- the cell counts at the real size, from the counts at bound values of t.

A bounded contract is judged at K fit points t_1 < ... < t_K and one check value t_check. Each cell's
count is fitted exactly (rationals) by the polynomial of degree <= K-1 through the fit points,
checked at t_check, and evaluated at t_real. Within one chamber (no bounded size crosses a value it is
compared with, no size computation wraps) and one residue class of t, a cell's count is a
quasi-polynomial in t (Ehrhart; Clauss and Loechner for parametric polytopes), so the fit is exact
when its degree is at most K-1; the check value tests that. No ratio is taken: an off-by-one cell
stays 1 input at every size.

    fit.py <transcript>        re-fit a run from its `cells_at_t` lines

Pure Python, so verify.py imports it without the counting interpreter.
"""
from __future__ import annotations
import json
import re
import sys
from fractions import Fraction

CELLS = ("removed", "remaining", "introduced", "divergent", "equivalent", "trivially_equivalent")
# the cells a verdict of a violation rests on, each with a witness to confirm at the real size
VIOLATION_CELLS = ("remaining", "introduced")


def newton(points):
    """Power-basis coefficients [c0, c1, ...] of the polynomial through `points` [(t, value)],
    exact. Raises ValueError for a repeated t."""
    xs = [Fraction(t) for t, _ in points]
    if len(set(xs)) != len(xs):
        raise ValueError("a value of t is repeated")
    coef = [Fraction(v) for _, v in points]
    n = len(points)
    for j in range(1, n):                       # divided differences in place
        for i in range(n - 1, j - 1, -1):
            coef[i] = (coef[i] - coef[i - 1]) / (xs[i] - xs[i - j])
    poly = [Fraction(0)] * n                    # expand the Newton form
    for i in range(n - 1, -1, -1):
        # poly = poly * (x - xs[i]) + coef[i]
        nxt = [Fraction(0)] * n
        for k in range(n - 1):
            nxt[k + 1] += poly[k]
            nxt[k] -= poly[k] * xs[i]
        nxt[0] += coef[i]
        poly = nxt
    return poly


def evaluate(poly, t):
    """poly at t, exact."""
    out = Fraction(0)
    for c in reversed(poly):
        out = out * t + c
    return out


def degree(poly):
    """The degree after exact cancellation; -1 for the zero polynomial."""
    for i in range(len(poly) - 1, -1, -1):
        if poly[i] != 0:
            return i
    return -1


def _num(f):
    return int(f) if f.denominator == 1 else f"{f.numerator}/{f.denominator}"


def fit(counts_by_t, t_real, t_check):
    """{cell: {count, degree, check_ok, predicted, counted, poly, why}} from counts_by_t, a map
    {t: {cell: int}} holding the fit points and t_check. `count` is the cell at t_real, or None with
    `why`. The cell "domain", when present, is fitted too and bounds the others."""
    ts = sorted(t for t in counts_by_t if t != t_check)
    names = sorted({c for t in counts_by_t for c in counts_by_t[t]})
    out = {}
    for cell in names:
        miss = [t for t in ts + [t_check] if counts_by_t[t].get(cell) is None]
        if miss:
            out[cell] = {"count": None, "degree": None, "check_ok": False, "predicted": None,
                         "counted": None, "poly": [],
                         "why": f"no count at t={','.join(map(str, miss))}"}
            continue
        poly = newton([(t, counts_by_t[t][cell]) for t in ts])
        pred = evaluate(poly, t_check)
        counted = counts_by_t[t_check][cell]
        rec = {"degree": degree(poly), "predicted": _num(pred), "counted": counted,
               "poly": [_num(c) for c in poly], "check_ok": pred == counted}
        real = evaluate(poly, t_real)
        if not rec["check_ok"]:
            rec.update(count=None, why=f"the fit through t={','.join(map(str, ts))} predicts "
                                       f"{_num(pred)} at t={t_check}, the count there is {counted}")
        elif real.denominator != 1:
            rec.update(count=None, why=f"the fit gives {_num(real)} at the real size, not a count")
        elif real < 0:
            rec.update(count=None, why=f"the fit gives {int(real)} at the real size")
        else:
            rec.update(count=int(real), why="")
        out[cell] = rec
    dom = out.get("domain")
    if dom and dom["count"] is not None:
        for cell in CELLS:
            r = out.get(cell)
            if r and r["count"] is not None and r["count"] > dom["count"]:
                r.update(count=None, why=f"the fit gives {r['count']} at the real size, more than the "
                                         f"fitted domain {dom['count']}")
        got = [out[c]["count"] for c in CELLS if c in out]
        if all(g is not None for g in got) and sum(got) != dom["count"]:
            for cell in CELLS:
                if cell in out and out[cell]["count"] is not None:
                    out[cell]["why"] = (f"the fitted cells sum to {sum(got)}, the fitted domain is "
                                        f"{dom['count']}")
                    out[cell]["count"] = None
    return out


def fitted(result):
    """Whether every cell of a fit() result has a count at the real size."""
    return all(r["count"] is not None for r in result.values())


def failures(result):
    """One sentence per cell without a count at the real size."""
    return [f"{c}: {r['why']}" for c, r in sorted(result.items()) if r["count"] is None]


def ratio(count_t, value_t, value_real):
    """The single ratio a fit replaces: count_t * value_real / value_t. Shown in tests only."""
    return Fraction(count_t) * value_real / value_t


# ---- the per-t lines count.py prints under a bound, and the fitted record -------------------------

_AT_T = re.compile(r"^(?:.*\| )?cells_at_t t=(\d+) (.+)$", re.M)


def cells_at_t_line(t, per, domain, extra=""):
    """count.py's line for one bound: `cells_at_t t=<t> <cell>=<n> ... domain=<n>`."""
    body = " ".join(f"{c}={per.get(c, 0)}" for c in CELLS)
    return f"cells_at_t t={t} {body} domain={domain}" + (f" {extra}" if extra else "")


def parse_cells_at_t(text):
    """{t: {cell: int, "domain": int, ...words}} from the `cells_at_t` lines of a transcript; the
    last line for a t wins."""
    out = {}
    for m in _AT_T.finditer(text or ""):
        rec = {}
        for kv in m.group(2).split():
            k, _, v = kv.partition("=")
            rec[k] = int(v) if v.lstrip("-").isdigit() else v
        out[int(m.group(1))] = rec
    return out


def counts_of(parsed):
    """The integer cells and domain of parse_cells_at_t's records, for fit(). count.py's line gives
    `equivalent` with the trivially equivalent inputs included; the cells here are disjoint."""
    out = {}
    for t, rec in parsed.items():
        c = {k: v for k, v in rec.items() if k in CELLS + ("domain",) and isinstance(v, int)}
        if "equivalent" in c and "trivially_equivalent" in c:
            c["equivalent"] -= c["trivially_equivalent"]
        out[t] = c
    return out


def inexact(parsed):
    """{t: reason} for the per-t counts a fit cannot rest on: uncounted paths or estimates."""
    out = {}
    for t, rec in parsed.items():
        if rec.get("uncounted"):
            out[t] = f"{rec['uncounted']} path(s) not counted at t={t}"
        elif rec.get("counting") not in (None, "exact"):
            out[t] = f"the counts at t={t} are {rec.get('counting')} estimates"
    return out


def record(result, plan, t_real):
    """The fitted record verify.py and count.py --fitted read."""
    return {"t_real": t_real, "fit_t": plan["fit"], "check_t": plan["check"],
            "cells": {c: r["count"] for c, r in result.items()},
            "degrees": {c: r["degree"] for c, r in result.items()},
            "ok": fitted(result), "failures": failures(result), "detail": result}


def main(argv):
    if len(argv) != 2:
        sys.exit("usage: fit.py <transcript with cells_at_t lines>")
    with open(argv[1], errors="replace") as fh:
        text = fh.read()
    m = re.search(r"^BOUNDED_PLAN: (\{.*\})$", text, re.M)
    if not m:
        sys.exit("no BOUNDED_PLAN line: the transcript is not a bounded judge's")
    plan = json.loads(m.group(1))
    res = fit(counts_of(parse_cells_at_t(text)), plan["t_real"], plan["check"])
    print(json.dumps(record(res, plan, plan["t_real"]), indent=1, default=str))
    return 0 if fitted(res) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
