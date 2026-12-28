"""RQ4, time of patch impact analysis: the split between differential symbolic execution and counting, and the total
time against the number of domain bytes, from the transcripts of the reported patch runs."""
import json, os, re, statistics, sys
import common as C
from decimal import Decimal, ROUND_HALF_UP


def hu(x, d=0):
    """x rounded half up to d decimals, as text."""
    return str(Decimal(repr(float(x))).quantize(Decimal(1).scaleb(-d), rounding=ROUND_HALF_UP))


def pct(xs, q):
    xs = sorted(xs); i = (len(xs) - 1) * q; lo, hi = int(i), min(int(i) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def ranks(xs):
    o = sorted(range(len(xs)), key=lambda i: xs[i]); rk = [0.0] * len(xs); i = 0
    while i < len(o):
        j = i
        while j + 1 < len(o) and xs[o[j + 1]] == xs[o[i]]:
            j += 1
        for k in range(i, j + 1):
            rk[o[k]] = (i + j) / 2 + 1
        i = j + 1
    return rk


both, pts = [], []
for t in C.tasks():
    for s, r in C.runs(t).items():
        if s == "noop":
            continue
        tx = C.read_text(os.path.join(r, "transcript.txt")) or ""
        d = {k: float(m.group(1)) for k, rx in (("phase", r"phase time: ([0-9.]+)s"), ("count", r"counting time: ([0-9.]+)s"),
                                                ("total", r"^total time ([0-9.]+)s")) for m in [re.search(rx, tx, re.M)] if m}
        if "phase" in d and "count" in d:
            both.append(d)
        if "total" in d:
            pts.append((int(re.search(r"_N(\d+)$", r).group(1)), d["total"]))
tot = sum(r["phase"] + r["count"] for r in both)
ra, rb = ranks([p[0] for p in pts]), ranks([p[1] for p in pts])
ma, mb = statistics.mean(ra), statistics.mean(rb)
rho = sum((x - ma) * (y - mb) for x, y in zip(ra, rb)) / (sum((x - ma) ** 2 for x in ra) * sum((y - mb) ** 2 for y in rb)) ** .5
lo, hi = [x for n, x in pts if n <= 2], [x for n, x in pts if n > 16]
M = {"evCellSecCells": len(pts), "evCellSecMedian": hu(statistics.median(x for n, x in pts)), "evCellSecPninety": hu(pct([x for n, x in pts], .9)),
     "evSplitCells": len(both), "evSplitDiffMedian": hu(statistics.median(r['phase'] for r in both)),
     "evSplitCountMedian": hu(statistics.median(r['count'] for r in both), 1), "evSplitCountPninety": int(hu(pct([r["count"] for r in both], .9))),
     "evSplitCountShare": hu(100 * sum(r['count'] for r in both) / tot), "evWidthRho": f"{rho:.2f}", "evWidthCells": len(pts),
     "evWidthSmallCells": len(lo), "evWidthSmallMedian": hu(statistics.median(lo)), "evWidthLargeCells": len(hi),
     "evWidthLargeMedian": hu(statistics.median(hi))}
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
