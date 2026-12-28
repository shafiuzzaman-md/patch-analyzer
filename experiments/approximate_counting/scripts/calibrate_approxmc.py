#!/usr/bin/env python3
"""calibrate_approxmc.py: compare the approxmc binary with the exact counter on path formulas of real runs.

  calibrate_approxmc.py prep <dir>            read <dir>/kleeout/*.ktest once, write <dir>/meta.json (the arrays)
  calibrate_approxmc.py one <dir> <smt2> <out.jsonl>   count one formula with ganak, the approxmc binary and
                                          pyapproxmc (the counter the fallback must never use), append one row
  calibrate_approxmc.py report <rows.jsonl>   the share within (1+EPSILON), the largest ratio, the times

Run under the counting interpreter in the tool image, on COPIES of run directories (count_path writes a .cnf beside
the formula, and the runner deletes the formulas of a finished run). VP_SRC is the tool's src (default: this
file's directory), the binary is at bvcount.APPROXMC, VP_COUNT_TIME bounds each count (default 120 here)."""
import glob, json, os, sys, time
SRC = os.environ.get("VP_SRC") or os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(SRC, "patch_impact_analysis")); sys.path.insert(0, os.path.join(SRC, "common"))
os.environ.setdefault("VP_COUNT_TIME", "120")


def prep(d):
    import count
    k = os.path.join(d, "kleeout")
    arrays = count.declared_arrays(k)
    cls = {}
    try:
        for p in json.load(open(os.path.join(d, "handoff.json"))).get("paths") or []:
            cls[p["ktest"]] = p.get("class")
    except (OSError, ValueError):
        pass
    json.dump({"arrays": arrays, "alias": count.ALIAS, "path_dependent": sorted(count.path_dependent(k)),
               "class": cls}, open(os.path.join(d, "meta.json"), "w"))
    print(os.path.basename(d), len(arrays), "arrays", len(cls), "classified paths")


def one(d, smt2, out):
    import count, bvcount, subprocess
    meta = json.load(open(os.path.join(d, "meta.json")))
    count.ALIAS.update(meta["alias"]); count.PATH_DEPENDENT = set(meta["path_dependent"])
    arrays = meta["arrays"]
    stem = os.path.basename(smt2)[:-len(".smt2")]
    row = {"dir": os.path.basename(d), "path": stem, "class": meta["class"].get(stem)}
    only = os.environ.get("VP_CAL_ONLY")              # ganak or approxmc alone
    row["limit"] = int(os.environ["VP_COUNT_TIME"])
    t = time.time(); exact, log = count.count_path(smt2, arrays, "ganak") if only != "approxmc" else (None, "skipped")
    row["t_ganak"] = round(time.time() - t, 2)
    row["exact"] = exact if exact is None else str(exact)
    if exact is None:
        row["exact_why"] = str(log).strip()[:80]
    count._set_approx(count.DELTA, None)
    t = time.time(); est, log = count.count_path(smt2, arrays, "approxmc") if only != "ganak" else (None, "skipped")
    row["t_approx"] = round(time.time() - t, 2)
    count._set_approx(None, None)
    row["est"] = est if est is None else str(est)
    if est is None:
        row["est_why"] = str(log).strip()[-80:]
    elif "free projected variable" in str(log):
        row["free"] = int(str(log).rsplit("c projected: ", 1)[1].split()[0])
    cnf = smt2 + ".cnf"
    if os.path.exists(cnf) and only:
        os.unlink(cnf)
    if os.path.exists(cnf):
        try:
            py, _ = bvcount.bounded(60, bvcount.run_approxmc_py, cnf, 60, count.EPSILON, count.DELTA, 1)
        except Exception as e:
            py = None; row["py_why"] = type(e).__name__
        row["py"] = py if py is None else str(py)
        os.unlink(cnf)
    if exact is not None and est is not None:
        row["within"] = bool(count.within_bound(est, exact))
    with open(out, "a") as fh:
        fh.write(json.dumps(row) + "\n")


def ratio(a, b):
    a, b = int(a), int(b)
    if a == b:
        return 1.0
    if a == 0 or b == 0:
        return float("inf")
    return max(a, b) / min(a, b)


def report(rows_path):
    import statistics as st
    rows = [json.loads(l) for l in open(rows_path) if l.strip()]
    both = [r for r in rows if r.get("exact") is not None and r.get("est") is not None]
    good = [r for r in both if r["within"]]
    print(f"formulas tried {len(rows)}; ganak finished {sum(r.get('exact') is not None for r in rows)}; "
          f"approxmc finished {sum(r.get('est') is not None for r in rows)}; both {len(both)}")
    if both:
        rs = [ratio(r["est"], r["exact"]) for r in both]
        print(f"within a factor of 1.1: {len(good)} of {len(both)} = {100 * len(good) / len(both):.2f}% "
              f"(promised: at least 95% for each); exactly equal {sum(x == 1.0 for x in rs)}; largest ratio {max(rs):.4f}")
        print(f"time per formula, ganak: median {st.median(r['t_ganak'] for r in both):.2f}s mean "
              f"{st.mean(r['t_ganak'] for r in both):.2f}s max {max(r['t_ganak'] for r in both):.1f}s;  approxmc: median "
              f"{st.median(r['t_approx'] for r in both):.2f}s mean {st.mean(r['t_approx'] for r in both):.2f}s max "
              f"{max(r['t_approx'] for r in both):.1f}s")
        nz = [r for r in both if int(r["exact"]) > 0]
        print(f"nonzero exact counts {len(nz)}; with free projected variables multiplied in {sum('free' in r for r in both)}; "
              f"largest exact count has {max(int(r['exact']) for r in both).bit_length()} bits")
        fn = [r for r in both if r.get("class") in ("effects_agree", "effects_differ", "patch_not_reached")]
        print(f"functionality-class paths among them {len(fn)}, within {sum(r['within'] for r in fn)}")
        py = [r for r in both if r.get("py") is not None]
        pyok = [r for r in py if ratio(r["py"], r["exact"]) <= 1.1]
        print(f"pyapproxmc on the same CNFs: finished {len(py)}, within a factor of 1.1 {len(pyok)}"
              + (f", largest ratio {max(ratio(r['py'], r['exact']) for r in py):.3g}" if py else ""))
    only_a = [r for r in rows if r.get("exact") is None and r.get("est") is not None]
    only_g = [r for r in rows if r.get("exact") is not None and r.get("est") is None]
    print(f"ganak gave none and approxmc finished: {len(only_a)}; approxmc gave none and ganak finished: {len(only_g)}; "
          f"neither: {sum(r.get('exact') is None and r.get('est') is None for r in rows)}")
    by = {}
    for r in rows:
        b = by.setdefault(r["dir"], [0, 0, 0, 0]); b[0] += 1
        b[1] += r.get("exact") is not None; b[2] += r.get("est") is not None; b[3] += bool(r.get("within"))
    for d in sorted(by):
        print(f"  {d[:70]:70s} tried {by[d][0]:3d} ganak {by[d][1]:3d} approxmc {by[d][2]:3d} within {by[d][3]:3d}")
    for r in both:
        if not r["within"]:
            print("  OUTSIDE", r["dir"][:50], r["path"], r["exact"], r["est"])


if __name__ == "__main__":
    {"prep": prep, "one": one, "report": report}[sys.argv[1]](*sys.argv[2:])
