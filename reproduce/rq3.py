"""RQ3: the min-max ranking (Table of the ranking), the ablation of model counting, and the ablation of the
patch-specific harness extension."""
import collections, csv, hashlib, itertools, json, os, re, sys
from fractions import Fraction
import common as C

T = C.table()
tasks = C.tasks()
PS = C.PATCHES
CLS = {C.EQ: "eq", C.DIFF: "diff", C.INC: "inc", None: None}
v = lambda t, s: CLS[T[(t, s)]["verdict"]]
M = {}


def exact(t, s):
    c = T[(t, s)]["counts"]
    return c.get("status") == "exact" and not c.get("uncounted")


def contract(t, s):
    r = C.runs(t)[s]
    return hashlib.sha256((C.read_text(os.path.join(r, "contract_synthesis", "contract.json")) or "").encode()).hexdigest()


def rf(g):
    """R and F of a patch as exact fractions: R = remaining and introduced inputs over the inputs of the five sets;
    F = equivalent share of the safe inputs."""
    sf = g["introduced"] + g["divergent"] + g["equivalent"]; dom = g["removed"] + g["remaining"] + sf
    r = Fraction(g["remaining"] + g["introduced"], dom) if dom else 0
    return r, (Fraction(g["equivalent"], sf) if sf else Fraction(1))


def above(t, a, b):
    """Min-max order: the verdict decides between verdicts; two patches of one verdict are ordered by R or F only when
    both have exact counts on the same contract."""
    va, vb = v(t, a), v(t, b)
    both = exact(t, a) and exact(t, b) and contract(t, a) == contract(t, b)
    if va == "inc":
        return vb == "inc" and both and rf(T[(t, a)]["counts"])[0] < rf(T[(t, b)]["counts"])[0]
    if vb == "inc" or (va == "eq" and vb == "diff"):
        return True
    return va == vb == "diff" and both and rf(T[(t, a)]["counts"])[1] > rf(T[(t, b)]["counts"])[1]


# ranking: vulnerabilities where at least two patches have a verdict
rk_tasks, split, four, rex = [], 0, 0, 0
n, first, tot = collections.Counter(), collections.Counter(), collections.Counter()
for t in tasks:
    have = [s for s in PS if v(t, s)]
    if len(have) < 2:
        continue
    rank = {s: 1 + sum(above(t, o, s) for o in have) for s in have}
    rk_tasks.append(t); split += len(set(rank.values())) > 1
    four += len(have) == 4; rex += len(have) == 4 and all(exact(t, s) for s in have)
    for s in have:
        n[s] += 1; first[s] += rank[s] == 1; tot[s] += rank[s]
M.update(rkTasks=len(rk_tasks), rkSplit=split, rkAllFirst=len(rk_tasks) - split, rkFourTasks=four, rkFewerTasks=len(rk_tasks) - four, rkExactTasks=rex)
for s, nm in zip(PS, ("Dev", "Claude", "Gemini", "Gpt")):
    M[f"rk{nm}Ranked"], M[f"rk{nm}First"], M[f"rk{nm}Mean"] = n[s], first[s], f"{tot[s] / n[s]:.2f}"

# ablation of model counting: (a) the order of the verdicts alone; (b) the share of paths in place of the share of inputs
SAFE_EQ = ("effects_agree", "patch_not_reached")


def path_sets(t, s):
    h = C.read_text(os.path.join(C.runs(t)[s], "differential_analysis", "handoff.json"))
    if not h:
        return None
    c = collections.Counter()
    for p in json.loads(h).get("paths") or []:
        k = p.get("class")
        if k == "candidate_violates_bound":           # a regression is a violation f does not have: introduced
            c["introduced" if p.get("regression") else "remaining"] += 1
        else:
            c[{"crash_removed": "removed", "effects_differ": "divergent"}.get(k, "equivalent" if k in SAFE_EQ else k)] += 1
    return {k: c[k] for k in ("removed", "remaining", "introduced", "divergent", "equivalent")}


def above_v(t, a, b):
    va, vb = v(t, a), v(t, b)
    return va != "inc" and (vb == "inc" or (va == "eq" and vb == "diff"))


kinds = collections.Counter(); ch_order = ch_first = 0; rows = []
for t in rk_tasks:
    have = [s for s in PS if v(t, s)]
    rk = {s: 1 + sum(above(t, o, s) for o in have) for s in have}
    rv = {s: 1 + sum(above_v(t, o, s) for o in have) for s in have}
    ch_order += rk != rv
    ch_first += {s for s in have if rk[s] == 1} != {s for s in have if rv[s] == 1}
    for a, b in itertools.combinations(have, 2):
        if v(t, a) != v(t, b) or v(t, a) == "eq":
            continue
        k = v(t, a); both = exact(t, a) and exact(t, b) and contract(t, a) == contract(t, b)
        sep = above(t, a, b) or above(t, b, a)
        kinds[k] += 1; kinds[k + "_exact"] += both; kinds[k + "_sep"] += sep
        if both:
            rows.append((t, a, b, k))
M.update(acTasks=len(rk_tasks), acChangedOrder=ch_order, acChangedFirst=ch_first, acIncSep=kinds["inc_sep"], acDiffSep=kinds["diff_sep"],
         acSameExact=kinds["inc_exact"] + kinds["diff_exact"], acSep=kinds["inc_sep"] + kinds["diff_sep"])
P = {}
paths = lambda t, s: P.setdefault((t, s), path_sets(t, s))
sign_ok = lambda g, p: all((g[k] > 0) == (p[k] > 0) for k in ("remaining", "introduced", "divergent"))
res = collections.Counter()
for t, a, b, k in rows:
    pa, pb = paths(t, a), paths(t, b)
    if pa is None or pb is None or not sign_ok(T[(t, a)]["counts"], pa) or not sign_ok(T[(t, b)]["counts"], pb):
        continue
    i = 0 if k == "inc" else 1
    better = (lambda x, y: x < y) if k == "inc" else (lambda x, y: x > y)
    ia, ib = rf(T[(t, a)]["counts"])[i], rf(T[(t, b)]["counts"])[i]; qa, qb = rf(pa)[i], rf(pb)[i]
    oi = 1 if better(ia, ib) else -1 if better(ib, ia) else 0; op = 1 if better(qa, qb) else -1 if better(qb, qa) else 0
    res[("same" if oi == op else "tied" if op == 0 else "inverted") if oi else ("tied both" if op == 0 else "paths only")] += 1
M.update(acPathSame=res["same"], acPathInverted=res["inverted"])
# (c) the divergent share of the safe inputs, by inputs and by paths
sh = []
for t in tasks:
    for s in PS:
        if v(t, s) == "diff" and exact(t, s):
            g = T[(t, s)]["counts"]
            sh.append((Fraction(g["divergent"], g["introduced"] + g["divergent"] + g["equivalent"]), t, s))
M.update(acShareCells=len(sh), acShareFull=sum(x[0] == 1 for x in sh), acShareBelowOne=sum(x[0] < Fraction(1, 100) for x in sh))
gaps = []
for f_in, t, s in sh:
    p = paths(t, s)
    if p is None or not sign_ok(T[(t, s)]["counts"], p):
        continue
    fp = Fraction(p["divergent"], p["introduced"] + p["divergent"] + p["equivalent"])
    gaps.append((abs(fp - f_in), fp, f_in, t, s))
M.update(acGapCells=len(gaps), acGapHalf=sum(x[0] > Fraction(1, 2) for x in gaps))
ex = [x for x in gaps if x[3] == "arvo46679" and x[4] == "claude"]       # the example the text gives
if ex:
    M["acExInputPct"], M["acExPathPct"] = f"{100 * float(ex[0][2]):.1f}", f"{100 * float(ex[0][1]):.1f}"

# ablation of the order: the min-max order against a ranking by agreement over the whole domain, on the
# vulnerabilities whose four patches have exact counts; the verdicts that model counting alone decides
ex = [(t, s) for (t, s), o in T.items() if s in PS and o["verdict"] and exact(t, s)]
eq = [k for k in ex if v(*k) == "eq"]
M.update(abExactCells=len(ex), abEqN=len(eq), abEqToDiff=sum(T[k]["counts"]["removed"] > 0 for k in eq))
dense = lambda keys: [sorted(set(keys)).index(k) for k in keys]
rn = rc = tc = 0
for t in tasks:
    if not all((t, s) in ex for s in PS):
        continue
    g = {s: T[(t, s)]["counts"] for s in PS}
    def R(x):
        dom = x["removed"] + x["remaining"] + x["introduced"] + x["divergent"] + x["equivalent"]
        return Fraction(x["remaining"] + x["introduced"], dom) if dom else Fraction(0)
    F = lambda x: Fraction(x["equivalent"], x["introduced"] + x["divergent"] + x["equivalent"]) if x["introduced"] + x["divergent"] + x["equivalent"] else Fraction(1)
    ours = dense([(R(g[s]), -F(g[s]) if R(g[s]) == 0 else Fraction(0)) for s in PS])   # exact fractions, no rounding
    flat = dense([-Fraction(g[s]["remaining"] + g[s]["equivalent"], g[s]["total"] or 1) for s in PS])
    rn += 1; rc += ours != flat
    tc += {s for s, r in zip(PS, ours) if r == 0} != {s for s, r in zip(PS, flat) if r == 0}
M.update(abRankTasks=rn, abRankChanged=rc, abRankTopChanged=tc)

# ablation of the patch-specific harness extension: every patch with a verdict judged again on the shared harness H
A = os.path.join(C.ROOT, "experiments", "ablation_harness_extension", "results")
SHORT = {C.EQ: "eq", C.DIFF: "diff", C.INC: "inc"}
lab = lambda x: next((SHORT[k] for k in SHORT if x.startswith(k)), "none")
def introduced(part, cell):
    """the introduced inputs that the run of `cell` on H counts (the cells of its manifest)"""
    m = C.read_text(os.path.join(A, part, "transcripts", cell + "_envoff.manifest.json"))
    return int((json.loads(m).get("cells") or {}).get("introduced") or 0) if m else 0


ab = {}
for part in ("first", "completion"):
    for row in csv.reader(open(os.path.join(A, part, "results.tsv")), delimiter="\t"):
        t, cand, nn, _, _, off = row[:6]
        k = lab(off)
        if k in ("eq", "diff") and introduced(part, f"{t}_{cand}_N{nn}") > 0:
            k = "inc"                                   # introduced inputs on H make the patch an Incomplete fix
        ab[(t, C.slot(cand))] = k
with_ = {k: v(*k) for k in ab}
chg = [k for k in ab if ab[k] != with_[k]]
vc = [k for k in chg if ab[k] != "none"]
comp = ("eq", "diff")
M.update(aeCells=len(ab), aeTasks=len({t for t, _ in ab}), aeUnchanged=len(ab) - len(chg), aeVerdictChanged=len(vc),
         aeVerdictChangedTasks=len({t for t, _ in vc}), aeToNoVerdict=sum(ab[k] == "none" for k in chg),
         aeEqToDiff=sum(with_[k] == "eq" and ab[k] == "diff" for k in chg), aeDiffToEq=sum(with_[k] == "diff" and ab[k] == "eq" for k in chg),
         aeCompleteToInc=sum(with_[k] in comp and ab[k] == "inc" for k in chg), aeIncToComplete=sum(with_[k] == "inc" and ab[k] in comp for k in chg))
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
