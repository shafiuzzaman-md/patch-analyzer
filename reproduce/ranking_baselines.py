"""RQ2, ranking under the baselines: how each baseline's own output orders the patches of a vulnerability, against the
min-max order (rq3.py). Scores, higher is better: crash replay accepted above rejected; a static analyzer not flagging
the reported access above flagging it; SPatch safe above partially safe above not safe; partial equivalence analysis
(harness variant) the score at loop bound 50. Program fuzzing is not included (see README)."""
import collections, itertools, json, sys
import common as C
import rq2, rq3

norm, slot, V, PS, above = rq2.norm, rq2.slot, rq2.V, C.PATCHES, rq3.above
ORDER = ["Crash replay", "CSA", "IKOS", "CodeQL", "SPatch", "CSA-H", "IKOS-H", "CodeQL-H", "Partial equivalence-H"]
MAC = {"Crash replay": "Cr", "CSA": "Csa", "IKOS": "Ikos", "CodeQL": "Codeql", "SPatch": "Sp", "CSA-H": "CsaH", "IKOS-H": "IkosH",
       "CodeQL-H": "CodeqlH", "Partial equivalence-H": "Qh"}
S = {b: {} for b in ORDER}
for x in rq2.cr:
    S["Crash replay"][(norm(x["task"]), slot(x["model"]))] = 1 if x["accepted"] == "True" else 0
for an, st, lab in (("csa", "module_alone", "CSA"), ("ikos", "module_alone", "IKOS"), ("codeql", "module_alone", "CodeQL"),
                    ("csa", "with_harness", "CSA-H"), ("ikos", "with_harness", "IKOS-H"), ("codeql", "with_harness", "CodeQL-H")):
    for x in rq2.SA:
        if x["analyzer"] == an and x["setting"] == st and x["status"] == "ok" and x["version"] != "vul":
            S[lab][(norm(x["target"]), slot(x["version"]))] = 0 if x["class"] == "reported" else 1
for x in rq2.lab:
    S["SPatch"][(norm(x["task"]), slot(x["candidate"]))] = {"safe": 2, "partially_safe": 1, "not_safe": 0}[x["spatch_verdict"]]
for x in rq2.qh:
    if x["lb"] == "50" and x["rc"] == "0" and x["pct"] not in ("", "None"):
        S["Partial equivalence-H"][(norm(x["target"]), slot(x["candidate"]))] = float(x["pct"])
have = lambda t: [s for s in PS if V.get((norm(t), s))]
rank1, pairs = {}, []
for t in rq3.rk_tasks:
    h = have(t)
    rank1[t] = {s for s in h if not any(above(t, o, s) for o in h)}
    for a, b in itertools.combinations(h, 2):
        if above(t, b, a):
            a, b = b, a
        kind = ("q1" if V[(norm(t), b)] == "inc" and V[(norm(t), a)] != "inc" else "res" if V[(norm(t), a)] == V[(norm(t), b)] == "inc" else "func") \
            if above(t, a, b) else "tie"
        pairs.append((t, a, b, kind))
M = {}
inv = []
for b in ORDER:
    sc, m, c = S[b], MAC[b], collections.Counter()
    for t, x, y, kind in pairs:
        kx, ky = (norm(t), x), (norm(t), y)
        if kind != "tie" and kx in sc and ky in sc and sc[kx] < sc[ky]:
            c["invert"] += 1; inv.append((b, t, x, y, kind))
    for t, first in rank1.items():
        cov = [s for s in have(t) if (norm(t), s) in sc]
        inc = {s for s in cov if V[(norm(t), s)] == "inc"}
        if cov:
            top = max(sc[(norm(t), s)] for s in cov); bfirst = {s for s in cov if sc[(norm(t), s)] == top}
        if inc and len(inc) < len(cov):                       # a result for an Incomplete fix and for a complete fix
            c["m1"] += 1; c["m1_inc_first"] += bool(bfirst & inc)
        prs = list(itertools.combinations(cov, 2))
        rel = lambda x, y: 1 if above(t, x, y) else -1 if above(t, y, x) else 0
        brel = lambda x, y: (sc[(norm(t), x)] > sc[(norm(t), y)]) - (sc[(norm(t), x)] < sc[(norm(t), y)])
        if any(rel(x, y) for x, y in prs):                    # the min-max order separates the patches it has a result for
            c["m2"] += 1; c["m2_same"] += all(rel(x, y) == brel(x, y) for x, y in prs)
            c["m2_tied"] += all(brel(x, y) == 0 for x, y in prs)
    for k, name in (("m1", "Choose"), ("m1_inc_first", "ChooseInc"), ("m2", "Order"), ("m2_same", "OrderSame"), ("m2_tied", "OrderTied"),
                    ("invert", "Invert")):
        M[f"rb{m}{name}"] = c[k]
M["rbChooseTasks"] = sum(1 for t in rank1 if {V.get((norm(t), s)) for s in PS} & {"inc"} and {V.get((norm(t), s)) for s in PS} & {"eq", "diff"})
M["rbOrderTasks"] = rq3.split
M["rbStaticTiedMin"] = min(M[f"rb{MAC[b]}OrderTied"] for b in ("CSA", "IKOS", "CodeQL", "CSA-H", "IKOS-H", "CodeQL-H"))
M["rbSpOrderSep"] = M["rbSpOrder"] - M["rbSpOrderTied"]
why = collections.Counter()                                  # SPatch's reason for the patch it ranks lower, on its inversions
spr = {(norm(x["task"]), slot(x["candidate"])): x["reason"] for x in rq2.lab}
for b, t, x, y, kind in inv:
    if b == "SPatch":
        r = spr[(norm(t), x)]
        why["loop" if "blacklisted (loop/pointer)" in r else "path" if "path conditions differ" in r else "compile" if "does not compile" in r else "other"] += 1
M.update(rbSpInvLoop=why["loop"], rbSpInvPath=why["path"], rbSpInvCompile=why["compile"])
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
