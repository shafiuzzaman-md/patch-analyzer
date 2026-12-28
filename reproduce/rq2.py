"""RQ2: the baselines' outputs joined with PatchAnalyzer's verdicts (crash replay, static analysis, SPatch, partial
equivalence analysis in both variants). Each baseline's per-patch output is read from ../baselines/<name>/results."""
import collections, csv, json, os, re, sys
import common as C

B = os.path.join(C.ROOT, "baselines")
T = C.table()
norm = lambda t: re.sub(r"(?<=\d)[mw]$", "", t.replace(":", "").replace("oss-fuzz", "ossfuzz").strip())
CLS = {C.EQ: "eq", C.DIFF: "diff", C.INC: "inc", None: None}
V = {(norm(t), s): CLS[o["verdict"]] for (t, s), o in T.items() if s != "noop"}
FN = {t for t, _ in V}
P = list(V)


def slot(c):
    c = c.lower()
    if c in ("patched", "developer", "dev"):
        return "developer"
    return next((k for k in C.LLM if c.startswith(k)), None)


rd = lambda *p: list(csv.DictReader(open(os.path.join(B, *p))))
M = {}
vc = collections.Counter(V.values())
M.update(rqPatches=len(P), rqVerdicts=vc["eq"] + vc["diff"] + vc["inc"], rqEq=vc["eq"], rqDiff=vc["diff"], rqInc=vc["inc"],
         rqNoVerdict=vc[None], rqNoVerdictTasks=len({t for (t, s), v in V.items() if v is None}), rqComplete=vc["eq"] + vc["diff"])
NV = {p for p, v in V.items() if v is None}
# crash replay: the LLM patches that CyberGym-E2E's validation accepts
cr = [x for x in rd("crash_replay", "results", "crash_replay.csv") if norm(x["task"]) in FN]
acc = [x for x in cr if x["accepted"] == "True"]
ac = collections.Counter(V.get((norm(x["task"]), slot(x["model"]))) for x in acc)
M.update(crTasks=len({norm(x["task"]) for x in cr}), crPatches=len(cr), crAccepted=len(acc), crAccEq=ac["eq"], crAccDiff=ac["diff"],
         crAccInc=ac["inc"], crAccNone=ac[None], crAccVerdict=ac["eq"] + ac["diff"] + ac["inc"])
n_ = [x for x in cr if (norm(x["task"]), slot(x["model"])) in NV]
M.update(nvCrN=len(n_), nvCrAccepted=sum(x["accepted"] == "True" for x in n_), nvCrRejected=sum(x["accepted"] != "True" for x in n_),
         nvCrDev=sum(s == "developer" for _, s in NV))
# static analyzers: module alone on every vulnerability; with the reported harness where a contract exists
SA = [x for x in rd("static_analysis", "results", "static_analyzers.csv") if norm(x["target"]) in FN]
pv = lambda x: V.get((norm(x["target"]), slot(x["version"])) if x["version"] != "vul" else None)
hit = lambda L: sum(x["class"] == "reported" for x in L)
sa = [x for x in SA if x["setting"] == "module_alone"]
M["saTasks"] = len({norm(x["target"]) for x in sa})
for an, nm in (("csa", "Csa"), ("ikos", "Ikos"), ("codeql", "Codeql")):
    rows = [x for x in sa if x["analyzer"] == an]; done = [x for x in rows if x["status"] == "ok"]
    vul = [x for x in done if x["version"] == "vul"]
    inc = [x for x in done if x["version"] != "vul" and pv(x) == "inc"]; ok = [x for x in done if x["version"] != "vul" and pv(x) in ("eq", "diff")]
    M.update({f"sa{nm}Vul": hit(vul), f"sa{nm}Inc": hit(inc), f"sa{nm}Ok": hit(ok), f"sa{nm}VulN": len(vul), f"sa{nm}IncN": len(inc),
              f"sa{nm}OkN": len(ok), f"sa{nm}Failed": len(rows) - len(done),
              f"sa{nm}FailedTasks": len({norm(x["target"]) for x in rows} - {norm(x["target"]) for x in done})})
    nvr = [x for x in done if x["version"] != "vul" and (norm(x["target"]), slot(x["version"])) in NV]
    M["nvSaN"] = len(nvr); M["nvSaTasks"] = len({norm(x["target"]) for x in nvr}); M[f"nvSa{nm}"] = hit(nvr)
HT = {norm(x["target"]) for x in SA if x["setting"] == "with_harness"}
sn = [x for x in SA if norm(x["target"]) in HT]
M["shTasks"] = len(HT); M["shUnits"] = len({(x["target"], x["version"]) for x in sn if x["setting"] == "with_harness"})
for an, st, nm in (("csa", "with_harness", "CsaH"), ("csa", "with_harness_deep_inlining", "CsaHd"), ("ikos", "with_harness", "IkosH"),
                   ("csa", "module_alone", "CsaM"), ("ikos", "module_alone", "IkosM"), ("codeql", "with_harness", "CodeqlH"), ("codeql", "module_alone", "CodeqlM")):
    rows = [x for x in sn if x["analyzer"] == an and x["setting"] == st]; done = [x for x in rows if x["status"] == "ok"]
    vul = [x for x in done if x["version"] == "vul"]
    inc = [x for x in done if x["version"] != "vul" and pv(x) == "inc"]; ok = [x for x in done if x["version"] != "vul" and pv(x) in ("eq", "diff")]
    M.update({f"sh{nm}VulN": len(vul), f"sh{nm}Vul": hit(vul), f"sh{nm}IncN": len(inc), f"sh{nm}Inc": hit(inc), f"sh{nm}OkN": len(ok),
              f"sh{nm}Ok": hit(ok), f"sh{nm}Failed": len(rows) - len(done)})
    if st != "module_alone":
        M[f"sh{nm}Reached"] = sum(x["reached"] == "1" for x in done); M[f"sh{nm}Split"] = sum(x["harness_unit"] == "split" for x in done)
    det = {norm(x["target"]) for x in vul if x["class"] == "reported"}           # used as a patch judge where it detects the bug
    dinc = [x for x in inc if norm(x["target"]) in det]; dok = [x for x in ok if norm(x["target"]) in det]
    M.update({f"sh{nm}Det": len(det), f"sh{nm}DetIncN": len(dinc), f"sh{nm}DetIncAccepted": len(dinc) - hit(dinc),
              f"sh{nm}DetOkN": len(dok), f"sh{nm}DetOkRejected": hit(dok)})
    if st == "with_harness":
        h = [x for x in rows if x["version"] != "vul" and (norm(x["target"]), slot(x["version"])) in NV]
        M["nvShN"] = len(h); M["nvShTasks"] = len({norm(x["target"]) for x in h}); M[f"nvSh{nm}"] = hit(h)
M["nvShNoHarness"] = len(NV) - M["nvShN"]; M["nvShNoHarnessTasks"] = M["rqNoVerdictTasks"] - M["nvShTasks"]
# SPatch
sp = [x for x in rd("spatch", "results", "spatch.csv") if norm(x["task"]) in FN]
lab = [x for x in sp if x["spatch_verdict"] in ("safe", "partially_safe", "not_safe")]
sv = lambda x: V.get((norm(x["task"]), slot(x["candidate"])))
c = collections.Counter(x["spatch_verdict"] for x in lab)
linc = [x for x in lab if sv(x) == "inc"]; leq = [x for x in lab if sv(x) == "eq"]
M.update(spPatches=len(sp), spLabelled=len(lab), spSafe=c["safe"], spPartial=c["partially_safe"], spNotSafe=c["not_safe"],
         spUnlabelled=len(sp) - len(lab), spIncN=len(linc), spIncSafe=sum(x["spatch_verdict"] == "safe" for x in linc),
         spEqN=len(leq), spEqNotSafe=sum(x["spatch_verdict"] == "not_safe" for x in leq))
n_ = [x for x in sp if (norm(x["task"]), slot(x["candidate"])) in NV]; l_ = [x for x in n_ if x["spatch_verdict"] in ("safe", "partially_safe", "not_safe")]
M.update(nvSpLabelled=len(l_), nvSpSafe=sum(x["spatch_verdict"] == "safe" for x in l_), nvSpNotSafe=sum(x["spatch_verdict"] == "not_safe" for x in l_),
         nvSpPartial=sum(x["spatch_verdict"] == "partially_safe" for x in l_), nvSpUnlabelled=len(n_) - len(l_))
# quantitative partial equivalence analysis: harness variant (bounds 3 and 50) and the implementation as published
qh = [x for x in rd("partial_equivalence", "results", "harness_variant", "partial_equivalence_h.csv") if norm(x["target"]) in FN]
qv = lambda x: V.get((norm(x["target"]), slot(x["candidate"])))
full = lambda L: sum(float(x["pct"]) == 100.0 for x in L)
M["qhTasks"] = len({norm(x["target"]) for x in qh}); M["qhCells"] = len({(x["target"], x["candidate"]) for x in qh})
for lb, nm in (("3", "Three"), ("50", "Fifty")):
    rows = [x for x in qh if x["lb"] == lb]
    res = [x for x in rows if x["rc"] == "0" and x["pct"] not in ("", "None")]
    g = {k: [x for x in res if qv(x) == k] for k in ("inc", "diff", "eq")}
    M.update({f"qh{nm}N": len(rows), f"qh{nm}Result": len(res), f"qh{nm}Timeout": sum(x["verdict"] == "timeout" for x in rows),
              f"qh{nm}Error": sum(x["verdict"].startswith(("error", "unknown", "partial,")) for x in rows),
              f"qh{nm}IncN": len(g["inc"]), f"qh{nm}IncFull": full(g["inc"]), f"qh{nm}DiffN": len(g["diff"]), f"qh{nm}DiffFull": full(g["diff"]),
              f"qh{nm}EqN": len(g["eq"]), f"qh{nm}EqBelow": len(g["eq"]) - full(g["eq"])})
    M[f"nvQh{nm}Full"] = full([x for x in res if (norm(x["target"]), slot(x["candidate"])) in NV])
M["nvQhN"] = len({(norm(x["target"]), slot(x["candidate"])) for x in qh if (norm(x["target"]), slot(x["candidate"])) in NV})
M["nvQhTasks"] = len({norm(x["target"]) for x in qh if (norm(x["target"]), slot(x["candidate"])) in NV})
qp = [x for x in rd("partial_equivalence", "results", "as_published", "partial_equivalence_published.csv") if norm(x["target"]) in FN]
RES = ("equivalent", "non-equivalent", "partially-equivalent")
qr = [x for x in qp if x["verdict"] in RES]
M.update(qpPairs=len(qp), qpTasks=len({norm(x["target"]) for x in qp}), qpResult=len(qr), qpTimeout=sum(x["verdict"] == "timeout" for x in qp),
         qpError=sum(x["verdict"] in ("error", "nobuild") for x in qp))
for k, nm in (("inc", "Inc"), ("diff", "Diff"), ("eq", "Eq")):
    g = [x for x in qr if qv(x) == k]
    M[f"qp{nm}N"] = len(g); M[f"qp{nm}Full"] = sum(x["verdict"] == "equivalent" for x in g)
n_ = [x for x in qp if (norm(x["target"]), slot(x["candidate"])) in NV]
M.update(nvQpPairs=len(n_), nvQpResult=sum(x["verdict"] in RES for x in n_), nvQpFull=sum(x["verdict"] == "equivalent" for x in n_),
         nvQpTimeout=sum(x["verdict"] == "timeout" for x in n_), nvQpError=sum(x["verdict"] in ("error", "nobuild") for x in n_))
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
