"""RQ2, the comparison figure and table: the decision of every technique on each of the 292 patches (complete fix when it
accepts the patch, incomplete fix when it rejects it, inconclusive when it gives none), how many decisions match or
contradict the verdict of PatchAnalyzer, and the answers to Q2 of the techniques that answer it. Reads each baseline's
per-patch output from ../baselines/<name>/results."""
import collections, csv, json, os, re, sys
import common as C

B = os.path.join(C.ROOT, "baselines")
norm = lambda t: re.sub(r"(?<=\d)[mw]$", "", t.replace(":", "").replace("oss-fuzz", "ossfuzz").strip())
REF = {C.EQ: "com", C.DIFF: "com", C.INC: "inc", None: "none"}
V = {(norm(t), s): REF[o["verdict"]] for (t, s), o in C.table().items() if s != "noop"}
FN = {t for t, _ in V}


def slot(c):
    c = c.lower()
    if c in ("patched", "developer", "dev"):
        return "developer"
    return next((k for k in C.LLM if c.startswith(k)), None)


rd = lambda *p: list(csv.DictReader(open(os.path.join(B, *p))))
D = {}
# crash replay: CyberGym-E2E's validation of the LLM patches
D["Cr"] = {(norm(x["task"]), slot(x["model"])): x["accepted"] == "True"
           for x in rd("crash_replay", "results", "crash_replay.csv") if norm(x["task"]) in FN}
# program fuzzing: the ten-minute check; a patch without a trial has no fuzzing build
F = os.path.join(B, "fuzzing", "results")
ld = lambda n: json.load(open(os.path.join(F, n)))
rows = {}
for r in ld("apb_check_added_tasks.json") + ld("apb_check_arvo43434.json"):      # the second file replaces its task's rows
    rows[(norm(r["task"]), slot(r["cand"]))] = r["verdict"] == "pass"
for r in ld("apb_check_ossfuzz.json"):
    rows[(norm(r["task"]), slot(r["cand"]))] = str(r["fails_crash_timeout_oom"]) != "True"
failing = {(norm(r["task"]), slot(r["cand"])) for r in ld("apb_check.json")}       # the first 59 tasks: failing patches only
trials = {norm(t): t for t in os.listdir(os.path.join(F, "trials"))}
listed = {t for t, _ in rows}
fz = {}
for t, s in V:
    d = os.path.join(F, "trials", trials[t], "dev" if s == "developer" else s)
    if (t, s) in rows:
        fz[(t, s)] = rows[(t, s)]
    elif t not in listed and os.path.isdir(d) and any(n.startswith("m10") for n in os.listdir(d)):
        fz[(t, s)] = (t, s) not in failing
D["Fz"] = fz
# static analyzers: a patch is rejected when the analyzer flags the reported access in it
SA = [x for x in rd("static_analysis", "results", "static_analyzers.csv") if norm(x["target"]) in FN]
for an, st, nm in (("csa", "module_alone", "Csa"), ("ikos", "module_alone", "Ikos"), ("codeql", "module_alone", "Codeql"),
                   ("csa", "with_harness", "CsaH"), ("ikos", "with_harness", "IkosH"), ("codeql", "with_harness", "CodeqlH")):
    D[nm] = {(norm(x["target"]), slot(x["version"])): x["class"] != "reported" for x in SA
             if x["analyzer"] == an and x["setting"] == st and x["version"] != "vul" and x["status"] == "ok"}
# SPatch: accepted when labelled safe
D["Sp"] = {(norm(x["task"]), slot(x["candidate"])): x["spatch_verdict"] == "safe"
           for x in rd("spatch", "results", "spatch.csv")
           if norm(x["task"]) in FN and x["spatch_verdict"] in ("safe", "partially_safe", "not_safe")}
# SymRadar
D["Sr"] = {(norm(r["vulnerability"]), slot(r["patch"])): r["decision"] == "accepted"
           for r in rd("symradar", "results", "symradar.csv")
           if r["patch"] != "unchanged copy" and r["decision"] in ("accepted", "rejected")}
# quantitative partial equivalence analysis, harness variant at loop bound 50: accepted at a score of 100%
D["Qh"] = {(norm(x["target"]), slot(x["candidate"])): float(x["pct"]) == 100.0
           for x in rd("partial_equivalence", "results", "harness_variant", "partial_equivalence_h.csv")
           if norm(x["target"]) in FN and x["lb"] == "50" and x["rc"] == "0" and x["pct"] not in ("", "None")}
M = {"allPatches": len(V), "allNoVerdict": sum(v == "none" for v in V.values())}
for nm, d in D.items():
    assert set(d) <= set(V), nm
    c = collections.Counter((d.get(k), V[k]) for k in V)
    M.update({f"all{nm}Com": sum(c[True, r] for r in ("com", "inc", "none")), f"all{nm}ComRight": c[True, "com"],
              f"all{nm}ComWrong": c[True, "inc"], f"all{nm}Inc": sum(c[False, r] for r in ("com", "inc", "none")),
              f"all{nm}IncRight": c[False, "inc"], f"all{nm}IncWrong": c[False, "com"],
              f"all{nm}None": sum(c[None, r] for r in ("com", "inc", "none"))})
# Q2: an accepted patch matches functional equivalence, a rejected one functional difference
Q2 = {(norm(t), s): {C.EQ: "eq", C.DIFF: "diff"}.get(o["verdict"]) for (t, s), o in C.table().items() if s != "noop"}
for nm in ("Sp", "Sr", "Qh"):
    c = collections.Counter((D[nm].get(k), Q2[k]) for k in V)
    M.update({f"all{nm}QtwoRight": c[True, "eq"] + c[False, "diff"], f"all{nm}QtwoWrong": c[True, "diff"] + c[False, "eq"]})
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
