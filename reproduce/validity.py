"""RQ1 validity: native replay of every witness, native enumeration, and the scope of the whole-program check.

Native replay (experiments/native_replay/results/all_witnesses): per verdict, the witnesses replayed and reproduced.
An Incomplete fix verdict with a kept replay binary of the candidate is replayed on it (wr/<task>_<patch>/run.out);
every other verdict on the native twin of the product (results.tsv; results_again.tsv for the reruns with the
candidate's recorded state filled in). Native enumeration (experiments/native_enumeration/results/violation_counts):
every input of a domain of one or two bytes, compared with the counts of the run records. Whole-program check
(experiments/whole_program_check/results/verdicts.csv): the class of each Incomplete fix verdict and its result at
vul_commit."""
import collections, csv, json, os, re, sys
import common as C

EXP = os.path.join(C.ROOT, "experiments")
AW = os.path.join(EXP, "native_replay", "results", "all_witnesses")


def _modes(text):
    out = {}
    for part in text.split("; "):
        m = re.match(r"(\w+): replayed (\d+) reproduce (\d+) classes (\{.*\})", part)
        if m:
            out[m.group(1)] = (int(m.group(2)), int(m.group(3)), eval(m.group(4)))
    return out


def _wr():
    out = {}
    d = os.path.join(AW, "wr")
    for x in sorted(os.listdir(d)):
        p = os.path.join(d, x, "run.out")
        js = [l for l in open(p) if l.startswith("WRJSON")] if os.path.exists(p) else []
        if js:
            t, s = x.rsplit("_", 1)
            out[(t, s)] = json.loads(js[0][7:])
    return out


def _viol(x):
    return bool(x) and x.get("ran") and x.get("violates") and not x.get("excluded")


def inc_vulnerable_side():
    """{(task, patch): number of replayed witnesses on which f violates M}, where the vulnerable binary was kept."""
    out = {}
    for k, w in _wr().items():
        vul = [r for r in w["rows"] if r.get("vul") and r["vul"].get("ran")]
        if vul:
            out[k] = sum(1 for r in vul if _viol(r["vul"]))
    return out


def replay():
    """{(kind, task, patch): (replayed, reproduced)} for the Incomplete fix and functionality differs verdicts."""
    res = collections.defaultdict(list)
    for l in open(os.path.join(AW, "results.tsv")):
        f = l.rstrip("\n").split("\t")
        rest = re.sub(r"^class_paths=\S+ on_record=\S+ \| ", "", f[8])
        res[(f[0], f[2], C.slot(f[3]))].append({"modes": _modes(rest)})
    again = collections.defaultdict(dict)
    for l in open(os.path.join(AW, "results_again.tsv")):
        f = l.rstrip("\n").split("\t")
        again[(f[0], f[2], C.slot(f[3]))][f[5]] = _modes(f[7])
    wr = _wr()
    T = C.table()
    out = {}
    for (t, s), o in T.items():
        if s == "noop" or o["verdict"] not in (C.INC, C.DIFF):
            continue
        kind = "inc" if o["verdict"] == C.INC else "diff"
        runs, ag, w = res.get((kind, t, s), []), again.get((kind, t, s), {}), wr.get((t, s))
        if kind == "inc" and w and any(r.get("cand") for r in w["rows"]):
            rep = [r for r in w["rows"] if r.get("cand") and r["cand"].get("ran")]
            out[(kind, t, s)] = (len(rep), sum(1 for r in rep if _viol(r["cand"])))
            continue
        clean = lambda r: not any(k.startswith("unmeasured") for m in r["modes"].values() for k in m[2])
        if "fill" in ag:                      # replay with the candidate's recorded state filled in
            m = ag["fill"]["base"]
        elif any("recorded" in r["modes"] and clean(r) for r in runs):
            m = [r for r in runs if "recorded" in r["modes"] and clean(r)][-1]["modes"]["recorded"]
        else:
            m = next(r for r in runs if "base" in r["modes"])["modes"]["base"]
        out[(kind, t, s)] = (m[0], m[1])
    return out


def enumeration():
    """Exhaustive native check of the removed, remaining and introduced counts on domains of at most two bytes."""
    D = os.path.join(EXP, "native_enumeration", "results", "violation_counts")
    D2 = os.path.join(EXP, "native_enumeration", "results", "violation_counts_direct")   # both binaries built directly
    T = C.table()
    rows = []

    def record(base, d):
        p = os.path.join(base, d, "run.out")
        js = [l for l in open(p) if l.startswith("ENJSON")] if os.path.exists(p) else []
        return json.loads(js[0][7:]) if js else None

    for d in sorted({x for b in (D, D2) for x in os.listdir(b) if "__" in x}):
        t, cand = d.split("__", 1)
        if cand == "noop" or (t, C.slot(cand)) not in T:
            continue
        o = T[(t, C.slot(cand))]
        e, e2 = record(D, d), record(D2, d)
        if e2 and isinstance(e2.get("vul"), dict) and "cells" in e2:
            if e and isinstance(e.get("vul"), dict) and "violating" in e["vul"] and e["vul"]["violating"] != e2["vul"]["violating"]:
                sys.exit(f"{d}: the two enumerations of the vulnerable version differ")
            if not (e and isinstance(e.get("cand"), dict) and "cells" in e):
                e = e2                     # the patched version was not enumerated before
        r = {"task": t}
        c = o["counts"]
        if not e or not isinstance(e.get("vul"), dict) or "error" in e["vul"]:
            r["vul"] = "not run"; rows.append(r); continue
        tot, inputs, v = c.get("total"), e["vul"]["inputs"], e["vul"]["violating"]
        if not o["verdict"] or c.get("removed") is None or not tot:
            r["vul"] = "no count"; rows.append(r); continue
        r["inputs"] = inputs
        if tot <= inputs:
            vok = c["removed"] + c["remaining"] == v
            r["vul"] = "agree" if vok else "differ"
            r["note"] = tot not in (inputs, inputs - e["vul"]["excluded"])
            if isinstance(e.get("cand"), dict) and "violating" in e["cand"] and "cells" in e:
                cl = e["cells"]
                cok = (c["removed"], c["remaining"], c["introduced"]) == (cl["removed"], cl["remaining"], cl["introduced"])
                r["cand"] = "agree" if cok else "differ"; r["both"] = vok and cok
                r["rem"], r["intro"] = cl["remaining"], cl["introduced"]
        else:
            r["vul"] = "share agrees" if (c["removed"] + c["remaining"]) * inputs == v * tot else "not comparable"
        rows.append(r)
    exact = [r for r in rows if r["vul"] in ("agree", "differ")]
    both = [r for r in exact if r.get("cand") in ("agree", "differ")]
    return {"enTasks": len({r["task"] for r in rows}), "enCells": len(rows), "enNoCount": sum(r["vul"] == "no count" for r in rows),
            "enExact": len(exact), "enExactVulAgree": sum(r["vul"] == "agree" for r in exact),
            "enBoth": len(both), "enBothAgree": sum(bool(r.get("both")) for r in both),
            "enBothPatch": len(both), "enBothPatchAgree": sum(bool(r.get("both")) for r in both),
            "enShare": sum(r["vul"] == "share agrees" for r in rows), "enNotComparable": sum(r["vul"] == "not comparable" for r in rows),
            "enDisagree": sum(r["vul"] == "differ" or r.get("cand") == "differ" for r in rows),
            "enExactTasks": len({r["task"] for r in exact}), "enInputs": sum(r["inputs"] for r in exact),
            "enRemainingCells": sum(1 for r in both if r.get("rem", 0) > 0), "enIntroducedCells": sum(1 for r in both if r.get("intro", 0) > 0),
            "enDomainDiffers": sum(1 for r in exact if r.get("note"))}


def main():
    M = {}
    rp = replay()
    inc = {k: v for k, v in rp.items() if k[0] == "inc"}; dif = {k: v for k, v in rp.items() if k[0] == "diff"}
    M["evIncReproduced"] = sum(1 for v in inc.values() if v[1] > 0)
    M["evDiffCells"] = len(dif); M["evDiffConfirmed"] = sum(1 for v in dif.values() if v[1] > 0)
    M["evIncWitReplayed"] = sum(v[0] for v in inc.values()); M["evIncWitReproduced"] = sum(v[1] for v in inc.values())
    M["evDiffWitReplayed"] = sum(v[0] for v in dif.values()); M["evDiffWitReproduced"] = sum(v[1] for v in dif.values())
    M["evWitNotReproduced"] = M["evIncWitReplayed"] - M["evIncWitReproduced"] + M["evDiffWitReplayed"] - M["evDiffWitReproduced"]
    M.update(whole_program())
    M.update(enumeration())
    return M


def whole_program():
    """The Incomplete fix verdicts the whole-program check covers, and the class it gives each (results/verdicts.csv)."""
    T = C.table()
    inc = {(t, s) for (t, s), o in T.items() if s != "noop" and o["verdict"] == C.INC}
    rows = list(csv.DictReader(open(os.path.join(EXP, "whole_program_check", "results", "verdicts.csv"))))
    if {(r["task"], r["patch"]) for r in rows} != inc or len(rows) != len(inc):
        sys.exit("verdicts.csv does not list the Incomplete fix verdicts of the run records")
    cls = collections.Counter(r["class"] for r in rows)
    ok = [r for r in rows if r["class"].startswith("confirmed_")]
    fix = collections.Counter(r["fix_commit"] for r in ok)
    return {"wpVerdicts": len(inc), "wpVulns": len({t for t, _ in inc}),
            "wpConfirmed": len(ok), "wpRewritten": cls["confirmed_rewritten_poc"],
            "wpNotReach": cls["not_reachable"], "wpNoApply": cls["patch_not_applied"],
            "wpFixRun": fix["fails"] + fix["no_failure"], "wpFixHolds": fix["fails"],
            "wpFixClean": fix["no_failure"], "wpFixNotRun": fix["not_run"]}


if __name__ == "__main__":
    json.dump(main(), sys.stdout, indent=0)
