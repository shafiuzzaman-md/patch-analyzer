"""RQ3, Table of agent edits: the kind of each agent round's edit, read from the harness the agent submitted in that
round against the previous one (experiments/ablation_agent_rounds), and which failed check it answers (the round
history in the manifest of the contract's run records). The two hand-checked counts of the paper are not computed."""
import collections, difflib, json, os, re, sys
import common as C

R = os.path.join(C.ROOT, "experiments", "ablation_agent_rounds", "results")
KINDS = ["domain widening", "cited bound", "call summary or stub", "callee runs as code", "replay restored",
         "closure or build repair", "state addition", "concretization", "comment only", "other code edit", "no change"]
TOOL = {"widen": "domain widening", "state bound": "cited bound", "stub": "call summary or stub", "replay drop": "callee runs as code",
        "closure": "closure or build repair", "addition": "state addition", "concretize": "concretization"}
PLAN = re.compile(r"\b(VP_[A-Z_]+_PLAN)\b")


def plans(text):
    """Number of entries of each VP_*_PLAN comment block of a harness."""
    out, cur = {}, None
    for line in text.split("\n")[:4000]:
        m = PLAN.search(line)
        if m and line.strip(" */").startswith(m.group(1)):
            cur = m.group(1); out.setdefault(cur, 0); continue
        if cur:
            s = line.strip(" */\t")
            if not s or PLAN.search(line):
                if "*/" in line:
                    cur = None
                continue
            if ":" in s or "=" in s:
                out[cur] += 1
            if "*/" in line:
                cur = None
    return out


def names(text):
    m = re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', text)
    return m.group(1).split(",") if m and m.group(1) else ([] if m else None)


def feats(prev, cur):
    add, rem = [], []
    for l in difflib.unified_diff(prev.split("\n"), cur.split("\n"), lineterm="", n=0):
        if l.startswith("+") and not l.startswith("+++"):
            add.append(l[1:])
        elif l.startswith("-") and not l.startswith("---"):
            rem.append(l[1:])
    c = lambda lines, pat: sum(1 for l in lines if re.search(pat, l))
    return {"added": len(add), "removed": len(rem), "assume_add": c(add, r"\bklee_assume\s*\("), "assume_rem": c(rem, r"\bklee_assume\s*\("),
            "vprr_def_add": c(add, r"^\s*[A-Za-z_].*\bvprr__\w+\s*\("), "include_add": c(add, r"^\s*#\s*include"),
            "define_add": c(add, r"^\s*#\s*(define|undef)"),
            "code": any(l.strip() and not l.strip().startswith(("*", "//")) for l in add)}


def pairs_of(edits):
    out = set()
    for e in edits or []:
        at = e.get("at")
        for a in (at if isinstance(at, list) else [at]):
            out.add((e.get("kind"), json.dumps(a, sort_keys=True) if not isinstance(a, str) else a))
    return out


def kinds_of(prev, cur):
    """The kinds of one round's edit, against the previous round's harness."""
    k = set()
    for kind, _ in pairs_of(cur["edits"]) - pairs_of(prev["edits"]):
        k.add(TOOL.get(kind, "other code edit"))
    if any(kind == "replay drop" for kind, _ in pairs_of(prev["edits"]) - pairs_of(cur["edits"])):
        k.add("replay restored")
    pp, cp = prev["plans"] or {}, cur["plans"] or {}
    if cp.get("VP_RANGE_PLAN", 0) > pp.get("VP_RANGE_PLAN", 0):
        k.add("cited bound")
    if cp.get("VP_STUB_PLAN", 0) > pp.get("VP_STUB_PLAN", 0):
        k.add("call summary or stub")
    f = cur["feats"]
    if f["vprr_def_add"]:
        k.add("call summary or stub")
    if f["include_add"] or (f["define_add"] and "call summary or stub" not in k):
        k.add("closure or build repair")              # a #define beside a new summary belongs to the summary
    if f["assume_add"] > f["assume_rem"] and "call summary or stub" not in k:
        k.add("cited bound")
    pn, cn = prev["names"], cur["names"]
    if pn is not None and cn is not None:
        p_, c_ = {x for x in pn if x}, {x for x in cn if x}
        if p_ - c_:
            k.add("callee runs as code")
        if c_ - p_:
            k.add("replay restored")
    if not k:
        k.add("no change" if not (f["added"] or f["removed"]) else "other code edit" if f["code"] else "comment only")
    return sorted(k, key=KINDS.index)


def fail_key(h):
    """The failed check of a round: its signal, with the static check's name for a harness-check refusal."""
    if h is None or h.get("signal") is None:
        return None
    s = h["signal"]
    if s == "HARNESS_CHECK_FAILED":
        m = re.match(r"\s*(C[1-4]|DOMAIN|LAYOUT|STUB PLAN|BUILD)\b", str(h.get("detail") or ""))
        return "HARNESS_CHECK_FAILED " + (m.group(1) if m else "other")
    return s


rows = []
for t in sorted(os.listdir(R)):
    E = os.path.join(R, t, next(d for d in os.listdir(os.path.join(R, t)) if d.startswith("synth_")), "agent_edit")
    sy = json.loads(C.read_text(os.path.join(next(iter(C.runs(t).values())), "manifest.json")))["synthesis"]
    hist = {h["round"]: h for h in sy.get("history") or []}
    admitted = bool(sy.get("contract"))
    draft = open(os.path.join(E, "harness_draft.c"), errors="replace").read()
    prev = {"edits": [], "plans": plans(draft), "names": names(draft)}
    prevtext, pk = draft, "draft"
    rds = sorted(int(m.group(1)) for d in os.listdir(E) for m in [re.match(r"round(\d+)$", d)] if m)
    for k in rds:
        p = os.path.join(E, f"round{k}")
        if not os.path.exists(os.path.join(p, "harness.c")):
            continue
        text = open(os.path.join(p, "harness.c"), errors="replace").read()
        ej = os.path.join(p, "edits.json")
        try:
            edits = json.load(open(ej))
        except Exception:
            edits = None
        cur = {"edits": edits, "plans": plans(text), "names": names(text), "feats": feats(prevtext, text)}
        ok = fail_key(hist.get(k))
        rows.append({"task": t, "round": k, "kinds": kinds_of(prev, cur), "answers": pk,
                     "repaired": "" if pk == "draft" else ("yes" if ok != pk else "no"), "last": k == rds[-1],
                     "admitted_round": rds[-1] if admitted else "", "is_draft": text == draft})
        prev, prevtext, pk = cur, text, ok or "none"
tasks = sorted({r["task"] for r in rows})
M = {"ekContracts": len(tasks), "ekRounds": len(rows)}
ans = [r for r in rows if r["repaired"] in ("yes", "no")]
M["ekAnswering"], M["ekRepaired"] = len(ans), sum(r["repaired"] == "yes" for r in ans)
byf = collections.defaultdict(lambda: [0, 0])
for r in ans:
    byf[r["answers"]][0] += 1; byf[r["answers"]][1] += r["repaired"] == "yes"
st = [v for k, v in byf.items() if k.startswith("HARNESS_CHECK_FAILED") or k == "CALL_PAST_RECORDING"]
M["ekStaticAnswered"], M["ekStaticRepaired"] = sum(v[0] for v in st), sum(v[1] for v in st)
M["ekCovAnswered"], M["ekCovRepaired"] = byf["COVERAGE_INCOMPLETE"]
per_task = collections.Counter(r["task"] for r in rows)
adm = collections.Counter(r["admitted_round"] for r in rows if r["last"])
M.update(ekAdmFirst=adm.get(1, 0), ekAdmSecond=adm.get(2, 0), ekAdmLast=adm.get(max(per_task.values()), 0),
         ekLastRoundWord={8: "eighth"}.get(max(per_task.values()), str(max(per_task.values()))))
name = {"domain widening": "Widen", "cited bound": "Bound", "call summary or stub": "Summary", "callee runs as code": "OwnCode",
        "replay restored": "Restore", "closure or build repair": "Build", "state addition": "State", "concretization": "Concretize",
        "comment only": "Comment", "other code edit": "Other", "no change": "None"}
for k, n in name.items():
    rr = [r for r in rows if k in r["kinds"]]; a = [r for r in rr if r["repaired"] in ("yes", "no")]
    M.update({f"ek{n}Contracts": len({r["task"] for r in rr}), f"ek{n}Rounds": len(rr), f"ek{n}Answering": len(a),
              f"ek{n}Repaired": sum(r["repaired"] == "yes" for r in a)})
# rounds per contract, and the contracts whose harness is the draft in every round
unchanged = [t for t in tasks if all(r["is_draft"] for r in rows if r["task"] == t)]
edited = [n for t, n in per_task.items() if t not in unchanged]
M.update(abContracts=len(tasks), abDraftOnly=len(unchanged), abAgent=len(edited), abRoundsMedian=f"{sorted(edited)[len(edited) // 2] if len(edited) % 2 else (sorted(edited)[len(edited) // 2 - 1] + sorted(edited)[len(edited) // 2]) / 2:g}",
         abRoundsMax=max(edited))
if __name__ == "__main__":
    json.dump(M, sys.stdout, indent=0)
