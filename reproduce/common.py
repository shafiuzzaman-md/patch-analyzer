"""Outcome of every reported patch, read from the run records in ../artifacts.

A run record's manifest.json holds the tool's verdict and coverage label; patch_impact_analysis/report.txt holds the
counts of the five sets. Two rules of the paper are applied on top of the tool's label:
  coverage: a run labelled exhaustive is partial if its counting left a path uncounted, holds an estimate, or it
            excluded inputs;
  verdict:  a run that counts introduced inputs is an Incomplete fix (R includes the introduced inputs).
A vulnerability without an admitted contract has no run record; its patches are inconclusive."""
import gzip, json, os, re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ART = os.path.join(ROOT, "artifacts")
EQ, DIFF, INC = ("Complete fix and functionally equivalent", "Complete fix but functionality differs", "Incomplete fix")
SLOTS = ("developer", "claude", "gemini", "gpt", "noop")
PATCHES = SLOTS[:4]
LLM = ("claude", "gemini", "gpt")
EXCLUDED = ("environment_incomplete", "candidate_off_object", "capacity_set_aside", "stub_inconsistent")


def slot(candidate):
    if candidate == "patched":
        return "developer"
    if candidate == "noop":
        return "noop"
    return next(k for k in LLM if candidate.startswith(k))


def read_text(path):
    for p in (path, path + ".gz"):
        if os.path.exists(p):
            return (gzip.open(p, "rt", errors="replace") if p.endswith(".gz") else open(p, errors="replace")).read()
    return None


def tasks():
    return sorted(d for d in os.listdir(ART) if os.path.isdir(os.path.join(ART, d)))


def runs(task):
    """{slot: run directory} of the reported runs of a task, the patches first, in the order of SLOTS."""
    d = os.path.join(ART, task)
    found = {slot(re.match(rf"{re.escape(task)}_(.+)_N\d+$", r).group(1)): os.path.join(d, r)
             for r in sorted(os.listdir(d)) if re.match(rf"{re.escape(task)}_.+_N\d+$", r)}
    return {s: found[s] for s in list(SLOTS) + sorted(set(found) - set(SLOTS)) if s in found}


def cells(run):
    """The five counts and the bookkeeping counts of a run (the 'cells' line of its impact report), or {}."""
    t = read_text(os.path.join(run, "patch_impact_analysis", "report.txt")) or ""
    m = re.search(r"^cells (.*)$", t, re.M)
    if not m:
        return {}
    st = re.search(r"^=== impact output: (\w+)", t, re.M)
    out = {"status": st.group(1) if st else ""}            # exact, or partial where some count is a bound
    for k, v in re.findall(r"(\w+)=(\S+)", m.group(1)):
        try:
            out[k] = int(v)
        except ValueError:
            out[k] = v
    return out


def outcome(run):
    """dict(verdict or None, coverage, concrete inputs or None, signal, counts, manifest) of one run record."""
    m = json.loads(read_text(os.path.join(run, "manifest.json")))
    res = m.get("result") or {}
    v = next((k for k in (EQ, DIFF, INC) if (res.get("verdict") or "").startswith(k)), None)
    comp = res.get("completeness") or ""
    c = cells(run)
    o = {"verdict": v, "label": v, "signal": None if v else res.get("status"), "counts": c, "manifest": m,
         "concrete": int(comp.split("_")[1]) if comp.startswith("BOUNDED_") else None, "relabelled": False}
    if not v:
        o["coverage"] = None
        return o
    cov = "exhaustive" if comp == "EXHAUSTIVE" else "partial"
    # coverage rule: uncounted paths, an estimated count or excluded inputs make a result partial
    if cov == "exhaustive" and (c.get("uncounted", 0) > 0 or c.get("status") == "estimated" or any(c.get(k, 0) > 0 for k in EXCLUDED)):
        cov, o["relabelled"] = "partial", True
    o["coverage"] = cov
    # verdict rule: introduced inputs violate M in f_p, so the patch is an Incomplete fix
    if v != INC and c.get("introduced", 0) > 0:
        o["verdict"] = INC
    return o


def table():
    """{(task, slot): outcome}; a task without a run record (no admitted contract) gives inconclusive outcomes."""
    T = {}
    for t in tasks():
        rs = runs(t)
        for s in SLOTS:
            T[(t, s)] = outcome(rs[s]) if s in rs else {"verdict": None, "label": None, "coverage": None, "concrete": None,
                                                         "signal": "NO_CONTRACT", "counts": {}, "manifest": None, "relabelled": False}
    return T
