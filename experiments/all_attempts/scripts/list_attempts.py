#!/usr/bin/env python3
"""Writes attempts.csv from the attempt directories next to this script's parent (all_attempts/<task>/attempt<k>/).

Per attempt, read from its own records:
  start, end            the runner's progress.txt (the task's start line, and its TASK_DONE line or last time stamp)
  contract_admitted     yes when one of logs/derive*.log has "contract admitted", else no
  agent_cost_usd        agent_calls.csv, each session counted once (see call_costs); empty where no record gives a cost
  agent_rounds, agent_calls
                        the runner's PROVENANCE line; where it records none, the budget line of logs/derive.log, then the
                        runner's AGENT_CALLS line for the calls; for the reported attempt with an admitted contract, the
                        provenance of its synthesis record (the last logs/synthesis_<k>.json, else the patched run's manifest.json)
  synthesis_seconds     the budget line of logs/derive.log; where it has none, the patched run's manifest.json
                        (synthesis.seconds), else the sum of "seconds" over logs/synthesis_<k>.json; empty where no record
                        gives a time (a recorded 0 counts as none)
  reported              yes for the attempt whose results the paper reports (reported.txt)
usage: list_attempts.py [all_attempts directory]"""
import csv, glob, json, os, re, sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TS = re.compile(r"(\d{4}-\d\d-\d\dT[0-9:]+)")
REPORTED = {}
for l in open(os.path.join(ROOT, "reported.txt")):
    if l.strip() and not l.startswith("#"):
        t, a = l.split()
        REPORTED[t] = a


def call_costs():
    """(task, attempt, stage) -> cost. The agent CLI reports a session's running total with every call, and the tool's
    records sum these totals, which counts the earlier calls of a session again. agent_calls.csv holds the session's
    total before and after each call, so a call costs the difference."""
    out = {}
    for r in csv.DictReader(open(os.path.join(ROOT, "agent_calls.csv"))):
        k = (r["task"], int(r["attempt"]), r["stage"])
        out[k] = out.get(k, 0.0) + float(r["session_total_after_usd"]) - float(r["session_total_before_usd"])
    return out


CALL_COSTS = call_costs()


def budget(d):
    p = os.path.join(d, "logs", "derive.log")
    if not os.path.exists(p):
        return None, None, None, None
    lines = [l for l in open(p, errors="replace") if l.startswith("  budget:")]
    if not lines:
        return None, None, None, None
    l = lines[-1]
    r = re.search(r"budget: (\d+) of \d+ round", l)
    s = re.search(r"round\(s\), ([0-9.]+)s", l)
    k = re.search(r"agent: (\d+) call", l)
    c = re.search(r"\$([0-9.]+)\s*$", l)
    return (int(r.group(1)) if r else None, int(k.group(1)) if k else None,
            float(c.group(1)) if c else None, float(s.group(1)) if s else None)


def row(task, att, d):
    prog = [l.rstrip("\n") for l in open(os.path.join(d, "progress.txt"), errors="replace")]
    start = next((TS.search(l).group(1) for l in prog if l.startswith("== ") and TS.search(l)), "")
    done = [TS.search(l).group(1) for l in prog if l.startswith("TASK_DONE") and TS.search(l)]
    stamps = [TS.search(l).group(1) for l in prog if TS.search(l)]
    end = done[-1] if done else (stamps[-1] if stamps else "")
    admitted = any("contract admitted" in l for dl in glob.glob(os.path.join(d, "logs", "derive*.log")) for l in open(dl, errors="replace"))
    agent_calls = [int(l.split()[2]) for l in prog if l.startswith("AGENT_CALLS") and len(l.split()) > 2 and l.split()[2].isdigit()]
    rounds = calls = cost = None
    for l in prog:
        if l.startswith("PROVENANCE"):
            m = re.search(r"rounds=(\d+) calls=(\w+) cost=([\w.]+)", l)
            if m:
                rounds = int(m.group(1))
                calls = None if m.group(2) == "None" else int(m.group(2))
                cost = None if m.group(3) == "None" else float(m.group(3))
    b_rounds, b_calls, b_cost, secs = budget(d)
    reported = REPORTED.get(task) == att
    syn = sorted(glob.glob(os.path.join(d, "logs", "synthesis_*.json")), key=lambda p: int(re.search(r"_(\d+)\.json$", p).group(1)))
    pv = {}
    if reported and admitted:
        if syn:
            pv = json.load(open(syn[-1])).get("provenance") or {}
        else:
            for m in glob.glob(os.path.join(d, "tool_patched", "runs", "*", "manifest.json")):
                pv = (json.load(open(m)).get("synthesis") or {}).get("provenance") or {}
        if pv.get("agent_rounds") is not None:
            rounds, calls, cost = pv["agent_rounds"], pv.get("agent_calls"), pv.get("cost_usd")
    if secs is None:
        for m in glob.glob(os.path.join(d, "tool_patched", "runs", "*", "manifest.json")):
            v = (json.load(open(m)).get("synthesis") or {}).get("seconds")
            if v:
                secs = float(v)
    if secs is None and syn:
        v = sum(float(json.load(open(p_)).get("seconds") or 0) for p_ in syn)
        if v:
            secs = v
    if cost is None:
        cost = b_cost
    if cost:
        cost = CALL_COSTS[(task, int(att[len("attempt"):]), "contract")]
    if calls is None:
        calls = b_calls if b_calls is not None else (agent_calls[-1] if agent_calls else None)
    if rounds is None:
        rounds = b_rounds
    return {"task": task, "attempt": int(att[len("attempt"):]), "start": start, "end": end,
            "contract_admitted": "yes" if admitted else "no",
            "agent_rounds": "" if rounds is None else rounds, "agent_calls": "" if calls is None else calls,
            "agent_cost_usd": "" if cost is None else f"{cost:.4f}", "synthesis_seconds": "" if secs is None else f"{secs:.1f}",
            "reported": "yes" if reported else "no"}


rows = []
for task in sorted(os.listdir(ROOT)):
    td = os.path.join(ROOT, task)
    if not os.path.isdir(td) or task == "scripts":
        continue
    for att in sorted(os.listdir(td), key=lambda a: int(a[len("attempt"):])):
        rows.append(row(task, att, os.path.join(td, att)))
with open(os.path.join(ROOT, "attempts.csv"), "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
print(len(rows), "attempts of", len({r["task"] for r in rows}), "tasks")
