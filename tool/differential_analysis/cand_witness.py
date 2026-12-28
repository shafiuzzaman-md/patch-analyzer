#!/usr/bin/env python3
"""cand_witness.py -- a candidate fault only the engine's pointer check saw is decided on its witness.

The product run ends a path where the candidate's access leaves the target object. Where M's own check saw it,
run.vulnerable_on_witness replays the vulnerable version on the path's witness and reads viol_w. Where
only the engine's pointer check saw it, the path stayed undecided. Here the candidate itself is replayed alone on that witness, natively under phase 1's guard page and
bound, the build crash_witness uses. Where it fails M there, the path is the candidate's violation, and the
vulnerable version's replay on the same witness splits it, remaining or introduced. A fault at another object,
no fault, an input outside the domain or a replay that did not run leave the path undecided and say why.

Where the candidate's replay ran on the witness and M held, no bound and no fault at the target object, the
engine's pointer error was on another object, outside M. Such a path is a fault off the
target object: set aside from the classes and counted in its own cell outside V and R, as environment_incomplete
paths are (count.OFF). VP_CAND_WITNESS_CLEAN=undecided leaves it undecided."""
import dataclasses, json, os, re
from collections import Counter

import contract as contract_mod
import engine

# as many witnesses as the vulnerable side replays (run.VUL_WITNESS_MAX), unless set apart
CAND_WITNESS_MAX = int(os.environ.get("VP_CAND_WITNESS_MAX", os.environ.get("VP_VUL_WITNESS_MAX", "256")))
DECIDED = {}   # ktest: how this module decided the path, for the per-path record
# a clean native run of the candidate on the witness: "off_object" sets the path aside, "undecided" keeps it
CLEAN = os.environ.get("VP_CAND_WITNESS_CLEAN", "off_object")
OFF_OBJECT = []   # the ktests set aside as faults off the target object, for the handoff (count.OFF)


def candidate_replay(target, candidate_c, N, work, harness_c, inputs, extra_sources=()):
    """The candidate, built as crash_witness builds it, run once on each input of N bytes: {input: {"ran",
    "violates", "declared", "faulted", "excluded", "at_object"}}. M fails where the declared bound fires or the
    run faults at the target object (contract.fault_class)."""
    inputs = sorted({bytes(w) for w in inputs if w is not None and len(w) >= N})
    if not inputs:
        return {}
    binary, _ = contract_mod._build_replay_sink(target, harness_c, N, work, extra_sources, module=candidate_c)
    out = {}
    for w, rec in zip(inputs, contract_mod._replay_lines_full(binary, [w.hex() for w in inputs], work)):
        if not rec:
            out[w] = {"ran": False}
            continue
        declared, faulted, excluded, _na, _off, at_obj = rec[:6]
        out[w] = {"ran": True, "declared": bool(declared), "faulted": bool(faulted), "excluded": excluded > 0,
                  "at_object": bool(at_obj), "violates": bool(declared) or (bool(faulted) and bool(at_obj))}
    return out


def reason(r):
    """Why the candidate's replay leaves a path undecided, None where it fails M on the witness."""
    if not r or not r.get("ran"):
        return "not run"
    if r.get("excluded"):
        return "outside the domain"
    if r.get("violates"):
        return None
    return "another object" if r.get("faulted") else "no report"


def witnesses(out, paths, idx, N, cap=None):
    """{path index: its witness input} for the first `cap` of idx whose ktest reads."""
    wit = {}
    for i in idx[:CAND_WITNESS_MAX if cap is None else cap]:
        try:
            wit[i] = bytes(engine.witness(out, paths[i].ktest, N))
        except (OSError, ValueError, KeyError):
            pass
    return wit


def decide(paths, wit, cand, vul):
    """The paths of wit with viol_w set where the candidate's replay fails M and the vulnerable version's ran:
    (paths, outcome), outcome[i] = (remaining | introduced | off_object | undecided, why, the candidate failed M).
    off_object: the replay ran and M held (no report, or a fault at another object), unless CLEAN is undecided."""
    new, outcome = list(paths), {}
    for i, w in wit.items():
        why = reason(cand.get(w))
        if why is None:
            r = vul.get(w) or {}
            if r.get("ran") and not r.get("excluded"):
                new[i] = dataclasses.replace(paths[i], viol_w=bool(r["violates"]))
                outcome[i] = ("remaining" if r["violates"] else "introduced", None, True)
            else:
                outcome[i] = ("undecided", "the vulnerable version's replay did not run", True)
        elif why in ("no report", "another object") and CLEAN != "undecided":
            outcome[i] = ("off_object", why, False)
        else:
            outcome[i] = ("undecided", why, False)
        DECIDED[paths[i].ktest] = outcome[i][0] + (f": {outcome[i][1]}" if outcome[i][1] else "")
    return new, outcome


def tally(outcome):
    """Counts over an outcome: fails_m, remaining, introduced, off_object, undecided."""
    return {"fails_m": sum(1 for o in outcome.values() if o[2]),
            "remaining": sum(1 for o in outcome.values() if o[0] == "remaining"),
            "introduced": sum(1 for o in outcome.values() if o[0] == "introduced"),
            "off_object": sum(1 for o in outcome.values() if o[0] == "off_object"),
            "undecided": sum(1 for o in outcome.values() if o[0] == "undecided")}


def set_aside(paths, outcome):
    """The paths without those outcome calls off_object; their ktests go to OFF_OBJECT for the handoff."""
    off = {i for i, o in outcome.items() if o[0] == "off_object"}
    OFF_OBJECT.extend(paths[i].ktest for i in sorted(off))
    return [p for i, p in enumerate(paths) if i not in off]


_FILE = re.compile(r"^File: (.*)$", re.M)
_LINE = re.compile(r"^Line: (\d+)$", re.M)


def fault_site(out, stem):
    """file:line of the engine's pointer error on the path, from its .ptr.err, "" without one."""
    try:
        text = open(os.path.join(out, stem + ".ptr.err"), errors="replace").read()
    except OSError:
        return ""
    f, l = _FILE.search(text), _LINE.search(text)
    return f"{os.path.basename(f.group(1).strip())}:{l.group(1)}" if f and l else ""


def report(out, paths, idx, wit, outcome):
    """The transcript lines, one per fault site among idx, with the tally of its replayed witnesses."""
    site = {i: fault_site(out, paths[i].ktest) or "an unrecorded site" for i in idx}
    lines = []
    for s, n in Counter(site.values()).most_common():
        mine = {i: outcome[i] for i in wit if site.get(i) == s}
        if not mine:
            lines.append(f"[2] the candidate's pointer error at {s} on {n} path(s): no witness replayed")
            continue
        t = tally(mine)
        if t["off_object"]:
            lines.append(f"[2] the candidate's pointer error at {s} on {t['off_object']} path(s) is off the target "
                         f"object: M holds natively on the witness; counted outside V and R")
        rest = {i: o for i, o in mine.items() if o[0] != "off_object"}
        if not rest:
            continue
        t = tally(rest)
        why = Counter(o[1] for o in rest.values() if o[1])
        lines.append(f"[2] the candidate's pointer error at {s} on {len(rest)} path(s): replayed natively under the "
                     f"guard page and bound, the candidate fails M on {t['fails_m']} (target object), remaining "
                     f"{t['remaining']}, introduced {t['introduced']}, undecided {t['undecided']}"
                     + (" (" + ", ".join(f"{k} {v}" for k, v in why.most_common()) + ")" if why else ""))
    if len(idx) > len(wit):
        lines.append(f"[2] {len(idx) - len(wit)} of the {len(idx)} such path(s) had no witness replayed (the cap of "
                     f"{CAND_WITNESS_MAX}, or an unreadable ktest): left undecided")
    return lines


def record(work, out, paths, wit, cand, vul, outcome):
    """cand_witness.json under work: per replayed path its site, input, both replays and the decision."""
    rec = {paths[i].ktest: {"site": fault_site(out, paths[i].ktest), "input": w.hex(), "candidate": cand.get(w),
                            "vulnerable": vul.get(w), "decided": outcome[i][0], "why": outcome[i][1]}
           for i, w in wit.items()}
    try:
        os.makedirs(work, exist_ok=True)
        with open(os.path.join(work, "cand_witness.json"), "w") as fh:
            json.dump({"tally": tally(outcome), "paths": rec}, fh, indent=1)
    except OSError:
        pass
