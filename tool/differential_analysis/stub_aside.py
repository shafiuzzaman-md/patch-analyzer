"""stub_aside.py -- a violation the candidate has only under a stub is set aside.

Under VP_STUB_VALIDATION=enforce, each witness on which the candidate fails M is replayed with every stubbed
callee's own code in place of the stub (stub_validation.check). A path whose witness is inconsistent, M no longer
failing once the callee's own code runs, is not a violation of the candidate: it leaves the classes and is counted
in its own cell, in neither V nor R (count.STUB). A path whose witness is consistent, unchecked or not reproduced
stays as classified."""
import stub_validation as SV

ASIDE = []         # the ktests set aside on this run
BY = {}            # ktest -> the callees whose own code ends its violation
VIOL_V = [False]   # whether the vulnerable version failed M on a path set aside


def reset():
    del ASIDE[:]
    BY.clear()
    VIOL_V[0] = False


def set_aside(paths, line_of, check):
    """(paths without those set aside, the validation record). `line_of(stem)` is the replay line of a path's
    witness, None where it does not read; `check(lines, detail)` is stub_validation.check bound to the candidate
    and its harness, filling detail[line] = (outcome, callees)."""
    reset()
    line = {}
    for p in paths:
        if p.ktest and p.viol_p:
            ln = line_of(p.ktest)
            if ln:
                line[p.ktest] = ln
    if not line:
        return list(paths), None
    detail = {}
    rec = check(list(dict.fromkeys(line.values())), detail)
    kept = []
    for p in paths:
        out = detail.get(line.get(p.ktest)) if p.ktest in line else None
        if out and out[0] == SV.INCONSISTENT:
            ASIDE.append(p.ktest)
            BY[p.ktest] = sorted(out[1])
            VIOL_V[0] = VIOL_V[0] or bool(p.viol_v)
        else:
            kept.append(p)
    return kept, rec


def report():
    """The transcript lines, none where no path was set aside."""
    if not ASIDE:
        return []
    names = sorted({c for cs in BY.values() for c in cs})
    return [f"[2] stub validation: on {len(ASIDE)} path(s) the candidate fails M only under the stub of "
            f"{', '.join(names)} (M holds on the witness with the callee's own code): set aside in neither V nor R"]
