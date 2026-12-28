"""The paths on which the undo log overflowed, after the symbolic run (engine.capacity_read read each).

The overflow is the engine's capacity (VP_LOG_CAP), not the harness's doing. What it voids on a path is the
restore after the candidate's window and the effects comparison; the candidate's own violation and, where the
candidate's window closed with the log intact, the vulnerable version's violation stay measured. Where the
candidate's window overflowed and the record says the vulnerable version failed M on a path that ran a changed
block, that violation is confirmed by the vulnerable version's native replay alone on the path's witness
(contract.vulnerable_replay); confirmed, the path is a removed crash, else it is set aside. A path
set aside is in neither V nor R and is counted into its own cell (count.CAP), as off-object faults are."""
import classify as C


def confirm(paths, notes, replay, witness):
    """The paths after the overflowing ones that need it are replayed: `replay(inputs)` is contract.vulnerable_replay
    bound to the vulnerable program and the harness, `witness(stem)` the path's N input bytes. Confirmed paths join
    `paths` as removed crashes; the rest are set aside. Returns the new path list."""
    cap = notes.get("capacity") or {}
    todo = cap.get("confirm") or []
    if not todo:
        return paths
    wit = {}
    for item in todo:
        try:
            wit[item["ktest"]] = bytes(witness(item["ktest"]))
        except (OSError, ValueError, KeyError):
            pass
    got = {}
    if wit:
        try:
            got = replay(list(wit.values()))
        except Exception as e:                 # an unbuildable replay leaves the paths set aside
            print(f"[2] the vulnerable version was not replayed on the overflowing paths: "
                  f"{type(e).__name__}: {str(e)[:160]}")
            got = {}
    new = list(paths)
    cap["confirmed"], cap["unconfirmed"] = [], []
    for item in todo:
        r = got.get(wit.get(item["ktest"])) or {}
        if r.get("ran") and not r.get("excluded") and r.get("violates"):
            new.append(C.Path(hit=True, viol_v=True, viol_p=False, eq=False, v_ran=True, ktest=item["ktest"],
                              cov=item.get("cov", "")))
            cap["confirmed"].append(item["ktest"])
            cap["kept"] = cap.get("kept", 0) + 1
        else:
            cap["unconfirmed"].append(item["ktest"])
            cap.setdefault("aside", []).append(item["ktest"])
    cap["confirm"] = []
    return new


def aside(notes):
    """The ktests set aside on this run."""
    return sorted((notes.get("capacity") or {}).get("aside") or [])


def violation_lost(paths, notes):
    """Whether the set-aside paths hold every violation of the vulnerable version the run saw: then nothing
    remains to compare and the run is refused (HARNESS_UNSOUND)."""
    return bool(aside(notes)) and not any(p.viol_v for p in paths)


def report(notes, log_cap=None):
    """The transcript lines, none where no path overflowed."""
    cap = notes.get("capacity") or {}
    n = cap.get("paths", 0)
    if not n:
        return []
    conf, unconf = cap.get("confirmed") or [], cap.get("unconfirmed") or []
    lines = [f"[2] undo log overflow on {n} path(s) (the engine's capacity"
             + (f", VP_LOG_CAP={log_cap}" if log_cap else "") + f"): {cap.get('kept', 0)} kept by what the overflow "
             f"leaves measured, {len(aside(notes))} set aside in neither V nor R; the candidate's window overflowed "
             f"on {cap.get('candidate_window', 0)}"]
    if conf or unconf:
        lines.append(f"[2]   the vulnerable version replayed alone on {len(conf) + len(unconf)} witness(es) where its "
                     f"window ran after an overflow: fails M on {len(conf)} (removed crashes), not on {len(unconf)} "
                     f"(set aside)")
    return lines
