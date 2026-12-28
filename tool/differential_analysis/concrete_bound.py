#!/usr/bin/env python3
"""concrete_bound.py -- a bounded verdict from concrete execution where the exploration stopped at its limit.

Runs only for a cell whose differential run ends EXPLORATION_PARTIAL. The inputs are the PoC and every test input
the symbolic run left in its output (completed paths and the states KLEE dumped at its limit). Each is run natively
through the product program KLEE ran (enumerate_native's twin: the same versions, wrapper, gate and stubs) and read
into a classify.Path the way an enumerated input is.

    Incomplete fix                           the candidate fails M on a replayed input (sound on that witness)
    Complete fix but functionality differs   no such input; a clean input's effects differ (sound on that witness)
    Complete fix and functionally equivalent neither

Every such verdict carries BOUNDED_n, n the inputs measured: it covers those inputs, not the domain. No impact is
counted for it (the counter reads path constraints). The twin refuses a harness with symbolic values beside the
domain bytes, and then no bounded verdict is given.
"""
from __future__ import annotations
import glob, os, shutil, sys, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import classify as C                                                     # noqa: E402
import enumerate_native as EN                                            # noqa: E402

CAP = int(os.environ.get("VP_BOUNDED_MAX") or 4096)       # inputs replayed at most
TIME = int(os.environ.get("VP_BOUNDED_TIME") or 900)      # seconds for the replays
BATCH_BYTES = 8                                           # the twin reads an input number as 64 bits
EVIDENCE = "bounded_concrete"


def on():
    return os.environ.get("VP_BOUNDED_CONCRETE") == "1"       # opt-in: the run environment turns it on


def ktest_dirs(out):
    """The run's output and what earlier runs of the cell left beside it (the base run kept on escalation, and the
    directories named in VP_BOUNDED_KTESTS)."""
    extra = [d for d in (os.environ.get("VP_BOUNDED_KTESTS") or "").split(os.pathsep) if d]
    seen, dirs = set(), []
    for d in [out] + sorted(glob.glob(out + "_*")) + extra:
        if os.path.isdir(d) and os.path.realpath(d) not in seen:
            seen.add(os.path.realpath(d))
            dirs.append(d)
    return dirs


# the objects a test holds that are not values the run reads: the input itself and what the engine writes back
# (its records are ktest.RECORD_OBJECTS; these are the rest)
NOT_VALUES = ("vp_input", "vp_sink", "vp_mismatch", "vp_unsound_addr", "vp_unsound_size")
NOT_VALUE_PREFIXES = ("vp_intro_",)


def _witness(d, stem, n):
    """(the domain bytes, [(name, bytes)] of the other symbolic objects in creation order) of one test."""
    import engine, ktest
    objs = ktest.read(os.path.join(d, stem + ".ktest"))
    return bytes(engine.witness(d, stem, n)), values(objs)


def values(objs):
    """The symbolic objects of a test whose values the run reads, beside the input: [(name, bytes)] in order."""
    import ktest
    return [(nm, bytes(b)) for nm, b in objs if nm not in ktest.RECORD_OBJECTS and nm not in NOT_VALUES
            and not nm.startswith(NOT_VALUE_PREFIXES)]


def inputs(dirs, n, poc, cap=None, read=_witness):
    """([(label, input, other objects)], stats): the PoC first, then each distinct test on record, at most `cap` in
    all. Where more are on record the sample is spread evenly over them and the stats say how many were left out."""
    cap = CAP if cap is None else cap
    stats = {"dirs": [os.path.basename(d) for d in dirs], "on_record": 0, "unreadable": 0, "duplicate": 0,
             "left_out": 0, "with_other_objects": 0}
    items, have = [], set()
    if poc is not None and len(poc) >= n:
        items.append(("the PoC", bytes(poc[:n]), []))
        have.add((bytes(poc[:n]), ()))
    found = []
    for d in dirs:
        for k in sorted(glob.glob(os.path.join(d, "*.ktest"))):
            stats["on_record"] += 1
            stem = os.path.basename(k)[:-len(".ktest")]
            try:
                w, other = read(d, stem, n)
            except (OSError, ValueError, KeyError, IndexError, TypeError):
                w, other = None, []
            if w is None or len(w) < n:
                stats["unreadable"] += 1
                continue
            w = bytes(w[:n])
            if (w, tuple(other)) in have:
                stats["duplicate"] += 1
                continue
            have.add((w, tuple(other)))
            found.append((f"{os.path.basename(d)}/{stem}", w, list(other)))
    room = max(0, cap - len(items))
    if len(found) > room:
        stats["left_out"] = len(found) - room
        found = [found[i * len(found) // room] for i in range(room)] if room else []
    stats["with_other_objects"] = sum(1 for _l, _w, o in found if o)
    return items + found, stats


def _run_one(binary, work, n, inp, other=()):
    """One input through the twin; a test's other symbolic objects reach the shim by VP_NE_OBJECTS."""
    env = None
    if other:
        os.makedirs(work, exist_ok=True)
        with open(os.path.join(work, "objects.txt"), "w") as fh:
            fh.write("".join(f"{nm} {b.hex()}\n" for nm, b in other))
        env = dict(os.environ, VP_NE_OBJECTS=os.path.join(work, "objects.txt"))
    return EN.run(binary, work, n, inp, [], count=1, jobs=1, env=env)[0][0]


def replay(binary, work, n, items, jobs=0, budget_s=None, run_one=_run_one, run_batch=None):
    """One Slot per item, None for an item not run. A domain of at most eight bytes whose tests hold no other
    symbolic object runs as one batch of the twin; anything else runs an input a process, `jobs` at a time."""
    budget_s = TIME if budget_s is None else budget_s
    if not items:
        return []
    if n <= BATCH_BYTES and not any(o for _l, _w, o in items) and (run_batch or run_one is _run_one):
        numbers = [int.from_bytes(w, "little") for _l, w, _o in items]
        batch = run_batch or (lambda: EN.run(binary, os.path.join(work, "batch"), n, items[0][1], list(range(n)),
                                             numbers=numbers, jobs=jobs)[0])
        return list(batch())
    jobs = jobs or min(16, max(1, len(os.sched_getaffinity(0)) - 2))
    t0, slots = time.time(), [None] * len(items)

    def one(i):
        if time.time() - t0 > budget_s:
            return
        d = os.path.join(work, f"w{i}")
        try:
            slots[i] = run_one(binary, d, n, items[i][1], items[i][2])
        except RuntimeError:
            pass                                   # a twin that stopped on this input: not run, counted as such
        finally:
            shutil.rmtree(d, ignore_errors=True)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        list(pool.map(one, range(len(items))))
    return slots


def tally(items, slots, poc_fails=True):
    """What the replays measured: the counts, the class counts, the first witnesses, and what was not measured."""
    t = {"replayed": 0, "not_reached": 0, "excluded": 0, "refused": None, "unmeasured": {}, "measured": 0,
         "beyond_poc": 0, "viol_v": 0, "removed": 0, "still": 0, "differ": 0, "agree": 0, "untouched": 0,
         "unexplained": 0, "v_not_run": 0, "poc": None, "witness": {},
         "counts": {C.CLASS_NAME[k]: 0 for k in C.ALL_CLASSES}}
    for (label, w, _other), s in zip(items, slots):
        if s is None:
            t["not_reached"] += 1
            continue
        t["replayed"] += 1
        if s.kind == EN.K_REFUSE and t["refused"] is None:
            t["refused"] = s.suffix or "an unnamed object"       # the first object a replay had no value for
        p, how = EN.path_of(s)
        is_poc = label == "the PoC"
        if how == "excluded":
            t["excluded"] += 1
            if is_poc:
                t["poc"] = "outside the domain"
            continue
        if p is None or how == "unsound":
            key = how.split(":", 1)[0] if p is None else "unsound"
            t["unmeasured"][key] = t["unmeasured"].get(key, 0) + 1
            if is_poc:
                t["poc"] = f"not measured ({how})"
            continue
        t["measured"] += 1
        t["beyond_poc"] += 0 if is_poc else 1
        name = C.CLASS_NAME[C.classify(p)]
        t["counts"][name] += 1
        t["witness"].setdefault(name, f"{w.hex()} ({label})")
        t["viol_v"] += int(bool(p.viol_v))
        t["v_not_run"] += int(not p.v_ran)
        t["still"] += int(name == "candidate_violates_bound")
        t["removed"] += int(name == "crash_removed")
        t["differ"] += int(name == "effects_differ")
        t["agree"] += int(name == "effects_agree")
        t["untouched"] += int(name == "patch_not_reached")
        t["unexplained"] += int(name == "unexplained_difference")
        if is_poc:
            t["poc"] = ("reproduces" if not poc_fails or EN.reproduces(p, True, False)
                        else "does not fail M in the vulnerable version")
    return t


def decide(t, poc_fails=True):
    """(Verdict or None, why not): the bounded verdict the tally supports."""
    n = t["measured"]
    if not n and t["refused"] is not None:
        return None, (f"{t['refused']} is symbolic beside the domain bytes and the replayed tests hold no value for "
                      f"it, so no native run stands for KLEE's")
    flags = ["BOUNDED_CONCRETE"] + (["VULNERABLE_NOT_RUN"] if t["v_not_run"] else []) \
        + (["INPUTS_UNMEASURED"] if t["unmeasured"] or t["not_reached"] else [])

    def V(label, reason, cls):
        return C.Verdict(label, C.bounded(n), reason, dict(t["counts"]), t["witness"].get(cls, "").split(" ")[0],
                         list(flags))
    if t["still"]:
        return V(C.STILL_CRASHES, f"the candidate fails M natively on {t['still']} of {n} replayed input(s)",
                 "candidate_violates_bound"), ""
    if not t["beyond_poc"]:
        return None, "no input beyond the PoC was measured"
    if poc_fails and t["poc"] in ("does not fail M in the vulnerable version", "outside the domain"):
        return None, f"the PoC {t['poc']} in the native run, where the contract's replay saw M fail"
    if t["unexplained"]:
        return None, (f"{t['unexplained']} replayed input(s) differ between the versions where no changed block ran "
                      f"(first {t['witness'].get('unexplained_difference')})")
    if not t["removed"]:
        return None, "no replayed input fails M in the vulnerable version on a path that runs the change"
    if t["differ"]:
        return V(C.FIXES_BUT_CHANGES, f"the candidate fails M on none of {n} replayed input(s), and {t['differ']} "
                 f"clean input(s) behave differently", "effects_differ"), ""
    return V(C.PATCH_VERIFIED, f"the candidate fails M on none of {n} replayed input(s), and no clean input among "
             f"them behaves differently", "crash_removed"), ""


def report(stats, t, verdict, why, secs):
    """The transcript block."""
    um = ", ".join(f"{v} {k}" for k, v in sorted(t["unmeasured"].items()))
    lines = [f"[2] BOUNDED CONCRETE: the exploration stopped at its limit with no verdict; its inputs replayed "
             f"natively through both versions under the admitted harness ({secs}s)",
             f"[2]   on record: {stats['on_record']} test input(s) in {', '.join(stats['dirs']) or 'no directory'}"
             f" ({stats['unreadable']} without a readable input, {stats['duplicate']} duplicate, "
             f"{stats['left_out']} left out by the cap of {CAP}; {stats['with_other_objects']} carry values of "
             f"other symbolic objects, replayed with them)",
             f"[2]   replayed: {t['replayed']} input(s)"
             + (f", {t['not_reached']} not run (the {TIME}s budget, or the twin stopped)" if t["not_reached"] else "")
             + f"; skipped: {t['excluded']} outside the domain (a false klee_assume)"
             + (f", {um} not measured" if um else "") + f"; measured: {t['measured']}",
             f"[2]   of the {t['measured']}: {t['viol_v']} fail M in the vulnerable version, {t['removed']} of them "
             f"removed by the candidate; the candidate fails M on {t['still']}; clean inputs: {t['differ']} differ, "
             f"{t['agree']} agree, {t['untouched']} never reach the change"]
    for cls, text in (("candidate_violates_bound", "the candidate fails M"), ("effects_differ", "behaviour differs"),
                      ("crash_removed", "violation removed")):
        if t["witness"].get(cls):
            lines.append(f"[2]   witness, {text}: {t['witness'][cls]}")
    if verdict is not None:
        lines.append(f"[2]   BOUNDED: the verdict is bounded by concrete execution; it covers the {t['measured']} "
                     f"measured input(s), not the domain, and no impact is counted for it")
    else:
        lines.append(f"[2]   no bounded verdict: {why}; EXPLORATION_PARTIAL stands")
    return lines


def judge(target, n, work, linked, out, poc, poc_fails, jobs=0):
    """{"verdict": Verdict or None, "lines": [...], "record": {...}} for run.py."""
    t0 = time.time()
    try:
        import engine
        items, stats = inputs(ktest_dirs(out), n, EN.base_input(target, n, poc))
        if len(items) < 2:
            return {"verdict": None, "record": None,
                    "lines": [f"[2] BOUNDED CONCRETE: not run, {stats['on_record']} test input(s) on record and "
                              f"none usable beside the PoC; EXPLORATION_PARTIAL stands"]}
        binary, _ll = EN.twin(linked, os.path.join(work, "bounded", "twin"), n, engine.RZ)
        slots = replay(binary, os.path.join(work, "bounded", "runs"), n, items, jobs)
    except (EN.Refused, RuntimeError, OSError) as e:
        return {"verdict": None, "record": None,
                "lines": [f"[2] BOUNDED CONCRETE: does not apply: {str(e)[:300]}; EXPLORATION_PARTIAL stands"]}
    t = tally(items, slots, poc_fails)
    verdict, why = decide(t, poc_fails)
    secs = round(time.time() - t0, 1)
    record = {"evidence": EVIDENCE, "seconds": secs, "cap": CAP, **stats,
              **{k: t[k] for k in ("replayed", "not_reached", "excluded", "unmeasured", "measured", "viol_v", "removed",
                                   "still", "differ", "agree", "untouched", "unexplained", "poc", "witness")},
              "why_not": why or None}
    return {"verdict": verdict, "lines": report(stats, t, verdict, why, secs), "record": record}
