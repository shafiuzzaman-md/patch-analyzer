#!/usr/bin/env python3
"""synthesize.py -- contract synthesis: the agent writes the harness, the engine judges it.

Each round the agent proposes a harness; the engine derives a contract from the
vulnerable program under it and either admits it or returns one signal from the
agent-visible vocabulary. The agent sees the vulnerable source, the crash report,
vp_harness.h and those signals, and nothing else: no candidate, no verdict, no
classifier.

Usage:
  synthesize.py [N] [--rounds K] [--scripted]
"""
from __future__ import annotations
import textwrap
import argparse, hashlib, json, os, re, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
VP   = os.path.dirname(HERE)
import signals as SIG                                        # noqa: E402

# How long a usage cap is waited out before the task gives its claim back. Long enough
# that a short cap passes, bounded so a worker is not held for hours on a daily one.
RATE_LIMIT_WAIT = int(os.environ.get("VP_RATE_LIMIT_WAIT") or 300)
RATE_LIMIT_TRIES = int(os.environ.get("VP_RATE_LIMIT_TRIES") or 3)
# A usage cap whose message gives its reset time is waited out in place, to that time plus RATE_LIMIT_PAD seconds
# and at most RATE_LIMIT_MAX_WAIT seconds from now, and the same question is asked again; no budget counts the wait.
RATE_LIMIT_PAD = int(os.environ.get("VP_RATE_LIMIT_PAD") or 600)
RATE_LIMIT_MAX_WAIT = int(os.environ.get("VP_RATE_LIMIT_MAX_WAIT") or 8 * 3600)
_RESET = re.compile(r"resets\s+(?:at\s+)?(?:(?P<mon>[A-Za-z]{3})[a-z]*\.?\s+(?P<day>\d{1,2}),?\s+(?:at\s+)?)?"
                    r"(?P<h>\d{1,2})(?::(?P<m>\d{2}))?\s*(?P<ap>[ap]m)?\s*(?:\((?P<tz>[^)]+)\))?", re.I)


def _utcnow():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc)


def reset_at(text, now):
    """When a usage cap resets, from its message ('resets 4:30am (UTC)', 'resets Oct 16, 9am (UTC)'), as an aware
    datetime: a clock time without a date is its occurrence in (now - 30 min, now + 24 h - 30 min], a day
    from now at least for a weekly cap. None where the message
    gives no time this reads."""
    import datetime
    m = _RESET.search(text or "")
    if not m:
        return None
    h, mi, ap = int(m.group("h")), int(m.group("m") or 0), (m.group("ap") or "").lower()
    if ap:
        if not 1 <= h <= 12:
            return None
        h = h % 12 + (12 if ap == "pm" else 0)
    if h > 23 or mi > 59:
        return None
    name = (m.group("tz") or "UTC").strip()
    try:
        if name.upper() in ("UTC", "GMT", "Z"):
            tz = datetime.timezone.utc
        else:
            from zoneinfo import ZoneInfo
            tz = ZoneInfo(name)
    except Exception:
        return None
    ref = now.astimezone(tz)
    if m.group("mon"):
        months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
        mon = m.group("mon").lower()[:3]
        if mon not in months:
            return None
        try:
            at = datetime.datetime(ref.year, months.index(mon) + 1, int(m.group("day")), h, mi, tzinfo=tz)
        except ValueError:
            return None
        if at < ref - datetime.timedelta(days=180):          # a date in the next year
            at = at.replace(year=at.year + 1)
        return at.astimezone(datetime.timezone.utc)
    # a clock time without a date: its occurrence in (now - 30 min, now + 24 h - 30 min]
    at = next(t for t in ((ref + datetime.timedelta(days=d)).replace(hour=h, minute=mi, second=0, microsecond=0)
                          for d in (-1, 0, 1)) if t > ref - datetime.timedelta(minutes=30))
    # a weekly cap with no date resets no sooner than a day from now: never waited in place (> RATE_LIMIT_MAX_WAIT)
    while re.search(r"weekly\s+limit", text, re.I) and at < ref + datetime.timedelta(hours=24):
        at += datetime.timedelta(days=1)
    return at.astimezone(datetime.timezone.utc)
# A server error clears in seconds where a cap clears in minutes, so it is waited out
# more often and for less time.
SERVER_ERROR_WAIT = int(os.environ.get("VP_SERVER_ERROR_WAIT") or 30)
SERVER_ERROR_TRIES = int(os.environ.get("VP_SERVER_ERROR_TRIES") or 4)
import targetspec, contract as contract_mod, engine, stubs   # noqa: E402
import blind                                                  # noqa: E402
import materialize                                            # noqa: E402
import loop as LOOP                                           # noqa: E402
import domain_gate as DG                                      # noqa: E402
import widen as WD                                            # noqa: E402
from engine import read_text, write_text                     # noqa: E402


# The agent-visible vocabulary, imported from signals.py rather than restated.
SIGNALS = {k: SIG.text(k) for k in SIG.AGENT_VISIBLE}
# The tools give facts, feedback and validation; the agent drafts and repairs, and uses the tools
# for facts and feedback. The analysis's draft is one fact the agent is given in its first round, never admitted alone.
AGENT_DRAFTS = "AGENT_DRAFTS"
SIGNALS[AGENT_DRAFTS] = ("no round has run yet: the draft below is the tool's analysis of the PoC run, a fact you are "
                         "given, not an admitted harness. Write the harness from it and the facts: check every value "
                         "it holds, every replayed call result and every stub against the facts (recorded_calls, "
                         "callee_effects, slice, read_source, run_harness, klee), change what a run could not reach, "
                         "and submit a harness that passes check_harness")


def agent_drafts():
    """Whether the agent drafts every harness (VP_AGENT_DRAFTS, on unless set to 0)."""
    return os.environ.get("VP_AGENT_DRAFTS", "1") != "0"


def _returns_value(c):
    """Whether the function under test has a return value, which the wrapper compares
    on its own, so an empty write set still leaves the call observed."""
    for t in targetspec.TARGETS.values():
        if t.function == c.get("function"):
            return t.ret.strip() != "void"
    return True


def _headline(detail):
    """The line of a signal's detail worth a report line: the first naming an error,
    else the first (a build failure begins with the command that failed)."""
    lines = [ln for ln in detail.splitlines() if ln.strip()] or [""]
    return next((ln for ln in lines if "error" in ln), lines[0])[:120]


def leaves_note(c):
    """What a leaves plan knew of the PoC run's values: those it holds from the capture, and the
    ones it does not (a callee's return), so a search that found no crash says what was missing."""
    lv = c.get("leaves") or {}
    if not lv:
        return ""
    miss = sorted({p_["callee"] for p_ in lv.get("parts") or [] if p_.get("kind") == "ret"})
    held = sum(1 for p_ in lv.get("parts") or [] if p_.get("kind") != "ret")
    return (f"; the domain's {len(lv.get('parts') or [])} deciding byte(s) are leaves of the access, "
            f"{held} with the PoC run's captured value"
            + (f", and the PoC run's return of {', '.join(miss)} was not captured, so the PoC's value "
               f"for it is unknown and the search ranges over it" if miss else "")
            + (f"; leaves outside the captured state: {'; '.join(lv['unresolved'][:2])}"
               if lv.get("unresolved") else ""))


def single_path_note():
    """DOMAIN_ALL_CRASHING over one path: the domain's bytes decide nothing on the way."""
    return ("; the run has one path, so no byte of the domain decides a branch or whether the reported "
            "access stays in the object: every input runs the PoC's path, and the bytes that decide where "
            "the access lands on that path (possibly read inside a callee F calls) are outside the domain; "
            "widen the domain to them")


def solver_bound(notes):
    """The round's KLEE run as the budget reads it: completed and partial paths, the solver's share of the time,
    the hottest program lines and the large symbolic arrays, from the round's output; None without one."""
    ko = (notes or {}).get("kleeout")
    if not ko or not os.path.isdir(ko) or not os.path.exists(os.path.join(ko, "run.istats")):
        return None
    import klee_feedback as KF
    import kleefacts
    run = KF.run_facts(ko)
    completed = run.get("completed")
    if completed is None:
        # a killed run prints no "done" lines: the tests that ended in no error or early stop are its completed paths
        errs = kleefacts.error_paths(ko)
        completed = sum(1 for t in os.listdir(ko) if t.endswith(".ktest") and t[:-6] not in errs)
    _ev, instr, calls = KF.read_istats(os.path.join(ko, "run.istats"))
    hot = KF.hot(instr, calls, None)
    return {"completed": completed, "partial": run.get("partial"), "time_s": run.get("time_s"),
            "solver_s": run.get("solver_s"), "queries": run.get("queries"), "stopped_by": run.get("stopped_by"),
            "lines": [x for x in hot["lines"] if x.get("total_s")][:3], "arrays": KF.large_arrays(ko, None)[:2]}


def solver_bound_note(sb, npaths):
    """EXPLORATION_PARTIAL's detail for a run its limit stopped before any clean path completed, with every decided
    path failing M: the counts, the solver's share, the costly lines and the arrays behind them."""
    lines = "; ".join(f"{x['at']} in {x['function']} ({x['total_s']} s)" for x in sb["lines"])
    arrays = ", ".join(f"{size} bytes at {site}" + (f" (region {r})" if r is not None else "")
                       for size, site, r in sb["arrays"])
    return (f"M fails on every one of the {npaths} path(s) decided, and the run stopped at its limit "
            f"({sb['time_s']} s, {sb['stopped_by']}) with {sb['completed']} completed and {sb['partial']} partial "
            f"path(s), {sb['solver_s']} s in the solver over {sb['queries']} queries: no clean path completed, so the "
            f"domain's clean inputs were not reached, a budget fact rather than a property of the domain; V rests on "
            f"the violating paths and R has no denominator"
            + (f"; the solver time sits at {lines}" if lines else "")
            + (f"; a symbolic array of {arrays} goes to the solver at every access through a symbolic offset"
               if arrays else "")
            + "; a costly line inside a callee of F can be summarized (a CALL SUMMARY leaf over its cited lines), "
              "a costly line of F itself that indexes the carved object is moved only by a klee_assume on the "
              "index that cites program source")


_ERR_ADDR = re.compile(r"^\s*address:\s*(\d+)", re.M)
_ERR_NEXT = re.compile(r"^\s*next:\s*object at\s*(\d+)\s*of size\s*(\d+)", re.M)


def _last_message(out):
    """KLEE's last message line in the run's output, or an empty string."""
    try:
        with open(os.path.join(out, "messages.txt"), errors="replace") as fh:
            lines = [l.strip() for l in fh if l.strip()]
        return lines[-1][:200] if lines else ""
    except OSError:
        return ""


def no_error_text(out, facts, paths):
    """The C4 detail where the symbolic run ended no path in an engine error and none violates M: what the run did
    finish, the engine's own reasons, and its last message."""
    rs = "; ".join(str(x) for x in ((facts or {}).get("reasons") or [])) or "none recorded"
    last = _last_message(out)
    return (f"reproduced natively, but no symbolic path violates the bound and no path ended in an engine error: "
            f"{len(paths or [])} path(s) finished under KLEE with M holding on each; the engine's reasons: {rs}"
            + (f"; KLEE's last message: {last!r}" if last else ""))


def poc_path_error(c, notes, facts=None, paths=None):
    """Where the symbolic run holds no violating path, the engine error that ended a path instead, named: its
    kind, the site, the frame of F it was reached from, and the object the address lies outside of. The PoC
    input's own path where its record is found, else the first ended path. Where no path ended in an error, what
    the run did finish and the engine's last message. None where the run's output is gone."""
    out = (notes or {}).get("kleeout")
    if not out or not os.path.isdir(out):
        return None
    import kleefacts
    import klee_feedback as KF
    errs = [(stem, kind, text) for stem, (kind, text) in sorted(kleefacts.error_paths(out).items())
            if kind != "early" and text]
    if not errs:
        return no_error_text(out, facts, paths)
    fn = c.get("function") or ""
    poc_hex = ((c.get("poc") or {}).get("input") or "").lower()
    n = (c.get("domain") or {}).get("input_bytes")
    pick, is_poc = errs[0], False
    for e in errs:
        try:
            w = engine.witness(out, e[0], n) if n else None
        except Exception:
            w = None
        if w is not None and poc_hex and bytes(w).hex() == poc_hex:
            pick, is_poc = e, True
            break
    stem, kind, text = pick
    m = re.search(r"^Error:\s*(.*)$", text, re.M)
    what = (m.group(1).strip() if m else kind) or kind
    stack = KF.err_stack(text)
    site = f"{KF._base(stack[0][1])}:{stack[0][2]} in {KF.bare(stack[0][0])}" if stack else "an unknown site"
    inf = next((f for f in stack if KF.bare(f[0]) == fn), None)
    frame = f", reached from {fn} at line {inf[2]}" if inf and inf[2] else ""
    where = ""
    ma, mn = _ERR_ADDR.search(text), _ERR_NEXT.search(text)
    if ma and mn:
        a, o, sz = int(ma.group(1)), int(mn.group(1)), int(mn.group(2))
        if a >= o + sz:
            where = f", {a - (o + sz)} byte(s) past the end of a {sz}-byte object"
        elif a < o:
            where = f", {o - a} byte(s) before a {sz}-byte object"
        else:
            where = f", inside a {sz}-byte object"
    who = "the PoC input's path" if is_poc else "a path"
    return (f"reproduced natively, but no symbolic path violates the bound: {who} under KLEE ends with an engine "
            f"error ({what}) at {site}{frame}{where}, and the native run of the same input goes on to the reported "
            f"access. A byte the two runs hold differently decides the divergence: one a recorded call left "
            f"unwritten (the recording holds the bytes the call changed) or one fresh memory holds (zero natively, "
            f"the engine's fill symbolically). Record {stem} in the run's output names the address")


def escape_text(e):
    """An escape record with its calling function: "call g in f"."""
    k, at = (list(e) + [""])[:2]
    fn = str(at).split(":", 1)[0].strip() if ":" in str(at) else ""
    return f"{k} in {fn}" if fn and re.fullmatch(r"[\w.$\-]+", fn) else str(k)


def diagnose(c, facts, paths, notes, err=None):
    """One signal, from the vulnerable run alone. None means the contract stands."""
    if err is not None:
        return "BUILD_FAILED", err
    # Under VP_SINK_OBJECT=1 the object comes first: without it nothing else can be
    # measured, and a refusal of the program's shape is an engine fact that ends
    # the loop rather than a signal the agent could act on.
    so = c.get("sink_object") or {}
    if so.get("enabled") and so.get("decl_err"):
        return "SINK_NOT_DECLARED", so.get("decl_reason", "")
    if so.get("enabled") and c.get("refusal"):
        return c["refusal"]["signal"], c["refusal"]["detail"]
    # The reported crash first. A harness that does not reproduce it has nothing to
    # say about anything else, and the symbolic run was not even made.
    p = c.get("poc") or {}
    if p and p.get("searched") and not p["searched"].get("found"):
        el = p["searched"].get("elsewhere")
        return "POC_NOT_FOUND", (f"no {c.get('domain', {}).get('input_bytes', '')}-byte input faults at line "
                                 f"{p['searched'].get('at_line')}, the report's, through this harness"
                                 + (f"; the first fault elsewhere: {bytes.fromhex(el[0])!r} at line {el[1]}" if el else
                                    "; no input faulted inside it"
                                    if (p["searched"].get("seen") or {}).get("outside")
                                    else "; no input faulted at all")
                                 + search_observation(p["searched"].get("seen"), c.get("function"))
                                 + others_note(p["searched"])
                                 + domain_width_note(c, p)
                                 + leaves_note(c))
    if p and not p["in_domain"]:
        if p.get("excluded_unvalued"):
            return "POC_OUTSIDE_DOMAIN", (f"a klee_assume in the harness is false on the reported crashing input "
                                          f"{bytes(p['bytes'])!r}, after the harness declared a symbolic object that "
                                          f"is not the input, such as a stub's own output: the concrete run of the PoC "
                                          f"has no value for it, so the assume tests a fill value, not the PoC. On the "
                                          f"PoC's path a stub must give what the callee gives there, its recorded "
                                          f"result or a computation over the state it reads, and may be symbolic only "
                                          f"off that path")
        if p.get("excluded_by_assume"):
            return "POC_OUTSIDE_DOMAIN", (f"a klee_assume in the harness is false on the "
                                          f"reported crashing input {bytes(p['bytes'])!r}")
        return "POC_OUTSIDE_DOMAIN", (f"the crashing input is {len(p['bytes']) or 'of another'} "
                                      f"byte(s); supplied lengths {p.get('supplied_lengths')}")
    if p and not (p["faulted"] or p.get("reproduced_by_declared")):
        # a fault alone goes on to the later branches (off the object, a check that never saw the read, a loose bound)
        return "POC_NOT_REPRODUCED", contract_mod.not_reproduced_text(p)
    if p and not p["declared"] and p.get("at_obj") is False:
        # the fault is off the target object: something before the reported access (a null pointer, a read past
        # another, truncated, object) stops the run, so the object's check never had the access to judge
        if (p.get("off_object") or {}).get("kind") not in (None, "unknown"):
            # the null word, the callee whose code reached it and the write that did not run
            return "POC_NOT_REPRODUCED", contract_mod.off_object_text(p["off_object"], p["bytes"], c.get("function"))
        at = f" at line {p['fault_line']}" if p.get("fault_line") and p["fault_line"] > 0 else ""
        return "POC_NOT_REPRODUCED", (f"{bytes(p['bytes'])!r} faults{at} off the target object, before the reported "
                                      f"access: a pointer the harness leaves null or an object it carves short stops "
                                      f"the run there")
    if p and not p["declared"]:
        if p["checks_in_function"] == 0:
            return "SINK_NOT_INSTRUMENTED", (f"{bytes(p['bytes'])!r} faults, and no bound "
                                             f"check was placed in {c['function']}")
        if so.get("enabled") and so.get("E_is_object_end"):
            # E is the object's end, so the bound is not what missed the read.
            return "GATE_INCOMPLETE", (f"the reported crashing input {bytes(p['bytes'])!r} "
                                       f"faults but the object-gated check did not fire")
        return "BOUND_TOO_LOOSE", (f"the reported crashing input {bytes(p['bytes'])!r} "
                                   f"faults but the declared bound does not fire on it")
    if so.get("enabled") and c.get("escapes_v"):
        return "CALL_LEAVES_MODULE", "; ".join(escape_text(e) for e in c["escapes_v"][:3])
    # The domain next, before anything measured over it. A byte of the input fixed
    # by a store means the run explored one value of it while the harness declares
    # every N-byte input; the composed callee found it at the moment of the call.
    # An assume is legitimate, but only once the inputs it admits are counted.
    d = c.get("domain") or {}
    if d.get("pinned"):
        pf = d["pinned"]
        return "INPUT_PINNED", (f"byte {pf['byte']} of the declared input is concrete at "
                                f"the call ({pf['concrete']} of {pf['of']} bytes)")
    # a domain the counter measures over the paths (contract._admission_sink, by="counting"; run.py reports it so)
    # is counted, not refused: the length bound puts an assume in many harnesses
    if d.get("inputs") is None and d.get("assumes") and d.get("by") != "counting":
        return "DOMAIN_NOT_COUNTED", d.get("admission", "")
    if d.get("not_called"):
        return "CALL_NOT_MADE", (f"on {d['not_called']} path(s) {c['function']} was not "
                                f"called, or the call did not return")
    if not facts["queries"]:
        # An undefined global stops the engine before any path runs; that is not NO_SYMBOLIC_WORK.
        if facts.get("undefined"):
            names = facts["undefined"]
            return "SYMBOL_UNDEFINED", (", ".join(names[:4])
                                        + (" and more" if len(names) > 4 else "")
                                        + " undefined; the engine stopped while "
                                          "initialising globals, before any instruction ran")
        # a killed engine leaves no statistics, so no query count is known: the exploration is partial
        killed = [r for r in facts.get("reasons") or [] if "was killed" in r or "could not be read" in r]
        if killed:
            return "EXPLORATION_PARTIAL", "; ".join(killed)
        return "NO_SYMBOLIC_WORK", (f"the run issued no solver queries over "
                                    f"{len(paths)} path(s)")
    if notes["unsound"]:
        # An engine table that filled is not a harness defect, and the signal's own text says so.
        # Routing it to the agent spends rounds on a cause no harness edit reaches. A reason the harness can answer still goes to the agent.
        _why = notes.get("unsound_why") or {}
        if _why and all(r in engine.RESTORE_ONLY_REASONS for r in _why):
            # This run is the vulnerable program alone (engine.build_spec), so nothing restores a
            # pre-state and the undo log decides none of the criteria. Its table is bookkeeping that
            # no criterion reads. The paths stand and the limit is recorded on the run.
            _r = facts.setdefault("reasons", [])
            _n = "; ".join(f"{r} on {k} path(s)" for r, (k, _ex) in sorted(_why.items()))
            if _n not in _r:
                _r.append(_n + " (the restore is not read on the specification run)")
        elif _why and all(r in engine.CAPACITY_REASONS for r in _why):
            return "ENGINE_CAPACITY", engine.unsound_detail(notes)
        else:
            return "HARNESS_UNSOUND", engine.unsound_detail(notes)
    b = c["bound_validation"]
    if so.get("enabled"):
        if not b.get("checked"):
            return "BOUND_NOT_VALIDATED", b.get("scope", "")
        san = b.get("sanitizer")
        if san is not None:
            g, w = san.get("got") or {}, san.get("want") or {}
            if not san["reproduced"]:
                return "SANITIZER_NOT_REPRODUCED", (
                    f"the reported input gives {g.get('kind') or 'no sanitizer report'}"
                    + (f" at {g.get('function')} {g.get('file')}:{g.get('line')}" if g.get("function") else "")
                    + f"; the report is {w.get('kind')} at {w.get('function')} {w.get('file')}:{w.get('line')}")
            if not san["assertion_failed"]:
                return "ASSERTION_NOT_FAILED", (f"the sanitizer reproduces the report at "
                                                f"{g.get('file')}:{g.get('line')} and M does not fail")
        if b.get("per_path_mismatch"):
            return "PROBE_DISAGREES", (f"{b['per_path_mismatch']} of {b['witness_replayed']} "
                                       f"path(s), first {b.get('first_mismatch')}")
        _sc = c.get("stub_validation") or {}
        if _sc.get("mode") == "enforce" and _sc.get("inconsistent"):
            import stub_validation
            return "STUB_INCONSISTENT", " ".join(stub_validation.feedback(_sc))
        if (b["missed"] or b["spurious"]) and b.get("E_is_object_end"):
            return "GATE_INCOMPLETE", (f"{b['missed']} missed, {b['spurious']} spurious, with "
                                       f"the declared bound at the object's end")
    if b["missed"]:
        return "BOUND_TOO_LOOSE", (f"{b['missed']} input(s), for example "
                                   f"{bytes(b['first_missed'])!r}")
    if b["spurious"]:
        # Firing on every input says the checked reads do not go through the declared
        # object at all (a pointer field of the argument, say), not that the end is near.
        return "BOUND_TOO_TIGHT", (f"{b['spurious']} input(s), for example "
                                   f"{bytes(b['first_spurious'])!r}"
                                   + ("; the bound fires on every input, so the reads it checks "
                                      "do not go through the declared object: declare the "
                                      "object they do go through"
                                      if b.get("fires_on") == b.get("replayed") else ""))
    if not c["violation"]["present"]:
        # The deciding condition is the bound firing on a replayed witness, not path exploration.
        bvf = (c.get("bound_validation") or {}).get("fires_on")
        return "NO_VIOLATION", (
            f"the declared bound fired on {bvf} of the inputs replayed through it"
            if bvf is not None else
            "the reported crash was not reproduced through this harness under the guard page")
    if (c["violation"]["paths"] == 0 and facts["exploration_completed"]
            and facts.get("queries")):
        mm = (notes or {}).get("replay_mismatch", 0)
        if mm:
            # A path on which a replayed call got other arguments than its recording is left unexplored
            # (engine.replay_mismatched), so the run can hold no violating path although its setup admits the crash
            return "POC_NOT_REPRODUCED", (
                f"reproduced natively, but no explored symbolic path violates the bound: on {mm} path(s) a replayed "
                f"call got other arguments than the ones its result was recorded with (vp_rr_arg), so the engine "
                f"left them unexplored"
                + (f", and none of the other {len(paths)} violates it" if paths else ", and no other path ran")
                + ". vp_rr_arg compares a call's integer arguments as F passes them; never pass it an address, "
                  "which differs in every run" + contract_mod.native_note(p))
        # The native run reproduced the crash through this harness, and the symbolic run of the same harness
        # found no path violating the bound. The symbolic setup therefore excludes the crash the native one admits.
        named = poc_path_error(c, notes, facts, paths)
        if named:
            return "POC_NOT_REPRODUCED", named + contract_mod.native_note(p)
        return "POC_NOT_REPRODUCED", ("reproduced natively, but no symbolic path violates "
                                      "the bound: the symbolic setup excludes the crash" + contract_mod.native_note(p))
    # a path on which M fails ran F up to the access, even when it ended there before any
    # block was counted; those domains are judged below (DOMAIN_ALL_CRASHING)
    violated = bool((c.get("violation") or {}).get("paths"))
    # no path finished before the engine's limit: nothing ran to be measured, a budget fact
    if not paths and not violated and not facts["exploration_completed"]:
        return "EXPLORATION_PARTIAL", ("no path of the symbolic run finished before it stopped: "
                                       + "; ".join(facts.get("reasons") or []))
    if c.get("coverage", {}).get("reached", 1) == 0 and not violated:
        return "NO_WRITE_SET", "no block of the function under test ran on any path"
    if c["observation"]["bytes"] == [0] and not _returns_value(c) and not violated:
        return "NO_WRITE_SET", "the write set is empty on every path and the call returns nothing"
    # Partial exploration is recorded, not refused, unless VP_STRICT_EXPLORATION is set;
    # differential analysis reports it as EXHAUSTIVE or INCOMPLETE.
    if not facts["exploration_completed"] and os.environ.get("VP_STRICT_EXPLORATION"):
        return "EXPLORATION_PARTIAL", "; ".join(facts["reasons"])
    # A harness may narrow the domain, and the contract records by how much. One that
    # narrows it to a single input has narrowed it to the crashing input, and a verdict
    # over one input cannot tell a patch that fixes the bug from one that returns a
    # constant, so it is not a domain the run can say anything over.
    dom = c.get("domain") or {}
    space, inputs = dom.get("space"), dom.get("inputs")
    if isinstance(space, int) and isinstance(inputs, int) and inputs <= 1 < space:
        return "NARROW_DOMAIN", (f"the harness admits {inputs} of {space} input(s); a domain of "
                                 f"one input cannot separate a patch that fixes the bug from one "
                                 f"that returns a constant")
    # A domain on which every input crashes has no clean input to compare on, usually a bound on the wrong object.
    bv = c.get("bound_validation") or {}
    npaths, nviol = (c.get("domain") or {}).get("paths") or 0, (c.get("violation") or {}).get("paths") or 0
    if bv.get("by") == "sanitizer" and not nviol:
        # NO_VIOLATION says the domain holds no violating input, which is a claim only a
        # finished search can make. A run that stopped at its limit is reported as what it is, so
        # the agent is not told to widen the domain or move the bound on the strength of it.
        if not facts["exploration_completed"]:
            return "EXPLORATION_PARTIAL", ("M fails on no path the symbolic run reached before it "
                                           "stopped: " + "; ".join(facts.get("reasons") or []))
        return "NO_VIOLATION", "M fails on no path of the symbolic run"
    if bv.get("by") == "sanitizer" and npaths and nviol == npaths and facts["exploration_completed"]:
        return "DOMAIN_ALL_CRASHING", (
            f"M fails on every one of the {npaths} paths of the domain, so no input is left to "
            f"compare behaviour on and every candidate gets the same verdict; check the target "
            f"object is the one the report names, since a line can hold an access to more than one"
            + (f"; {notes['unattributed']} other path(s) ended in an engine error before the domain counted them "
               f"(the round's OTHER TERMINATIONS say where)" if notes.get("unattributed") else
               single_path_note() if npaths == 1 else ""))
    if bv.get("by") == "sanitizer" and npaths and nviol == npaths and not facts["exploration_completed"]:
        # A run its limit stopped before any clean path completed says nothing about the domain's clean
        # inputs; the
        # cell is budget-bound, and the detail names where the time went
        sb = solver_bound(notes)
        if sb is not None and not sb["completed"]:
            return "EXPLORATION_PARTIAL", solver_bound_note(sb, npaths)
        # The same fact on a run that stopped at its limit. The branch above requires a completed
        # exploration. Reported rather than refused: V is still computable from the violating paths alone,
        # while R has no denominator, and a reader must not take R's absence for equivalence.
        return "DOMAIN_ALL_CRASHING", (
            f"M fails on every one of the {npaths} path(s) explored, and the run stopped at its limit, so that is "
            f"a lower bound: no safe input was found to compare behaviour on, the functionality ratio has no "
            f"denominator, and a verdict from this contract rests on the violating paths alone; check the target "
            f"object is the one the report names, since a line can hold an access to more than one")
    if bv.get("full") and bv.get("replayed") and bv.get("fires_on") == bv.get("replayed"):
        return "DOMAIN_ALL_CRASHING", (
            f"every one of the {bv['replayed']} inputs in the domain reads past the "
            f"bound, so none is left to compare behaviour on and every candidate gets "
            f"the same verdict; check the bound is on the object the report names, since "
            f"a line can hold an access to more than one")
    # Block coverage is reported in the contract, never a refusal.
    return None, ""


def diagnose_contract(c):
    """diagnose() from the contract dict alone, so a contract on disk names its own refusal."""
    d = c.get("domain") or {}
    facts = {"queries": d.get("queries", 0), "exploration_completed": d.get("exploration_completed", d.get("drained", False)),
             "reasons": d.get("reasons") or []}
    paths = [None] * int(d.get("paths") or 0)
    notes = {"unsound": bool(c.get("harness_unsound")),
             "unsound_why": {r: (k, []) for r, k in (c.get("harness_unsound_why") or {}).items()}}
    return diagnose(c, facts, paths, notes)


# The crash report is the agent's input, not the engine's build data, so it lives
# here rather than in targetspec.py. One per target, in the form a sanitizer would
# have produced.
def report_for(target):
    """The crash report the agent is given, with the inputs confirmed to crash.

    The agent has to decide which bytes vary and which are pinned, and it cannot do
    that from prose. These inputs were replayed on this machine and fault under a
    guard page, so they are evidence, not a hint about any fix.
    """
    text = REPORTS.get(target.name, "")
    if not text and getattr(target, "report", None):
        # a derived target: the report's facts, and the sanitizer's own text where it was kept
        rp = target.report
        fr = rp.get("frame")
        text = (f"{rp.get('kind') or 'a memory error'} {rp.get('access', '')} in {rp.get('file', '?')}"
                + (f", frame {fr[0]} at {fr[1]} ({fr[2]}:{fr[3]})" if fr else "")
                + f"; the function is {target.function}, lines {rp.get('lines', ['?', '?'])[0]}-{rp.get('lines', ['?', '?'])[1]}")
        raw = os.path.join(target.directory, "task", "crash.txt")
        if os.path.exists(raw):
            head = [l for l in read_text(raw, errors="replace").splitlines() if l.strip()]
            text += "\n\nTHE SANITIZER'S REPORT (as kept with the task)\n" + "\n".join(head[:40])
    poc = getattr(target, "poc", None) or {}
    if not poc:
        return text
    rows = []
    for n in sorted(poc):
        b = bytes(poc[n])
        rows.append(f"    length {n}:  {b!r:16} hex {' '.join(f'{x:02x}' for x in b)}")
    return (text + "\n\nINPUTS CONFIRMED TO CRASH, each replayed under a guard page\n"
            + "\n".join(rows))


REPORTS = {
    "strntol":
        "AddressSanitizer: heap-buffer-overflow READ of size 1\n"
        "  in git__strntol64, when the input is whitespace and a sign with no\n"
        "  digits after it (arvo-11382, libgit2)",
    "offbyone":
        "AddressSanitizer: heap-buffer-overflow READ of size 1\n"
        "  in sum_bytes, one byte past the end of the buffer it was given",
    "tlv":
        "AddressSanitizer: heap-buffer-overflow READ of size 1\n"
        "  in parse_tlv, reading value bytes past the end of the buffer when the\n"
        "  length byte claims more than was supplied",
    "utf8":
        "AddressSanitizer: heap-buffer-overflow READ of size 1\n"
        "  in utf8_decode, reading a continuation byte past the end of the buffer\n"
        "  for a multi-byte sequence that was truncated",
    "scan":
        "AddressSanitizer: heap-buffer-overflow READ of size 1\n"
        "  in find_sep, scanning past the end of the buffer when no separator is\n"
        "  present in it",
}


# ---------------------------------------------------------------- proposers
class Proposer:
    def propose(self, rnd, signal, detail, workdir) -> str:
        raise NotImplementedError

    def readable_roots(self, workdir):
        """The trees the agent reads through its file tools or the prompt; none without an agent."""
        return []

    def instrument_roots(self, workdir):
        """The directories the agent's instruments put on their include path, where its
        harness could reach a file; none without an agent."""
        return []


class ScriptedProposer(Proposer):
    """A fixed sequence, for testing the loop without an agent.

    The first two harnesses are wrong in ways the signals are supposed to catch,
    so a run that reaches the third has exercised the feedback rather than just
    the happy path.
    """
    def __init__(self, seq=None, target=None):
        self.seq = seq or ["harness_no_symbolic.c", "harness_bad_bound.c",
                           "harness_reference.c"]
        self.seen = []
        self.target = target

    def propose(self, rnd, signal, detail, workdir):
        name = self.seq[min(rnd, len(self.seq) - 1)]
        closure = None
        if isinstance(name, tuple):                # (harness, closure text) for a target the closure must close
            name, closure = name
        src = next(p for p in (name, os.path.join(L.CONTRACT_SYNTHESIS, "harnesses", name),
                               os.path.join(L.CONTRACT_SYNTHESIS, name)) if os.path.exists(p))
        dst = os.path.join(workdir, "harness_agent.c")
        shutil.copy(src, dst)
        if getattr(self, "target", None) is not None:
            place_closure(self.target, workdir, closure)
        self.seen.append((signal, os.path.basename(src)))
        return dst


class RoundSignal(Exception):
    """A signal a proposer raises before any harness exists; it ends the round."""

    def __init__(self, signal, detail):
        super().__init__(f"{signal}: {detail}")
        self.signal, self.detail = signal, detail


def deciding_locations(plan):
    """The places a plan's input bytes went: the index or the deciding window's region bytes,
    a leaves plan's parts (arguments and callee returns by name)."""
    out = set()
    for p_ in plan.get("parts") or []:
        k = p_["kind"]
        out.add((p_["region"], p_["off"]) if k == "region" else ("ptr", p_["region"], p_["off"]) if k == "ptr"
                else (k, p_["index"] if k in ("arg", "argptr") else p_["callee"]))
    ix = plan.get("index") or {}
    if ix:
        out |= {(ix["region"], ix["off"] + k) for k in range(ix["width"])}
    elif plan.get("parts") is None and plan.get("decide_region") is not None:
        # only the window's first N bytes were symbolic (the harness copies min(N, decide_len))
        ln, n = int(plan.get("decide_len") or 0), int(plan.get("n") or 0)
        out |= {(plan["decide_region"], plan["decide_off"] + k)
                for k in range(min(ln, n) if ln and n else (ln or n))}
    return out


# The probe: the carved regions it varies (each at most this many bytes, all of them at most
# PROBE_TOTAL) and the values each byte takes besides the PoC's and its neighbours.
PROBE_REGION = 4096
PROBE_TOTAL = 8192
PROBE_VALUES = (0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x41, 0x7f, 0x80, 0xc0, 0xfe, 0xff)
# a region larger than PROBE_REGION: the bytes from where an argument or another region's
# pointer word points into it, this many from each
PROBE_WINDOW = 256


def _loc_key(l):
    """A total order over probe locations: carved regions by id, then the replay's blocks and
    outputs by callee and call number (str ids, digits compared as numbers), then the offset."""
    r, o = l
    if isinstance(r, int):
        return (0, r, (), o)
    return (1, 0, tuple(int(x) if x.isdigit() else x for x in str(r).split(":")), o)


def _probe_windows(carve, rid, size):
    """The offsets of region `rid` (larger than PROBE_REGION) the probe varies: PROBE_WINDOW
    bytes from each place an argument or another region's pointer word points into it."""
    starts = {int(a.get("to_off") or 0) for a in carve.d.get("args") or []
              if a.get("kind") == "ptr" and a.get("to_region") == rid}
    for r2, reg in carve.regions.items():
        if r2 != rid:
            starts |= {int(w["to_off"]) for w in reg.get("pointers") or [] if w.get("to_region") == rid}
    return sorted({o for s in starts if 0 <= s < size for o in range(s, min(size, s + PROBE_WINDOW))})


def probe_locations(carve):
    """The (region, offset) pairs the probe varies, in order: each carved region's bytes (a large
    region's windows), then the bytes of the blocks and values F's replayed calls handed back
    (carve.blocks, carve.outs). Pointer words never; nor the regions that point to the target
    (their fields describe it: a count). At most PROBE_TOTAL."""
    locs = []
    regions = sorted(carve.regions, key=lambda r: (r != carve.target_region, r))
    hold = materialize.target_holders(carve)
    for rid in [r for r in regions if r not in hold]:
        reg = carve.regions[rid]
        size = int(reg.get("size") or 0)
        words = {int(x["off"]) + k for x in (reg.get("pointers") or []) + (reg.get("unresolved_pointers") or [])
                 + (reg.get("functions") or []) for k in range(8)}
        if size and size <= PROBE_REGION and len(locs) + size <= PROBE_TOTAL:
            locs += [(rid, o) for o in range(size) if o not in words]
    for rid in [r for r in regions if r not in hold]:
        size = int(carve.regions[rid].get("size") or 0)
        if size > PROBE_REGION:
            reg = carve.regions[rid]
            words = {int(x["off"]) + k for x in (reg.get("pointers") or []) + (reg.get("unresolved_pointers") or [])
                     + (reg.get("functions") or []) for k in range(8)}
            win = [(rid, o) for o in _probe_windows(carve, rid, size) if o not in words]
            if len(locs) + len(win) <= PROBE_TOTAL:
                locs += win
    for rid in sorted(list(carve.blocks) + list(carve.outs), key=lambda r: _loc_key((r, 0))):
        raw = carve.region_bytes(rid)
        if not raw or len(raw) > PROBE_REGION or len(locs) + len(raw) > PROBE_TOTAL:
            continue
        b = carve.blocks.get(rid) or {}
        words = materialize.opaque_words(raw, int(b.get("addr") or 0) if b else 0)
        locs += [(rid, o) for o in range(len(raw)) if o not in words]
    return locs


def probe_bytes(target, carve, closure_text, signature, work, base=None):
    """{(region, offset): (score, clean)} over probe_locations: each byte is set alone to each
    probe value, the rest left as the PoC run had them, and the harness replayed natively with
    the vulnerable module. The score is min(values failing M, values returning cleanly), so a
    byte scores only where both happen; `clean` counts the values returning cleanly (a byte on
    which only the PoC's own value fails M has score 0 and clean > 0). {} when the PoC itself
    does not fail M natively, or nothing is probed."""
    os.makedirs(work, exist_ok=True)
    locs = probe_locations(carve)
    if not locs:
        return {}
    S = len(locs)
    poc = bytes(carve.region_bytes(r)[o] for r, o in locs)
    plan = {**(base or {}), "layout": "OWN", "n": S, "assume": None, "rz": materialize._vp_rz(), "callee_returns": {},
            "parts": [{"kind": "region", "region": r, "off": o} for r, o in locs], "poc": list(poc),
            "leaves": [], "determined_leaves": [], "unresolved_leaves": [],
            "decide_region": locs[0][0], "decide_off": locs[0][1], "decide_len": 0,
            "reason": "probe: every carved byte from the input, the input the PoC's"}
    harness_c = materialize.emit_harness(carve, plan, closure_text, signature, blob_dir=os.path.abspath(work))
    materialize.write_region_blobs(carve, os.path.abspath(work))
    hpath = os.path.join(work, "harness_probe.c")
    write_text(hpath, harness_c)
    binary, _ = contract_mod._build_replay_sink(target, hpath, S, os.path.join(work, "replay"))
    lines, keys = [poc.hex()], [None]
    for i, (r, o) in enumerate(locs):
        b = poc[i]
        for v in sorted((set(PROBE_VALUES) | {b ^ 1, (b + 1) & 0xFF, (b - 1) & 0xFF}) - {b}):
            lines.append((poc[:i] + bytes([v]) + poc[i + 1:]).hex())
            keys.append((r, o))
    recs = list(contract_mod._replay_lines(binary, lines, os.path.join(work, "run"), full=True))
    if not recs or recs[0] is None or not recs[0].declared:
        return {}
    viol, clean, reach, faulted = {}, {}, {}, {}
    for k, rec in zip(keys[1:], recs[1:]):
        if rec is None:
            continue
        if rec.declared:
            viol[k] = viol.get(k, 0) + 1
        elif not rec.faulted and not rec.excluded:
            clean[k] = clean.get(k, 0) + 1
            reach[k] = max(reach.get(k, 0), int(rec.in_obj) + int(rec.off_obj))
        elif rec.faulted and not rec.excluded:
            # M holds but the run faults elsewhere (past what the PoC run recorded, say)
            faulted[k] = faulted.get(k, 0) + 1
    out = {k: (min(viol.get(k, 0), clean.get(k, 0)), clean.get(k, 0), reach.get(k, 0), faulted.get(k, 0))
           for k in set(viol) | set(clean) | set(faulted)}
    # kept beside the probe's runs for the record: location, score, clean, reach, faulted
    write_text(os.path.join(work, "scores.txt"), "".join(
        "%s %d %d %d %d %d\n" % (r, o, *out[(r, o)]) for r, o in sorted(out, key=_loc_key)))
    return out


def probed_plan(base, carve, pick, n_job):
    """The plan whose deciding bytes are the probed region bytes `pick` [(region, off)]; the impact
    extension rebuilds C_vul's from its recorded leaves (extend.cvul_plan)."""
    new = dict(base, n=int(n_job), assume=None, rz=materialize._vp_rz(), callee_returns={},
               parts=[{"kind": "region", "region": r, "off": o} for r, o in pick],
               poc=[carve.region_bytes(r)[o] for r, o in pick],
               leaves=[], determined_leaves=[], unresolved_leaves=[],
               decide_region=pick[0][0], decide_off=pick[0][1], decide_len=0, probed=True,
               domain_rule="reachability guards")
    new["reason"] = ("reachability guards, probed: the bytes that decide whether the access is reached "
                     "or stays inside the object (every input of the last round crashed, and the next plan's "
                     "bytes never change the outcome natively): %d symbolic byte(s) at %s, each "
                     "a byte some values of which fail M and others return cleanly"
                     % (len(pick), ", ".join("region %s offset %d" % l for l in pick)))
    return new


class CarveProposer(Proposer):
    """A harness materialized from the carve, with no agent.

    When a carve exists for the target (carve.json and its region bins in the target's
    directory), the pre-state is the real one captured at F's entry on the PoC run, not
    one an agent builds. materialize.analyse runs the tool's own slice and oracle to name
    the deciding bytes; emit_harness places them into the carved state and keeps every
    byte a caller fixes concrete (the scan terminator), reading the array base
    off the carve's own self-pointer. The engine then derives and validates
    the contract from this harness exactly as for a scripted or agent one.

    Where the reported block may be a block of the program's own allocator (allocator.py),
    `agent` is asked once which object inside it the faulting access indexes, the program
    measures that object on a fresh capture, and the measured object, once validated, is
    the sink object (materialize.split_carve).

    Patch-blind by construction: the carve, the closure and the harness are built from the
    vulnerable program, the PoC and the report alone, so the proposer reads no candidate
    and serves the agent no tree (readable_roots / instrument_roots stay empty). The
    allocator question checks the agent's own roots before it is asked.
    """
    def __init__(self, target, N, carve_dir, agent=None):
        self.target = target
        self.N = N
        self.carve_dir = carve_dir
        self.agent = agent
        self.model = getattr(agent, "model", None)
        self.usage = agent.usage if agent is not None else []
        self.transcript = []
        self.unavailable = self.refused = self.rate_limited = None
        self.last = None
        self.last_plan, self.avoid = None, set()
        self.probe_scores = None
        self.alloc_sized = []
        # the agent edits the draft (harness_check.py; VP_G_EDIT, set by the runner for listed tasks only)
        self.edit = bool(os.environ.get("VP_G_EDIT")) and not os.environ.get("VP_NO_AGENT") and agent is not None
        self.draft_rounds = int(os.environ.get("VP_DRAFT_ROUNDS") or 3)
        # roughly half of a task's rounds are spent on checks that never reach C4
        self.g_max = int(os.environ.get("VP_G_ROUNDS") or 8)
        self.g_on, self.g_rounds, self.g_draft, self.g_plan, self.g_ref, self.g_poc = False, 0, None, None, None, None
        self.g_prev, self.g_hist, self.g_log, self.g_admit = None, [], [], None
        self.g_named, self.g_requests = {}, []      # the callees C2 asked a summary for, and the requests
        self.g_drafts = []          # [text, plan, poc, the signal its round ended on]
        self.loop = None            # loop.LoopState where the contract synthesis loop runs (VP_L_LOOP=1)
        # the domain agent's plan and the gate's record (domain_gate.py, VP_DOMAIN_AGENT=1), and its reruns
        self.domain_rec, self.domain_reruns = None, 0
        self.domain_note, self.domain_marked = None, None   # the relaxation's diagnosis for the agent, and its plan
        self.domain_encoding = None                         # the agent's translation of the analysis's sources

    def _signature(self):
        d = {}
        sf = getattr(self.target, "spec_file", "")
        if sf and os.path.exists(sf):
            try:
                d = json.loads(read_text(sf))
            except ValueError:
                d = {}
        return {"ret": self.target.ret,
                "params": [[t, n] for t, n in self.target.params],
                "tags": (d.get("signature") or {}).get("tags") or [],
                "headers": list(getattr(self.target, "headers", None) or [])}

    def propose(self, rnd, signal, detail, workdir):
        import materialize
        carve = materialize.Carve.load(self.carve_dir)
        if materialize.input_extent_record(carve):
            self.target.object_extent = materialize.input_extent_record(carve)    # VP_S for this round's own builds
        closure_path = self.target.path("closure.h")
        closure_text = read_text(closure_path) if os.path.exists(closure_path) else ""
        n_job = self.N if self.N is not None else (L.DEFAULT_N or 2)
        if self.g_drafts and self.g_drafts[-1][3] is None:
            self.g_drafts[-1][3] = signal or ""
        import harness_check as hc
        import oracle as _OR
        kind = str((self.target.report or {}).get("kind") or "")
        if kind and kind not in _OR.SPATIAL:
            # M is the access at the report's location, its class and the entry point, and
            # the classes it has a checker for are oracle.SPATIAL, read from there rather than matched again here.
            raise RoundSignal("OUT_OF_SCOPE", f"the report is {kind}, and this models no checker for it: M is a "
                                              f"bound on the object an access goes past, so the classes modelled "
                                              f"are the spatial ones, buffer overflow and underflow on the heap, "
                                              f"the stack and globals, dynamic stack and container "
                                              f"(contract_synthesis/oracle.py SPATIAL)")
        bad = hc.alloc_standin_check(closure_text)
        if bad and self.edit and not self.g_on:
            # the closure's allocator stand-in carves memory out of an object the harness fixes: the
            # agent replaces it before any draft is explored on it
            return self.agent_edit(rnd, hc.SIGNAL, bad[0], workdir, self._agent_carve(carve), closure_text, n_job)
        if bad and not self.edit:
            raise RoundSignal(hc.SIGNAL, bad[0])
        if self.g_on and signal in DOMAIN_RERUN:
            self.domain_redraft(carve, n_job, closure_text, workdir, signal, detail)
        if self.g_on and signal == LOOP.SIG_VAL and self.last and self.g_draft:
            got = self.offset_bound(rnd, n_job, workdir)
            if got:
                return got
        if self.edit and (self.g_on or (signal in G_TRIGGERS and rnd >= self.draft_rounds)
                          or (self.loop is not None and signal in LOOP.LOOP_SIGNALS)):
            # the loop's criteria (V, VAL, COV) are the agent's at once: the analysis has no further move for them
            return self.agent_edit(rnd, signal, detail, workdir, self._agent_carve(carve), closure_text, n_job)
        if self.loop is not None:
            self.loop.t = None          # a draft explores at the real size
        if signal == "DOMAIN_ALL_CRASHING" and self.last_plan:
            # every input of those deciding bytes crashed: the next leaves, not the same bytes
            self.avoid |= deciding_locations(self.last_plan)
        plan = self.next_probed(signal, carve, n_job, closure_text, workdir)
        try:
            if plan is None:
                plan, _env = materialize.analyse(self.target.directory, carve, n_job, avoid=self.avoid)
                self.alloc_sized = plan.get("alloc_sized") or []
        except materialize.NoTarget as e:
            raise RoundSignal("CARVE_NO_TARGET", str(e))
        except materialize.ExtentTooLarge as e:
            raise RoundSignal("CARVE_EXTENT_TOO_LARGE", str(e))
        except RuntimeError as e:
            # after an all-crashing round, the probe may still find bytes that decide
            plan = (self.probed(carve, None, n_job, closure_text, workdir)
                    if signal == "DOMAIN_ALL_CRASHING" and self.last_plan else None)
            if plan is None:
                # the analysis places no input: the domain agent's plan, where the gate passes it
                plan = self.domain_step(carve, None, n_job, closure_text, workdir, signal, detail)
            if plan is None:
                if self.edit and self.last is None:
                    # a partial carve: the state-only draft, and the agent places the input
                    return self.agent_edit(rnd, "CARVE_UNPLACED", str(e), workdir, self._agent_carve(carve),
                                           closure_text, n_job)
                raise RoundSignal("CARVE_UNPLACED", str(e))
        else:
            if signal == "DOMAIN_ALL_CRASHING" and not plan.get("probed"):
                plan = self.probed(carve, plan, n_job, closure_text, workdir) or plan
        # The object extent before the domain agent's plan, which does not carry the analysis's index the allocator
        # question keys on; an extent then leaves the domain agent out (domain_on). A plan that makes
        # a whole allocator block the sink object gives the solver a symbolic index over all of it.
        carve, plan = self.object_extent(rnd, carve, plan, n_job, signal, detail, workdir)
        if carve is None:
            return os.path.join(workdir, "__missing__")
        DG.carry(carve, plan)                 # widening and the gate build their plans on this one's layout
        if plan.get("domain_rule") != DG.RULE:
            plan = self.domain_step(carve, plan, n_job, closure_text, workdir, signal, detail) or plan
        plan = self.extend(carve, plan)
        if self.loop is not None and not plan.get("poc"):
            # the loop takes the PoC run's own values at the input locations, never a searched input
            got = LOOP.carved_poc(carve, plan, n_job)
            if got is not None:
                plan = dict(plan, poc=list(got))
        self.last_plan = plan
        if plan.get("parts") is not None:
            self.target.leaves = {"parts": plan["parts"], "leaves": plan.get("leaves"),
                                  "unresolved": plan.get("unresolved_leaves") or [],
                                  **({"rule": plan["domain_rule"]} if plan.get("domain_rule") else {})}
        if plan.get("poc"):
            # leaves: the captured values are the PoC run's, so they are the crashing input
            self.target.poc[n_job] = bytes(list(plan["poc"]) + [0] * (n_job - len(plan["poc"])))[:n_job]
        # The carve's redzone is a property of the target: recorded beside the carve for
        # every later phase (targetspec adopts it at import) and adopted here before derive.
        # An object extent's size, VP_S, is recorded and adopted the same way.
        rz = int(plan.get("rz") or 0)
        ext = plan.get("extent") or materialize.input_extent_record(carve) or {}
        cp = carve_plan_record(dict(plan, extent=ext) if ext else plan, getattr(self.target, "frontier", False))
        if cp and self.records_plan:
            write_text(os.path.join(self.target.directory, "carve_plan.json"), json.dumps(cp))
        car = DG.carry(carve, plan)
        if self.records_plan:
            try:                              # the agent's tools build their plans on it (DG.carried)
                write_text(os.path.join(self.target.directory, DG.CARRIED_FILE), json.dumps(car))
            except (TypeError, ValueError):
                pass
        if rz > engine.RZ:
            engine.adopt_rz(rz)
        self.target.object_extent = dict(ext)
        # Large regions are linked from region_<id>.bin beside the harness (an absolute
        # blob_dir, so the native build finds them from any cwd); small ones stay inline.
        blob_dir = os.path.abspath(workdir)
        if plan.get("domain_closure") is not None:
            closure_text = plan["domain_closure"]          # the domain agent's stubs (the reproduction loop)
        harness_c = materialize.emit_harness(carve, plan, closure_text, self._signature(),
                                             blob_dir=blob_dir)
        harness_c = WD.with_assumes(harness_c, plan.get("domain_assumes"))
        if self.loop_repeat(harness_c, signal):
            # the analysis's next draft is the one that just failed: the agent at once (loop.py)
            return self.agent_edit(rnd, signal, detail, workdir, carve, closure_text, n_job)
        materialize.write_region_blobs(carve, blob_dir)
        dst = os.path.join(workdir, "harness_agent.c")
        write_text(dst, harness_c)
        # The closure is the target's own; place it where the module includes it and beside
        # the harness, as a scripted round does, so this round compiles against it.
        place_closure(self.target, workdir, closure_text)
        self.last = harness_c
        self.g_drafts.append([harness_c, plan, bytes(self.target.poc_for(n_job) or b""), None])
        if self.edit and not self.g_on and agent_drafts():
            # the analysis's draft is a fact for the agent, who writes the harness
            note = SIGNALS[AGENT_DRAFTS] + (("\n\nTHE RELAXATION'S OWN FINDING ON THIS DRAFT: " + self.domain_note
                                             + " Repair the harness or the stubs so the PoC's values fail M through "
                                             "it; the input domain is derived from it once they do.")
                                            if self.domain_note else "")
            return self.agent_edit(rnd, AGENT_DRAFTS, note, workdir, self._agent_carve(carve),
                                   closure_text, n_job)
        return dst

    def domain_on(self, carve, plan):
        """Whether the domain agent chooses the input locations: VP_DOMAIN_AGENT=1, an agent that edits, and a
        target the probe can vary (no allocator object extent, synthesize.probed's own exclusion)."""
        return (((DG.enabled() and self.agent is not None and self.edit) or WD.enabled())
                and not carve.d.get("object_extent") and not (plan or {}).get("extent"))

    def domain_step(self, carve, plan, n_job, closure_text, workdir, signal, detail):
        """The plan on the domain agent's locations, the agent asked first where it has not been; None where the
        domain agent is off or its plan did not pass the gate (the analysis's plan stands)."""
        if not self.domain_on(carve, plan):
            return None
        if self.domain_rec is None:
            # the gated plan a run at another width recorded for this width: no agent is asked again
            got = DG.load_width(self.target, n_job)
            if got:
                # The plan was gated against the capture that recorded it; on another carve (the impact
                # re-capture records no calls) D1 says what it lacks, and the analysis's plan stands
                _bad = sorted(set(DG.d1(carve, [tuple(l) for l in got["locs"]])))
                if _bad:
                    print(f"  domain agent: the gated plan of {n_job} deciding byte(s) from the run at another width "
                          f"does not fit this carve ({'; '.join(_bad[:3])}); the analysis's plan stands", flush=True)
                    got = None
            if got:
                self.domain_rec = got
                print(f"  domain agent: the gated plan of {n_job} deciding byte(s) from the run at another width "
                      f"({', '.join(DG.label(tuple(l)) for l in got['locs'])})", flush=True)
        if self.domain_rec is None and WD.enabled():
            # the input domain by iterative relaxation from the PoC: the concrete reproduction, the dependency
            # analysis, then the agent relaxing one constraint a step
            w = self.domain_relax(carve, closure_text, workdir)
            self.domain_widen = {k: v for k, v in w.items() if k not in ("steps", "closure")}
            if w.get("ok"):
                self.domain_rec = {"ok": True, "locs": w["locs"], "source": w.get("rule") or WD.RULE,
                                   "held": w.get("held"), "assumes": list(w.get("assumes") or []),
                                   "closure": w.get("closure"),
                                   "steps": len(w.get("steps") or []), "last": w.get("last"),
                                   "assumptions": list(w.get("assumptions") or []),
                                   "checks": {"relaxation": f"the PoC's values fail M natively and on the held "
                                                            f"symbolic path; {len(w['locs'])} relaxed byte(s) decide "
                                                            f"it; the last run separates"}}
                print(f"  relaxation: {len(w['locs'])} deciding byte(s) "
                      f"({', '.join(DG.label(tuple(l)) for l in w['locs'][:12])}"
                      + (" ..." if len(w["locs"]) > 12 else "") + f"), {len(w.get('held') or [])} held", flush=True)
            elif w.get("build_error"):
                # the harness does not compile: a tool fault, so no plan and no marked width,
                # but the compiler's own text is exactly what the agent needs to repair the draft, and
                # the environment branch below cannot carry it because this rec has no groups
                self.domain_note = str(w.get("stop") or "")[:400]
                print(f"  relaxation: {w.get('stop')}", flush=True)
            elif w.get("environment") and w.get("groups"):
                # the harness, not the domain: the marked plan stands so the agent's harness is built on it, and the
                # diagnosis goes to the agent with the draft
                self.domain_note = str(w.get("stop") or "")[:400]
                self.domain_marked = [tuple(b) for g in w["groups"] for b in g["bytes"]]
                wm = len(self.domain_marked)
                if not wm:                           # a group carrying no byte is no plan at all
                    print(f"  relaxation: {w.get('stop')}; the marked plan names no byte; the analysis's plan "
                          f"stands", flush=True)
                    return None
                # A candidate's contract (extend.py, ImpactProposer) has its width fixed at the run's N,
                # since the vulnerability-space variables are shared, so it takes the same fallback as the
                # re-exec: a narrower plan at N, a wider one declined, and never a raise or a recorded width.
                if wm != n_job and (not width_may_move(n_job, wm) or getattr(self, "width_fixed", False)):
                    # Synthesis does not run again at this width (main guards on width_may_move too), so
                    # raising DOMAIN_WIDTH again ends the run at round 1 with an empty reason and no agent
                    # edit. The marked width is not a fixed point, so the raise stops here. Which fallback is
                    # safe depends on the direction, because plan_for's floor is n = max(n, len(locs)):
                    #   wm < n_job: the plan comes back declared at n_job with its wm parts all at
                    #     positions below it, so no guard is dead and emit_harness does not refuse.
                    #   wm > n_job: the floor would declare the plan at wm while the engine runs at
                    #     n_job, and the guards from n_job to wm would be dead.
                    #     There is no width left to move to, so the marked plan is declined and
                    #     the analysis's own plan stands, the same path as a marked plan naming no byte.
                    if wm < n_job:
                        print(f"  relaxation: {w.get('stop')}; the marked plan has {wm} deciding byte(s) and "
                              f"the run's input is {n_job}, and {_ran_again()}; taking "
                              f"the plan at N={n_job} rather than ending the run", flush=True)
                        return DG.plan_for(carve, self.domain_marked, n_job, plan or self.last_plan)
                    print(f"  relaxation: {w.get('stop')}; the marked plan has {wm} deciding byte(s), wider than "
                          f"the run's input {n_job}, and {_ran_again()}, so the width "
                          f"cannot move; the analysis's plan stands", flush=True)
                    return None
                if wm != n_job:
                    # the marked width wins: at n_job the draft would place wm bytes and declare n_job, and the
                    # guards past n_job are dead code inside a region the agent cannot edit.
                    #
                    # The record is how the new width reaches the runner, which reads this file's "n" and
                    # repoints every candidate's job to it, without consulting rec["ok"]. The file is one
                    # slot per target (save_width opens it "w"), so a write here discards a gate-admitted
                    # plan recorded for another width. In that case the marked plan is declined and the
                    # analysis's own plan stands. A plan at n_job is no fallback: plan_for raises n to
                    # len(locs), so it would come back at the marked width.
                    held = DG.held_width(self.target)
                    hn = int((held or {}).get("n") or 0)
                    if held and hn != wm and (held.get("rec") or {}).get("ok"):
                        print(f"  relaxation: {w.get('stop')}; the marked plan has {wm} deciding byte(s) and the "
                              f"run's input is {n_job}, but a gated plan of width {hn} is already recorded for "
                              f"this target; keeping that record, the analysis's plan stands", flush=True)
                        return None
                    DG.save_width(self.target, n_job,
                                  {"ok": False, "marked": True,
                                   "locs": [list(b) for b in self.domain_marked],
                                   "source": "the marked plan (the relaxation stopped on the environment)"})
                    raise RoundSignal("DOMAIN_WIDTH",
                                      f"the marked plan has {wm} deciding byte(s), the run's input {n_job}: "
                                      f"synthesis runs again at N={wm}")
                # below the mismatch branch: on that path the plan does NOT stand and the agent is not told,
                # the run ends instead, so this line may only be reached when the widths agree
                print(f"  relaxation: {w.get('stop')}; the marked plan stands and the agent is told", flush=True)
                return DG.plan_for(carve, self.domain_marked, wm, plan or self.last_plan)
            else:
                print(f"  relaxation: no domain ({w.get('stop')}); the analysis's plan stands", flush=True)
        if self.domain_rec is None and DG.enabled() and self.agent is not None and self.edit:
            try:
                self.domain_agent(carve, plan, n_job, closure_text, workdir, signal, detail)
            except Exception as e:                   # the domain step's own fault: the analysis's plan stands
                self.domain_rec = {"ok": False, "rounds": [], "error": f"{type(e).__name__}: {str(e)[:300]}"}
                print(f"  domain agent: not completed ({self.domain_rec['error']}); the analysis's plan stands",
                      flush=True)
        if (self.domain_rec or {}).get("ok"):
            if getattr(self, "width_fixed", False) and len(self.domain_rec["locs"]) > n_job:
                # Plan_for would declare it at its own width while the engine runs at n_job,
                # and a fixed width has nowhere to move, so the analysis's plan stands
                print(f"  the gated plan has {len(self.domain_rec['locs'])} deciding byte(s) and this contract's "
                      f"width is fixed at {n_job}; the analysis's plan stands", flush=True)
                return None
            self.domain_width(n_job)
            got = DG.plan_for(carve, [tuple(l) for l in self.domain_rec["locs"]], n_job, plan or self.last_plan)
            got["domain_assumes"] = list(self.domain_rec.get("assumes") or [])
            if self.domain_rec.get("closure") is not None:
                got["domain_closure"] = self.domain_rec["closure"]
            return got
        return None

    def domain_relax(self, carve, closure_text, workdir, base_text=None, tag="p"):
        """The input domain by iterative relaxation from the PoC (widen.relax): the agent relaxes where it can
        edit, and a step that adds locations the analysis did not mark runs the relaxation again on the wider list."""
        root = os.path.join(os.path.dirname(os.path.abspath(workdir)), "relax" if tag == "p" else "relax_" + tag)
        os.makedirs(root, exist_ok=True)
        agent = self.agent if (DG.enabled() and self.agent is not None and self.edit) else None
        if agent is not None:
            ok, _why = agent.ready()
            if not ok:
                agent = None
        facts_md = (self.loop.facts_md if self.loop is not None else "") or carve_facts(carve, None, b"")
        seconds = int(os.environ.get("VP_WIDEN_SECONDS") or 120)
        budget = int(os.environ.get("VP_WIDEN_BUDGET") or 1800)
        os.environ["VP_L_PHASE"] = "synthesis"
        # the analysis names its sources in the program's terms; the agent translates them into the run's terms and
        # the tool checks the translation against the carve
        enc = WD.encode(self.target, carve, os.path.join(root, "encoding"), agent=agent, facts_md=facts_md)
        variables = enc.get("variables") if enc.get("ok") else None
        self.domain_encoding = {k: v for k, v in enc.items() if k not in ("records", "reply_tail")}
        w = None
        for k in range(int(os.environ.get("VP_RELAX_PASSES") or 2)):
            w = WD.relax(self.target, carve, closure_text, os.path.join(root, f"{tag}{k + 1}"), seconds=seconds,
                         budget=budget, agent=agent, facts_md=facts_md, variables=variables, base_text=base_text)
            if agent is not None:
                self.unavailable, self.refused = agent.unavailable, agent.refused
                self.rate_limited = agent.rate_limited
            if w.get("ok") or not w.get("add"):
                break
            # the agent names locations the analysis did not mark: the marked list plus them, each its own variable
            variables = [{"kind": g["kind"], "line": g.get("line"), "bytes": g["bytes"],
                          "signed": g.get("signed"), "width": g.get("width")} for g in w.get("groups") or []]
            added = WD.variables_of([{"locations": w["add"]}])
            variables += [{"kind": "the agent's", "bytes": [b]} for v in added for b in v["bytes"]]
        if w.get("ok") and enc.get("assumption"):
            w.setdefault("assumptions", []).append(enc["assumption"])
        if w.get("ok"):
            v = WD.validate(self.target, carve, w.get("closure") or closure_text, w["relaxed"],
                            list(w.get("assumes") or []), [tuple(b) for g in w.get("groups") or []
                                                           for b in g["bytes"]], root, seconds)
            if v.get("ok"):
                w = dict(w, locs=v["locs"], assumes=v["assumes"], held_deciders=v.get("held_deciders"),
                         narrowing=v.get("narrowing"), checks=v.get("checks"))
            else:
                w = dict(w, ok=False, stop="the relaxed domain does not validate: " + v.get("message", "")[:300])
        write_text(os.path.join(root, "relax_domain.json"),
                   json.dumps({k: v for k, v in w.items() if k != "steps"}, indent=1, default=str))
        return w

    def domain_agent_widen(self, carve, closure_text, workdir, draft):
        """The agent updates the widening where it stopped without a domain (the agent works on
        the widening, not on reproducing the bug): the widening's trace as facts, the run_widening instrument, and up
        to VP_DOMAIN_ROUNDS updates (its variables and their order, a variable's range, the stubs), each rerun by
        widen.widen and its result validated by widen.validate. Sets self.domain_rec."""
        root = os.path.join(os.path.dirname(os.path.abspath(workdir)), "domain")
        os.makedirs(root, exist_ok=True)
        ok, why = self.agent.ready()
        if not ok:
            return
        contributing = [tuple(b) for g in draft.get("groups") or [] for b in g["bytes"]]
        facts_md = (self.loop.facts_md if self.loop is not None else "") or carve_facts(carve, None, b"")
        seconds = int(os.environ.get("VP_WIDEN_SECONDS") or 120)
        budget = int(os.environ.get("VP_WIDEN_BUDGET") or 1800)
        hist, rec = [], {"ok": False, "rounds": [], "source": "path widening, updated by the agent"}
        os.environ["VP_L_PHASE"] = "synthesis"
        cur, ctext, variables = draft, closure_text, None
        cpath = self.target.path("closure.h")
        for k in range(int(os.environ.get("VP_DOMAIN_ROUNDS") or 3)):
            d = os.path.join(root, f"r{k + 1}")
            os.makedirs(d, exist_ok=True)
            text = WD.update_prompt(self.target, facts_md, cur, hist)
            write_text(os.path.join(d, "prompt.txt"), text)
            reply = self.agent.answer(text, workdir)
            self.unavailable, self.refused = self.agent.unavailable, self.agent.refused
            self.rate_limited = self.agent.rate_limited
            if reply is None:
                break
            write_text(os.path.join(d, "reply.txt"), reply)
            got = WD.parse_update(reply)
            closure_new = extract_files(reply).get("closure.h")
            if got is None and closure_new is None:
                hist.append({"round": k + 1, "plan": "(no update)",
                             "validation": 'the reply holds no ```json block with "variables" and no closure.h'})
                continue
            if got is not None:
                variables = got
            if closure_new is not None:
                ctext = closure_new
            before = read_text(cpath) if os.path.exists(cpath) else None
            if ctext != closure_text:
                write_text(cpath, ctext)
            v = None
            try:
                w = WD.widen(self.target, carve, ctext, os.path.join(d, "widen"), seconds=seconds, budget=budget,
                             variables=variables)
                if w.get("ok"):
                    v = WD.validate(self.target, carve, ctext, w["released"], w.get("assumes_released") or [],
                                    contributing, d, seconds)
            finally:
                if ctext != closure_text:
                    if before is None:
                        os.remove(cpath)
                    else:
                        write_text(cpath, before)
            if v is not None:
                write_text(os.path.join(d, "validation.json"), json.dumps(v, indent=1, default=str))
            msg = v["message"] if v is not None else "no domain: " + str(w.get("stop"))
            plan = ("variables " + "; ".join(
                        "[" + ", ".join(DG.label(tuple(b)) for b in x["bytes"][:3]) + (" ..." if len(x["bytes"]) > 3
                        else "") + "]" + (f" within [{x['range'][0]}, {x['range'][1]}]" if x.get("range") else "")
                        for x in variables) if variables is not None else "the slice's variables")
            plan += ", closure changed" if ctext != closure_text else ""
            rec["rounds"].append({"round": k + 1, "variables": variables, "closure_changed": ctext != closure_text,
                                  "widening_ok": bool(w.get("ok")), "ok": bool(v and v["ok"]), "message": msg[:600]})
            print(f"  widening agent round {k + 1}: {plan[:200]} -- {msg[:200]}", flush=True)
            if v is not None and v["ok"]:
                rec.update(ok=True, locs=v["locs"], assumes=v["assumes"], held_deciders=v.get("held_deciders"),
                           narrowing=v.get("narrowing"), checks=v.get("checks"),
                           closure=ctext if ctext != closure_text else None, reply_tail=reply[-1500:])
                break
            hist.append({"round": k + 1, "plan": plan, "validation": msg})
            cur = w if v is None else dict(w, ok=False, stop=msg)
        self.domain_rec = rec
        write_text(os.path.join(root, "domain.json"), json.dumps(rec, indent=1, default=str))

    def domain_width(self, n_job):
        """A gated plan of another width than this run's N: recorded beside the target, and this run ends so that
        synthesis runs again at the plan's width (main re-executes it; the runner judges the candidates at it)."""
        w = len(self.domain_rec["locs"])
        if w != n_job:
            if w < n_job and (os.environ.get("VP_DOMAIN_REEXEC") or getattr(self, "width_fixed", False)):
                # this process is the re-exec, or the width is fixed, so raising again ends the run at
                # round 1 with an empty reason and no agent edit. The plan is narrower than the run's N,
                # so plan_for's floor declares it at n_job with every part below that and no guard is
                # dead. No save_width here: its record's "n" is what the runner repoints the candidates
                # to, and the width has not changed.
                why = ("this contract's width is fixed" if getattr(self, "width_fixed", False)
                       else _ran_again())
                print(f"  the domain agent's gated plan has {w} deciding byte(s), the run's input {n_job}, and "
                      f"{why}; taking it at N={n_job}", flush=True)
                return
            DG.save_width(self.target, n_job, self.domain_rec)
            raise RoundSignal("DOMAIN_WIDTH", f"the domain agent's gated plan has {w} deciding byte(s), the run's "
                                              f"input {n_job}: synthesis runs again at N={w}")

    def domain_redraft(self, carve, n_job, closure_text, workdir, signal, detail):
        """A derivation that finds the frozen domain wrong (every input crashing, the PoC not reproduced, no
        violation) sends it back to the domain agent once; a new plan that passes the gate is the harness agent's
        new draft, the agent's own edits shown beside it."""
        if self.domain_reruns >= 1 or not self.domain_on(carve, self.g_plan) or not (self.domain_rec or {}).get("ok"):
            return
        if not (DG.enabled() and self.agent is not None) or WD.enabled():
            return                                   # the domain agent is off, or the domain was reproduced: it stays
        self.domain_reruns += 1
        old = self.domain_rec.get("locs")
        try:
            self.domain_agent(carve, self.g_plan, n_job, closure_text, workdir, signal, detail)
        except Exception as e:                       # the frozen domain stays
            print(f"  domain agent: the rerun did not complete ({type(e).__name__}: {str(e)[:200]})", flush=True)
            return
        new = (self.domain_rec or {}).get("locs")
        if not self.domain_rec.get("ok") or new == old:
            return
        self.domain_width(n_job)
        plan = DG.plan_for(carve, [tuple(l) for l in new], n_job, self.g_plan)
        self.g_plan = self.last_plan = plan
        self.g_draft = materialize.emit_harness(carve, plan, closure_text, self._signature(),
                                                blob_dir=os.path.abspath(workdir))
        materialize.write_region_blobs(carve, os.path.abspath(workdir))
        self.target.poc[n_job] = self.g_poc = bytes(plan["poc"])[:n_job]
        self.g_ref = None
        self.target.leaves = {"parts": plan["parts"], "leaves": [], "unresolved": [], "rule": DG.RULE}
        if getattr(self, "g_dir", None):
            write_text(os.path.join(self.g_dir, "harness_draft.c"), self.g_draft)
        print(f"  domain agent: the derivation found the domain wrong ({signal}); the new plan passes the gate and "
              f"is the harness agent's draft", flush=True)

    def domain_agent(self, carve, plan, n_job, closure_text, workdir, signal=None, detail=None):
        """The patch-blind domain agent (VP_INPUT_PLAN), up to VP_DOMAIN_ROUNDS rounds, each plan checked by the gate
        (domain_gate.check). Sets self.domain_rec: {"ok", "locs", "gate", "rounds", ...}, kept beside the synthesis
        rounds (domain/domain.json). A plan that fails every round leaves the earlier record, or none."""
        root = os.path.join(os.path.dirname(os.path.abspath(workdir)), "domain")
        os.makedirs(root, exist_ok=True)
        ok, why = self.agent.ready()
        if not ok:
            return
        base = plan or self.last_plan
        locs_a = [l for l in sorted(deciding_locations(base), key=str) if len(l) == 2 and isinstance(l[1], int)
                  and (isinstance(l[0], int) or l[0] in carve.blocks or l[0] in carve.outs)] if base else []
        # the analysis's argument parts, byte by byte (deciding_locations names an argument, not its bytes)
        locs_a += [("arg", int(p_["index"]), int(p_.get("byte") or 0)) for p_ in (base or {}).get("parts") or []
                   if p_.get("kind") == "arg"]
        analysis = None
        if locs_a:
            try:
                ra = DG.check(self.target, carve, locs_a, len(locs_a), closure_text, os.path.join(root, "analysis"),
                              base)
                analysis = (", ".join(DG.label(l) for l in locs_a) + "\n" + DG.render(ra, locs_a))
            except Exception as e:
                analysis = ", ".join(DG.label(l) for l in locs_a) + f" (the gate could not run: {e})"
        if signal in DOMAIN_RERUN and (self.domain_rec or {}).get("ok"):
            analysis = ((analysis or "") + f"\nThe domain you chose before passed the gate, but the symbolic "
                        f"derivation on it ended {signal}: {str(detail or '')[:600]}").strip()
        facts_md = (self.loop.facts_md if self.loop is not None else "") or carve_facts(carve, None, b"")
        hist, rec = [], {"ok": False, "rounds": [], "analysis_locs": [list(l) for l in locs_a]}
        os.environ["VP_L_N"] = str(n_job)
        os.environ["VP_L_PHASE"] = "synthesis"
        for k in range(int(os.environ.get("VP_DOMAIN_ROUNDS") or 3)):
            d = os.path.join(root, f"r{self.domain_reruns}_{k + 1}")
            os.makedirs(d, exist_ok=True)
            text = DG.prompt(self.target, n_job, facts_md, analysis, hist)
            write_text(os.path.join(d, "prompt.txt"), text)
            reply = self.agent.answer(text, workdir)
            self.unavailable, self.refused = self.agent.unavailable, self.agent.refused
            self.rate_limited = self.agent.rate_limited
            if reply is None:
                break
            write_text(os.path.join(d, "reply.txt"), reply)
            locs = DG.parse(reply)
            if not locs:
                hist.append({"round": k + 1, "locs": [], "gate": 'FAIL: the reply holds no ```json block with '
                                                                  '"input_plan"'})
                continue
            try:
                res = DG.check(self.target, carve, locs, n_job, closure_text, os.path.join(d, "gate"), base)
            except Exception as e:
                res = {"ok": False, "checks": {}, "message": f"the gate could not run: {str(e)[:300]}"}
            gate = DG.render(res, locs)
            write_text(os.path.join(d, "gate.txt"), gate)
            rec["rounds"].append({"round": k + 1, "locs": [list(l) for l in locs], "ok": bool(res["ok"]),
                                  "message": res["message"][:600]})
            print(f"  domain agent round {k + 1}: " + ", ".join(DG.label(l) for l in locs) + " -- "
                  + ("the gate passes" if res["ok"] else res["message"][:160]), flush=True)
            if res["ok"]:
                rec.update(ok=True, locs=[list(l) for l in locs], checks={c: v["detail"] for c, v in
                                                                          res["checks"].items()},
                           reply_tail=reply[-1500:])
                break
            hist.append({"round": k + 1, "locs": locs, "gate": gate})
        if rec["ok"] or self.domain_rec is None:
            self.domain_rec = rec
        else:
            self.domain_rec = dict(self.domain_rec, rerun_failed=rec["rounds"])
        write_text(os.path.join(root, "domain.json"), json.dumps(self.domain_rec, indent=1, default=str))

    def next_probed(self, signal, carve, n_job, closure_text, workdir):
        """After a failed round over the probe's bytes (no violation within the limit, say):
        those bytes are spent, and the probe's next ones come before the analysis's plan, which
        an earlier round already found all-crashing. None where the last plan was not probed
        or the probe has no other byte."""
        if not signal or not (self.last_plan or {}).get("probed"):
            return None
        self.avoid |= deciding_locations(self.last_plan)
        return self.probed(carve, None, n_job, closure_text, workdir)

    def frontier_on(self, carve, scores, workdir):
        """Whether to turn the frontier on (stubs.redirect_frontier) and probe again: the probe
        found no byte some values of which return cleanly, but values on which M does not fail
        that fault, and the PoC run never reached some callee F's capture wrapped. The target
        keeps it for every later phase (carve_plan.json). Patch-blind: the carve and the probe
        of the vulnerable program."""
        t = getattr(self, "target", None)
        if t is None or getattr(t, "frontier", False) or not scores:
            return False
        if any(s[1] > 0 for s in scores.values()) or not any(s[3] > 0 for s in scores.values()):
            return False
        names = stubs.frontier_callees(carve.d)
        if not names:
            return False
        t.frontier = True
        print("  probe: no probed value returns cleanly and some fault past the PoC run's calls; "
              "the frontier ends the path at a call the PoC run never reached (%s)"
              % ", ".join(names[:6]), flush=True)
        return True

    def probed(self, carve, plan, n_job, closure_text, workdir):
        """After a round in which every input crashed: where the next plan's deciding bytes
        never change the outcome natively, the carved bytes whose values do. Each carved byte
        (pointer words aside) is varied alone over a fixed set of values from the PoC's
        state, natively through the same harness and the vulnerable module; a byte is a
        candidate when some values fail M and others return cleanly. Patch-blind: the
        carve and the vulnerable program only. Returns a plan, or None to keep `plan`."""
        if os.environ.get("VP_NO_PROBE") or carve.d.get("object_extent") or (plan or {}).get("extent"):
            return None
        # what decides how the harness places the object (a local sink) carries over
        base = {k: v for k, v in (plan or self.last_plan or {}).items()
                if k in ("layout", "oracle", "sink_local", "reads_through", "local_size", "global_bytes")}
        if self.probe_scores is None:
            try:
                self.probe_scores = probe_bytes(self.target, carve, closure_text, self._signature(),
                                                os.path.join(workdir, "probe_bytes" + (
                                                    "_frontier" if getattr(self.target, "frontier", False)
                                                    else "")), base)
            except Exception as e:                 # a probe that cannot run leaves the plan
                print(f"  probe: not run ({str(e)[:160]})", flush=True)
                self.probe_scores = {}
        scores = {l: (tuple(s) + (0, 0, 0))[:4] if isinstance(s, (tuple, list)) else (s, 0, 0, 0)
                  for l, s in (self.probe_scores or {}).items()}
        if self.frontier_on(carve, scores, workdir):
            # the values that keep M from failing ran on past what the PoC run recorded and
            # faulted there: with the frontier on they end at that call, and the probe runs again
            self.probe_scores = None
            return self.probed(carve, plan, n_job, closure_text, workdir)
        if not scores:
            return None
        if plan is not None:
            locs = deciding_locations(plan)
            if not locs or not all(isinstance(l[0], int) or l[0] in carve.blocks or l[0] in carve.outs
                                   for l in locs):
                return None                    # arguments or callee returns: not probed
        # an integer that sizes an allocation in F is concretized by the engine to one value
        sized = {(r, o + k) for r, o, w in (plan or {}).get("alloc_sized") or getattr(self, "alloc_sized", [])
                 for k in range(w)}
        free = [l for l in scores if l not in self.avoid and l not in sized]
        if plan is not None:
            # the plan's bytes do decide, at least as evenly as any probed byte: the plan stays
            best = max((scores.get(l, (0,))[0] for l in locs), default=0)
            if best > 0 and best >= max((scores[l][0] for l in free), default=0):
                return None
        # the carved regions within PROBE_REGION first, as the probe had them; a large region's
        # windows and the replay's blocks and outputs only where none of those decides
        # (a length byte is kept rather than a byte of the string it measures)
        small = lambda l: isinstance(l[0], int) and carve.size(l[0]) <= PROBE_REGION
        pick = []
        for tier in (True, False):
            pick = sorted((l for l in free if scores[l][0] > 0 and small(l) == tier),
                          key=lambda l: (-scores[l][0], _loc_key(l)))[:int(n_job)]
            if pick:
                break
        if not pick:
            # no byte both fails M and returns cleanly on probe values: the bytes on which only
            # the PoC's own value fails M and some other value returns cleanly; first the bytes
            # whose clean runs went furthest (the most checked accesses), the least perturbed run
            pick = sorted((l for l in free if scores[l][1] > 0),
                          key=lambda l: (-scores[l][2], _loc_key(l)))[:int(n_job)]
        if not pick:
            return None
        new = probed_plan(base, carve, pick, n_job)
        print("  probe: " + new["reason"], flush=True)
        return new

    def _agent_carve(self, carve):
        """The carve an agent round checks and derives against: the one the drafts were emitted from. Where an
        earlier round split the reported block to its object extent (object_extent), the sink object is laid down
        apart from the block, so C1's pointer words into it are read against the split carve."""
        import materialize
        if getattr(self, "extent_split", False) and carve.d.get("object_extent") and not carve.d.get("split"):
            return materialize.split_carve(carve)
        return carve

    # ------------------------------------------------------------ the agent edits the draft
    def agent_edit(self, rnd, signal, detail, workdir, carve, closure_text, n_job):
        """One agent round: the draft, the PoC run's facts, every candidate's patch and the failed check go to
        the agent (the existing interface, self.agent.answer); its harness is checked (harness_check: C1-C3
        and the domain lock) before derivation, whose validation is C4. A failed check is the next round's
        signal (HARNESS_CHECK_FAILED). F, M, the target object and the domain's input locations are the
        analysis's: the agent may widen the domain, never narrow it."""
        import harness_check as hc
        if not self.g_on:
            self.g_on = True
            if self.last is None or signal == "CARVE_UNPLACED" and self.last_plan is None:
                self.g_plan = state_only_plan(carve, n_job)
                self.g_draft = materialize.emit_harness(carve, self.g_plan, closure_text, self._signature(),
                                                        blob_dir=os.path.abspath(workdir))
                materialize.write_region_blobs(carve, os.path.abspath(workdir))
                self.target.poc[n_job] = bytes(n_job)
                self.last_plan = self.g_plan
            else:
                # the latest draft on which the PoC reproduced (an all-crashing domain, say), else the last
                pick = next((d for d in reversed(self.g_drafts) if d[3] not in G_POC_FAILED), None) \
                    or (self.g_drafts[-1] if self.g_drafts else None)
                if pick is not None:
                    self.g_draft, self.g_plan = pick[0], pick[1]
                    if pick[2]:
                        self.target.poc[n_job] = pick[2]
                else:
                    self.g_draft, self.g_plan = self.last, self.last_plan
            self.g_poc = bytes(self.target.poc_for(n_job) or bytes(n_job))
            self.g_dir = os.path.join(os.path.dirname(os.path.abspath(workdir)), "agent_edit")
            os.makedirs(self.g_dir, exist_ok=True)
            write_text(os.path.join(self.g_dir, "harness_draft.c"), self.g_draft)
            print(f"  agent edit: " + ("the agent drafts the harness from the facts and the analysis's draft"
                                        if signal == AGENT_DRAFTS else f"the draft fails ({signal}); the agent edits it")
                  + f", up to {self.g_max} round(s)", flush=True)
        if self.g_rounds >= self.g_max:
            raise RoundSignal("SYNTHESIS_BUDGET_EXHAUSTED", f"the agent's {self.g_max} edit round(s) are spent")
        if signal:
            self.g_hist.append({"round": rnd, "signal": signal, "detail": detail})
        ok, why = self.agent.ready()
        if not ok:
            self.unavailable = f"[agent error] {why}"
            return os.path.join(workdir, "__missing__")
        if self.g_rounds == 0 and not self.g_requests:
            # A call the draft itself replays at a recorded value that reads the domain and decides the
            # vulnerability is asked for a summary from the first round, not after a round that kept the replay
            try:
                if self.g_ref is None:
                    self.g_ref = hc.run_native(self.target, self.g_draft, n_job, [self.g_poc, hc.perturbed(self.g_poc)],
                                               os.path.join(self.g_dir, "draft_check"), carve, past_assume=True)
                reqs = hc.draft_requests(self.target, carve, self.g_draft, self.g_ref, self.g_dir)
            except Exception as e:                   # the draft's own request never blocks the round
                reqs = []
                print(f"  draft check: the summary requests could not be read ({type(e).__name__}: {str(e)[:120]})",
                      flush=True)
            if reqs:
                self.g_requests = reqs
                for r in reqs:
                    self.g_named.setdefault(r["callee"], 0)      # named by the draft's check (harness_check.named_at)
                if self.loop is not None:
                    self.loop.summary_requests = list(reqs)
                print(f"  draft check: {len(reqs)} replayed call(s) read the domain and decide the vulnerability "
                      f"({', '.join(r['callee'] for r in reqs)}): a summary is asked from round 1 (CALL SUMMARY)",
                      flush=True)
        if self.loop is not None:
            prompt = LOOP.prompt(self.target, self.loop, self.g_draft, self.g_prev, None, closure_text, signal, detail,
                                 self.loop.history_lines())
            os.environ["VP_L_N"] = str(n_job)          # the agent's klee instrument builds at this length
            os.environ["VP_L_FACTS"] = os.path.join(self.loop.root, "facts", "facts.json")
            os.environ["VP_L_DRAFT"] = os.path.join(self.g_dir, "harness_draft.c")   # check_harness's reference
            write_text(os.path.join(self.g_dir, "closure_draft.h"), closure_text or "")
            os.environ["VP_L_DRAFT_CLOSURE"] = os.path.join(self.g_dir, "closure_draft.h")
            os.environ["VP_L_POC"] = bytes(self.g_poc or b"").hex()      # check_harness's PoC
            os.environ["VP_L_PHASE"] = "synthesis"
            os.environ["VP_L_STATE_BOUND"] = "1" if self.loop.other_seen() else "0"   # check_harness's state_bound
            held_p = os.path.join(self.loop.dir, "held.json")
            os.makedirs(self.loop.dir, exist_ok=True)
            write_text(held_p, json.dumps({"fns": sorted(self.loop.held_fns), "ids": sorted(self.loop.held_ids),
                                           "facts": self.loop.facts or {}}, default=str))
            os.environ["VP_L_HELD"] = held_p          # the agent's check_harness runs NO-TOUCH and BOUND with it
            # the markers the prompt showed, for the instruments (phase1_tools._place) to put the data back
            os.makedirs(self.loop.dir, exist_ok=True)
            os.environ["VP_L_ELIDED"] = os.path.join(self.loop.dir, "elided.json")
            write_text(os.environ["VP_L_ELIDED"], json.dumps(self.loop.elided))
        else:
            prompt = guided_prompt(self.target, carve, self.g_draft, self.g_plan, self.g_poc, n_job, signal, detail,
                                   self.g_prev, self.g_hist[:-1], closure_text, requests=self.g_requests)
        self.g_rounds += 1
        if getattr(self, "g_timed_out", False):
            prompt = TIMEOUT_NOTE + prompt
        os.environ["VP_L_ROUND"] = str(rnd + 1)
        reply = self.agent.answer(prompt, workdir)
        self.g_tool_calls = tool_calls_of(os.path.join(workdir, "tools"), rnd + 1)
        self.g_timed_out = bool(reply and reply.startswith("[agent timed out]"))
        self.unavailable, self.refused = self.agent.unavailable, self.agent.refused
        self.rate_limited = self.agent.rate_limited
        if reply is None:
            return os.path.join(workdir, "__missing__")
        code = extract_files(reply).get("harness.c")
        if code is not None and self.loop is not None:
            left = LOOP.shown_left_out(code, self.loop.elided)
            if left:
                print(f"  elision: {len(left[0])} shown line(s) of recorded data the reply left out before its S1 marker "
                      f"were put back after `{left[1].strip()[:60]}`", flush=True)
            code = LOOP.restore(code, self.loop.elided)  # the draft's recorded data the prompt showed by markers
        rd = os.path.join(self.g_dir, f"round{rnd + 1}")
        os.makedirs(rd, exist_ok=True)
        write_text(os.path.join(rd, "prompt.txt"), prompt)
        write_text(os.path.join(rd, "reply.txt"), reply)
        self.transcript.append({"round": rnd + 1, "signal": signal, "question": "edit", "prompt_bytes": len(prompt),
                                "got_code": bool(code), "reply_tail": reply[-300:]})
        if code is None:
            raise RoundSignal(hc.SIGNAL, "the reply holds no ```c block named /* harness.c */")
        code = code if code.endswith("\n") else code + "\n"
        closure_new = extract_files(reply).get("closure.h")
        code = hc.without_tool_bounds(carve, self.g_draft, code)      # the tool's own lines, placed back below
        write_text(os.path.join(rd, "harness.c"), code)
        write_text(os.path.join(rd, "harness.diff"), harness_diff(self.g_draft, code)
                   + (harness_diff(closure_text, closure_new) if closure_new is not None else ""))
        try:
            if self.g_ref is None:
                # the draft's own entry state, under the draft's closure (the reference for C1 and the domain)
                self.g_ref = hc.run_native(self.target, self.g_draft, n_job, [self.g_poc, hc.perturbed(self.g_poc)],
                                           os.path.join(self.g_dir, "draft_check"), carve, past_assume=True)
            if closure_new is not None:
                place_closure(self.target, workdir, closure_new)
            # the loop: a callee the module defines may leave the replay (a replay drop), so its own code runs
            ck = ({"checked": LOOP.replay_checked(self.g_draft, self.loop.index,
                                                      hc.own_code_names(self.target, closure_text, closure_new))}
                  if self.loop is not None and self.loop.index is not None else {})
            res = hc.check(self.target, carve, self.g_draft, code, self.g_poc, n_job, rd, ref_blocks=self.g_ref,
                           f_idents=f_identifiers(self.target), draft_closure=closure_text, agent_closure=closure_new,
                           state_bound=bool(self.loop is not None and self.loop.other_seen()),
                           named=self.g_named, requests=self.g_requests,
                           shown=(self.loop.elided or {}).get(LOOP.SHOWN) if self.loop is not None else None, **ck)
        except Exception as e:                       # a checker fault is a failed check, never a pass
            res = {"ok": False, "message": f"C1: the check could not run: {str(e)[:300]}"}
        if self.loop is not None:
            self.loop.advice = list(res.get("advice") or [])
            res = self.loop_checks(res, code, closure_text, closure_new, rd, rnd, n_job)
        # a replayed callee C2 named for a summary: the request goes to the next prompt, the name to every later
        # check, which refuses its replay before anything else
        for r in res.get("summary_requests") or []:
            if r.get("callee") and r.get("callee") != "?":
                self.g_named.setdefault(r["callee"], rnd + 1)
        if res.get("summary_requests"):
            self.g_requests = list(res["summary_requests"])
        if self.loop is not None:
            self.loop.summary_requests = list(self.g_requests)
        tb = (res.get("domain") or {}).get("tool_bounds") or [] if res.get("ok") else []
        if tb:
            # a location the agent made symbolic keeps the bound the analysis recorded for it
            try:
                code = hc.with_tool_bounds(code, tb)
            except Exception as e:
                res = dict(res, ok=False, message="DOMAIN: the tool bounds a location this harness makes symbolic "
                           f"({tb[0]['line'].strip()[:200]}) and could not place the line ({str(e)[:120]}); keep "
                           "vp_harness_setup and the draft's names for the carved regions")
            else:
                write_text(os.path.join(rd, "harness.c"), code)
                self.tool_bounds = [dict(b, round=rnd + 1) for b in tb]
                for b in tb:
                    print(f"  tool bound round {rnd + 1}: region {b['region']} offset {b['off']} ({b['width']} "
                          f"byte(s)), made symbolic by the agent, holds at most {b['max']} "
                          f"({b.get('rule', 'count')} bound carried from the analysis)", flush=True)
        if not res.get("ok") and closure_new is not None:
            place_closure(self.target, workdir, closure_text)      # back to the draft's closure
        self.g_ref = res.get("ref_blocks") or self.g_ref
        write_text(os.path.join(rd, "check.json"),
                   json.dumps({k: v for k, v in res.items() if k != "ref_blocks"}, indent=1, default=str))
        self.g_log.append({"round": rnd + 1, "ok": bool(res.get("ok")), "message": (res.get("message") or "")[:400],
                           "tool_calls": getattr(self, "g_tool_calls", None)})
        self.g_prev = code
        if not res.get("ok"):
            print(f"  agent edit round {rnd + 1}: {hc.SIGNAL} -- {(res.get('message') or '')[:160]}", flush=True)
            if self.loop is not None:
                self.loop.rounds.append({"round": rnd + 1, "agent": True, "signal": hc.SIGNAL,
                                         "detail": (res.get("message") or "")[:300], "c4": False, "t": None})
            raise RoundSignal(hc.SIGNAL, res.get("message") or "a check failed")
        print(f"  agent edit round {rnd + 1}: C1-C3 and the domain lock pass "
              f"({len(res.get('additions') or [])} addition(s), domain widened by "
              f"{(res.get('domain') or {}).get('widened', 0)}); derivation checks C4", flush=True)
        poc_a = hc.declared_poc(code)
        # in the loop the PoC may also give the objects the harness makes symbolic, laid out after the input
        if poc_a and (len(poc_a) == n_job or self.loop is not None and len(poc_a) > n_job):
            self.target.poc[n_job] = poc_a
        dst = os.path.join(workdir, "harness_agent.c")
        write_text(dst, code)
        place_closure(self.target, workdir, closure_new if closure_new is not None else closure_text)
        self.last = code
        if WD.enabled() and self.domain_marked and not (self.domain_rec or {}).get("ok"):
            # harness synthesis and the relaxation are one loop: the harness just admitted is the
            # one the relaxation runs on, so a repair the agent made reaches the concrete step and the widening
            try:
                w = self.domain_relax(self._agent_carve(carve), closure_new if closure_new is not None else
                                      closure_text, workdir, base_text=code, tag=f"r{rnd + 1}")
            except Exception as e:
                w = {"ok": False, "stop": f"{type(e).__name__}: {str(e)[:200]}"}
            if w.get("ok"):
                self.domain_rec = {"ok": True, "locs": w["locs"], "source": (w.get("rule") or WD.RULE52)
                                   + " (on the agent's harness)", "held": w.get("held"),
                                   "assumes": list(w.get("assumes") or []), "closure": w.get("closure"),
                                   "steps": len(w.get("steps") or []), "last": w.get("last"),
                                   "checks": {"relaxation": f"on the harness of round {rnd + 1}: the PoC's values "
                                                            f"fail M natively and on the held symbolic path; "
                                                            f"{len(w['locs'])} relaxed byte(s) decide it; the last "
                                                            f"run separates"}}
                print(f"  relaxation on the agent's harness: {len(w['locs'])} deciding byte(s)", flush=True)
                self.domain_width(n_job)             # a width of its own re-execs synthesis at it
                asm = list(w.get("assumes") or [])
                if asm:                              # the domain's own windows, added by the tool after the checks
                    code = WD.with_assumes(code, asm)
                    write_text(dst, code)
                    self.last = code
            else:
                self.domain_note = str(w.get("stop") or "")[:400]
                print(f"  relaxation on the agent's harness: no domain ({w.get('stop')})", flush=True)
        adds = res.get("additions") or []
        self.g_admit = {"round": rnd + 1, "dir": rd,
                        "checks": {"C1": "pass", "C2": "pass", "C3": "pass", "domain": "pass (widened by %d)"
                                   % (res.get("domain") or {}).get("widened", 0), "C4": "derivation"},
                        "additions": adds, "concrete_additions": sum(1 for a in adds if not a.get("symbolic")),
                        "agent_stubs": sorted(hc.defined_functions(code) - hc.defined_functions(self.g_draft)),
                        "closure_edited": closure_new is not None, "evidence": res.get("evidence")}
        return dst

    def offset_bound(self, rnd, n_job, workdir):
        """VAL failed on an input whose access KLEE places at the target object plus an offset read from the
        domain, past the guard page where M's check sees it. The tool bounds that offset at the guard page and
        the same harness runs again with no agent round, since the domain lock admits no such assume from the
        agent. The harness path, or None where the round's failure is not of this kind."""
        root = os.path.dirname(os.path.abspath(workdir))
        try:
            m = re.search(r"#\s*define\s+VP_RZ\s+(\d+)", self.last)
            why = []
            rules = WD.offset_rules(os.path.join(root, f"round{rnd}"), WD._object_extent(self.target),
                                    int(m.group(1)) if m else materialize._vp_rz(), n_job, bytes(self.g_poc or b""), why)
            rules = [r for r in rules if r["assume"] not in self.last]
            if not rules:
                seen = sorted(set(why))
                print(f"  offset bound: no rule from round {rnd}'s unconfirmed input(s)"
                      + (": " + "; ".join(seen)[:400] if seen else ""), flush=True)
                return None
            code, draft = WD.with_rules(self.last, rules), WD.with_rules(self.g_draft, rules)
        except Exception as e:
            print(f"  offset bound: not derived ({type(e).__name__}: {str(e)[:160]})", flush=True)
            return None
        self.g_draft, self.g_prev, self.last = draft, code, code
        write_text(os.path.join(self.g_dir, "harness_draft.c"), draft)
        self.offset_rules = getattr(self, "offset_rules", []) + [dict(r, round=rnd + 1) for r in rules]
        self.g_log.append({"round": rnd + 1, "ok": True, "tool_calls": None,
                           "message": "the tool's offset bound: " + "; ".join(r["assume"] for r in rules)[:340]})
        if self.g_admit:
            self.g_admit = dict(self.g_admit, round=rnd + 1)     # the agent's harness, with the tool's bound
        if self.loop is not None:
            self.loop.edits[rnd + 1] = list(self.loop.edits.get(rnd) or []) + [
                {"kind": "offset bound", "at": [r["assume"] for r in rules]}]
            self.loop.locs[rnd + 1] = self.loop.locs.get(rnd)
        for r in rules:
            print(f"  offset bound round {rnd + 1}: the tool keeps the access within the object's guard page, "
                  f"klee_assume({r['assume']}) over domain byte(s) {', '.join(map(str, r['bytes']))} "
                  f"({r['ktest']} of round {rnd}); the same harness runs again", flush=True)
        dst = os.path.join(workdir, "harness_agent.c")
        write_text(dst, code)
        return dst

    def loop_repeat(self, harness_c, signal):
        """In the loop, with the agent on: the draft the analysis would emit is the previous draft, and that one
        failed, so another draft round could only repeat it."""
        return bool(self.loop is not None and self.edit and self.g_drafts and self.g_drafts[-1][0] == harness_c
                    and (signal in G_TRIGGERS or signal in LOOP.LOOP_SIGNALS))

    def loop_checks(self, res, code, closure_text, closure_new, rd, rnd, n_job):
        """The loop's checks on top of harness_check's (NO-TOUCH, no invented value, BOUND), the edit's kinds,
        and the bound value t the round explores at (None: the real size)."""
        import harness_check as hc
        st = self.loop
        extra = LOOP.no_touch(self.g_draft, code, closure_text, closure_new, st.held_fns, st.held_ids,
                              self.target.function)
        extra += LOOP.invented(res)
        extra += LOOP.lock_hint(res)
        bf, t, brec = LOOP.bound_rules(code, os.path.join(rd, "harness.c"), st, self.target, n_job,
                                       os.path.join(rd, "bound"))
        extra += bf
        st.t, st.bound = t, brec
        if extra:
            items = [x for x in (res.get("message") or "").split("; ") if x and not x.startswith("and ")] + extra
            more = len(items) - hc.MAX_ITEMS
            res = dict(res, ok=False, loop_failures=extra,
                       message="; ".join(items[:hc.MAX_ITEMS]) + (f"; and {more} more" if more > 0 else ""))
        edits = LOOP.classify(res, self.g_draft, code, closure_new, st.prev_locs, t)
        st.edits[rnd + 1] = edits
        write_text(os.path.join(rd, "edits.json"), json.dumps(edits, indent=1, default=str))
        if res.get("ok"):
            st.prev_locs = (res.get("domain") or {}).get("agent_at")
            st.locs[rnd + 1] = st.prev_locs
        return res

    def provenance(self, admitted_round):
        """The contract's provenance: "analysis" (the draft as emitted), or the agent's edit, labelled by
        whether synthesis showed it the candidates' diffs. It is patch-blind unless VP_SYNTH_PATCHES=1, and the
        label says which, since the contract rests on it."""
        u = usage_totals(self.usage)
        out = {"kind": "analysis", "agent_rounds": self.g_rounds, "agent_calls": u["calls"],
               "cost_usd": u["cost_usd"], "checks_log": self.g_log}
        if getattr(self, "domain_widen", None) is not None:
            out["domain_widening"] = self.domain_widen
        if getattr(self, "offset_rules", None):
            out["offset_bounds"] = self.offset_rules
        if getattr(self, "tool_bounds", None):
            out["carried_bounds"] = self.tool_bounds
        try:
            import questions
            out["questions"] = questions.answers()
            out["questions_summary"] = questions.summary(out["questions"])
        except Exception:
            pass
        if self.domain_rec is not None:
            # the domain's own record: the domain agent's locations and the gate's reading, or why the analysis's
            # plan stood (the contract states the domain it holds under)
            out["domain"] = {k: v for k, v in self.domain_rec.items() if k != "reply_tail"}
        if self.g_admit and self.g_admit["round"] == admitted_round:
            out.update(kind=("agent-edited (saw patches)" if synth_patches_on() else
                             "agent-edited (patch-blind)"), round=admitted_round, checks=self.g_admit["checks"],
                       additions=self.g_admit["additions"][:40], concrete_additions=self.g_admit["concrete_additions"],
                       agent_stubs=self.g_admit["agent_stubs"])
            ev = self.g_admit.get("evidence") or {}
            if ev.get("range") or ev.get("replay"):
                out["evidence"] = ev            # the program source the agent cited for its bounds (evidence.py)
        return out

    # carve_plan.json is C_vul's record; a proposer for the impact extension C leaves it as is.
    records_plan = True

    def extend(self, carve, plan):
        """The plan the harness is emitted from; C_vul's as analysed."""
        return plan

    def object_extent(self, rnd, carve, plan, n_job, signal, detail, workdir):
        """(carve, plan) with the object of the program's own allocator that the faulting access
        indexes as the sink object, where allocator.json and the carve establish one, else as
        given; (None, plan) where the agent gives no answer. Raises RoundSignal:
        CARVE_NEEDS_EXTENT where the capture has to evaluate allocator.json first,
        EXTENT_REJECTED where what the program measured fails validation. A "no" whose round
        did not reproduce the report (allocator.REFUTES_NO) is asked once more, with that result."""
        import allocator
        tdir = self.target.directory
        move, rec = allocator.step(carve, plan, tdir, rejected=(signal == "EXTENT_REJECTED"),
                                   refuted=(signal in allocator.REFUTES_NO))
        if move == "ask":
            rec = self.ask_allocator(rnd, carve, plan, rec, signal, detail, workdir)
            if rec is None:
                return None, plan
            if (rec["custom_allocator"] is False and not rec.get("refuted")
                    and allocator.contradiction(carve, plan) and allocator.asks(carve, plan)):
                # A "no" the carve contradicts is asked once more, with the contradiction stated
                rec = self.ask_allocator(rnd, carve, plan, rec, signal, detail, workdir)
                if rec is None:
                    return None, plan
            move = "recapture" if rec["custom_allocator"] else "block"
        if move == "block":
            return carve, plan
        if move == "recapture":
            raise RoundSignal("CARVE_NEEDS_EXTENT", (
                f"allocator.json says the {self._block_size(carve)}-byte block is the program's "
                f"own allocator's; capture again so the program evaluates {rec['pointer']} and "
                f"{rec['size']} on the carved call"))
        why = materialize.extent_rejection(carve, plan)
        if why:
            if rec is not None and rec.get("refused") != why:
                allocator.save(tdir, dict(rec, refused=why))       # kept for the next question
            raise RoundSignal("EXTENT_REJECTED", why)
        carve = materialize.split_carve(carve)
        self.extent_split = True            # the drafts are emitted from the split carve; the agent's rounds use it too
        plan, _env = materialize.analyse(tdir, carve, n_job)
        return carve, plan

    def ask_allocator(self, rnd, carve, plan, rec, signal, detail, workdir):
        """The agent's answer to whether the reported block is the program's own allocator's,
        written to allocator.json, or None where the agent gives none. `rec` is allocator.json
        as it stands; a refused answer in it is carried into the new one's history."""
        import allocator
        if self.agent is None:
            self.unavailable = ("[agent error] no agent to ask whether the reported block is the "
                                "program's own allocator's")
            return None
        ok, why = self.agent.ready()
        if not ok:
            self.unavailable = f"[agent error] {why}"
            return None
        exposed = blind.exposed(self.target, self.agent.readable_roots(workdir)
                                + self.agent.instrument_roots(workdir))
        if exposed:
            raise blind.CandidateVisible(exposed)
        earlier = list((rec or {}).get("rejected") or [])
        if rec and rec.get("refused"):
            earlier.append({"pointer": rec.get("pointer"), "size": rec.get("size"),
                            "evidence": rec.get("evidence"), "why": rec["refused"]})
        said_no = bool(rec) and rec["custom_allocator"] is False
        refuted = said_no and signal in allocator.REFUTES_NO
        # The carve itself contradicts a "no" (another object of F's in the block before the array)
        contra = (allocator.contradiction(carve, plan)
                  if said_no and not refuted and not rec.get("refuted") else None)
        if refuted or contra:
            # the "no" did not reproduce the report, or does not fit the carve: asked once more, with that result
            earlier.append({"custom_allocator": False, "evidence": rec.get("evidence"),
                            "why": allocator.REFUTED_WHY if refuted else contra})
        refused = ((signal, SIGNALS[signal], detail, earlier) if signal == "EXTENT_REJECTED"
                   else (signal, allocator.REFUTED_WHY, detail, earlier) if refuted
                   else (allocator.CONTRADICTS, contra, "the carve's argument and index records", earlier)
                   if contra else None)
        prompt = self.allocator_prompt(carve, plan, refused)
        reply = self.agent.answer(prompt, workdir)
        self.unavailable, self.refused = self.agent.unavailable, self.agent.refused
        self.rate_limited = self.agent.rate_limited
        if reply is None:
            return None
        ans, why = allocator.parse(reply)
        self.transcript.append({"round": rnd + 1, "signal": signal, "question": "allocator",
                                "prompt_bytes": len(prompt), "answer": ans, "why": why,
                                "reply_tail": reply[-300:]})
        if ans is None:
            raise RoundSignal("EXTENT_REJECTED", f"the reply to the allocator question is not an "
                                                 f"answer: {why}")
        # The evidence is a citation the tree resolves, as every bound's is (evidence.resolve)
        import evidence as EV
        _files = EV.tree_files(self.target, (".c", ".cc", ".cpp", ".h"))
        cite_why = allocator.citation_fault(ans, (lambda c: EV.resolve(self.target, c, _files)) if _files else None)
        if cite_why:
            self.transcript[-1]["why"] = cite_why
            raise RoundSignal("EXTENT_REJECTED", f"the answer to the allocator question is not accepted: {cite_why}")
        ix = plan["index"]
        ans["asked"] = {"function": self.target.function, "block_size": self._block_size(carve),
                        "array_base_off": ix["array_base_off"], "stride": ix["stride"]}
        if earlier:
            ans["rejected"] = earlier
        if refuted or contra or (rec or {}).get("refuted"):
            ans["refuted"] = (rec or {}).get("refuted") or (
                {"signal": signal, "detail": detail[:400]} if refuted
                else {"signal": allocator.CONTRADICTS, "detail": contra[:400]})
        allocator.save(self.target.directory, ans)
        return ans

    def allocator_prompt(self, carve, plan, refused):
        """The allocator question for this target, from its module, crash report and plan."""
        import allocator
        t = self.target
        frame = (t.report or {}).get("frame") or []
        fault = int(frame[3] if len(frame) > 3 else carve.d["crash"]["line"])
        try:
            signature, text = allocator.excerpt(read_text(t.path(t.vulnerable), errors="replace"),
                                                t.function, fault)
        except SystemExit:
            signature, text = f"{t.ret} {t.function}({t.decl_params})", ""
        crash = t.path(os.path.join("task", "crash.txt"))
        report = (allocator.sanitizer_report(read_text(crash, errors="replace"))
                  if os.path.exists(crash) else getattr(self.agent, "report", "") or "")
        ix = plan["index"]
        return allocator.prompt(t.function, signature, report, fault, text, self._block_size(carve),
                                ix["array_base_off"], ix["stride"], ix.get("carved_value"),
                                tools=bool(t.source), refused=refused)

    @staticmethod
    def _block_size(carve):
        return int(carve.d["crash"].get("object_size") or carve.regions[carve.target_region]["size"])


PROMPT = """You are writing a test harness for a symbolic execution engine.

A C function has a reported out-of-bounds read. Write a harness that reproduces it
symbolically, so the engine can later decide whether a proposed fix works. You are
not fixing anything, and you will not be shown any fix.

THE CRASH REPORT
{report}

THE VULNERABLE FUNCTION
{sig}

```c
{source}
```

{access}
{callers}{poc}{witness}{skeleton}THE MODULE
{module}

WHAT YOU MAY CALL
```c
{api}
```

WHAT TO WRITE
One C file defining exactly two functions.

    void vp_harness_setup(void)
        Make the input symbolic with klee_make_symbolic. Register with vp_track
        every object that existed before the call and that the call might write to,
        so the engine can undo those writes. Declare where the input object is
        supposed to end with vp_bound_set(base, end). `end` is the bound, written
        as an expression, and it must be the real logical end of the object, not
        the end of whatever you allocated.

    int vp_harness_call(void)
        Call {fn} exactly once with the arguments you prepared, and return its
        result.

Two things matter and are easy to get wrong.

{object_rule}

{length_rule}

{string_rule}

Start the file with `#include "vp_harness.h"` and any headers the function needs
({headers}). Declare {fn} yourself.

The domain must be small enough for the engine to explore all of it, and it must
contain the reported crash.
{closure_rule}
{feedback}
Reply with each file in its own ```c fenced block whose first line is a comment naming
it, `/* harness.c */` or `/* closure.h */`, and nothing else."""


PREVIOUS = """
YOUR PREVIOUS ATTEMPT WAS NOT ACCEPTED
  {signal}: {why}
  detail: {detail}
{earlier}
This is what you wrote:
```c
{harness}
```
"""

EARLIER = """
ROUNDS YOU HAVE ALREADY SPENT ON THIS FUNCTION
{rounds}  A signal you have seen before means the last change did not address it. Change
  what the signal points at rather than writing another harness of the same shape.
"""


# ---------------------------------------------------------------- the agent edits the draft
# The signals on which the agent gets the draft; any other ends the loop.
# the derivation's signals that say the frozen domain is wrong, which send it back to the domain agent once
DOMAIN_RERUN = frozenset({"DOMAIN_ALL_CRASHING", "POC_NOT_REPRODUCED", "NO_VIOLATION", "POC_OUTSIDE_DOMAIN"})
G_TRIGGERS = frozenset({"CARVE_UNPLACED", "POC_NOT_FOUND", "POC_NOT_REPRODUCED", "DOMAIN_ALL_CRASHING", "NO_VIOLATION",
                        "EXPLORATION_PARTIAL", "SANITIZER_NOT_REPRODUCED", "ASSERTION_NOT_FAILED", "BOUND_TOO_LOOSE",
                        "BOUND_TOO_TIGHT", "HARNESS_UNSOUND", "GATE_INCOMPLETE", "NO_WRITE_SET", "CALL_NOT_MADE",
                        "BUILD_FAILED", "HARNESS_CHECK_FAILED", "NARROW_DOMAIN", "POC_OUTSIDE_DOMAIN"})
# a draft whose round ended on one of these did not reproduce the PoC: the agent edits an earlier one
G_POC_FAILED = frozenset({"POC_NOT_FOUND", "POC_NOT_REPRODUCED", "POC_OUTSIDE_DOMAIN", "SANITIZER_NOT_REPRODUCED",
                          "BUILD_FAILED", "CALL_NOT_MADE"})
G_FACT_BUDGET = 24000
G_PATCH_BUDGET = 6000


def carve_plan_record(plan, frontier=False):
    """carve_plan.json's record of `plan`; None for a plan with neither a redzone nor an object extent."""
    rz, ext = int(plan.get("rz") or 0), plan.get("extent") or {}
    if not (rz or ext):
        return None
    cp = {"rz": rz or materialize._vp_rz(), "split": bool((plan.get("assume") or {}).get("split"))}
    if frontier:
        cp["frontier"] = True
    if ext:
        cp.update(object_size=ext["object_size"],
                  object_extent={k: v for k, v in ext.items() if k != "object_size"})
    return cp


def state_only_plan(carve, n):
    """The draft where the analysis placed no deciding byte (CARVE_UNPLACED): the carved state and the
    arguments, no input location; the agent places the input."""
    return {"layout": "OWN", "n": int(n), "assume": None, "rz": materialize._vp_rz(), "callee_returns": {},
            "parts": [], "poc": [], "leaves": [], "determined_leaves": [], "unresolved_leaves": [],
            "decide_region": carve.target_region, "decide_off": 0, "decide_len": 0,
            "reason": "state only: the analysis placed no deciding byte (CARVE_UNPLACED); the agent places the input"}


def harness_diff(draft, edited):
    """The agent's edit against the draft, unified."""
    import difflib
    return "".join(difflib.unified_diff(draft.splitlines(True), edited.splitlines(True),
                                        "harness_draft.c", "harness_agent.c", n=3))


def f_identifiers(target):
    """The identifiers of F's body in the vulnerable module (a closure may not redefine them)."""
    try:
        import harness_check as hc
        body = hc.function_text(read_text(target.path(target.vulnerable), errors="replace"), target.function) or ""
    except OSError:
        return set()
    return set(re.findall(r"[A-Za-z_]\w*", hc._strip_comments(body)))


def carve_facts(carve, plan, poc):
    """What the PoC run gives the agent: the carved state at F's entry, the recorded calls, the input
    locations of the draft, the crash."""
    out = ["THE STATE AT {}'S ENTRY ON THE POC RUN (carve.json)".format(carve.d.get("function")),
           "  Region ids are the carve's; the draft allocates region r as vp_r<r> (the target region is vp_obj, the",
           "  engine's object). LOCKED: every byte listed as captured keeps its value; pointer words keep pointing",
           "  where they point. FREE (frontier): the unresolved pointer words (the capture cut them; null in the",
           "  draft) and anything the carve does not hold. Prefer symbolic over guessed concrete values there."]
    cr = carve.d.get("crash") or {}
    out.append(f"  crash: {cr.get('kind')} {'WRITE' if cr.get('write') else 'READ'} of {cr.get('access_bytes')} at "
               f"line {cr.get('line')}, object size {cr.get('object_size')}, side {cr.get('side')}")
    ie = materialize.input_extent(carve)
    if ie:
        out.append(f"  the target object is the program's input buffer: argument {ie['ptr']} points at its start and "
                   f"argument {ie['arg']} ({ie.get('name')}) is its length, {ie['poc']} on the PoC run. The draft backs "
                   f"it with {ie['cap']} bytes, the object size above, and declares its extent as that argument at "
                   f"the call (vp_sink_extent), so M is checked against the length the run has. The "
                   f"{int(ie['cap']) - int(ie['poc'])} byte(s) after the PoC's have no PoC value: zero in the draft "
                   f"unless they are input locations.")
    for rid in sorted(carve.regions):
        r = carve.regions[rid]
        ptrs = ", ".join(f"+{p['off']}->r{p['to_region']}+{p.get('to_off', 0)}" for p in (r.get("pointers") or [])[:12])
        unres = ", ".join(f"+{p['off']}" for p in (r.get("unresolved_pointers") or [])[:12])
        fns = ", ".join(f"+{p['off']}={p.get('function')}" for p in (r.get("functions") or [])[:8])
        out.append(f"  region {rid}: {r.get('role')} {r.get('size')} bytes ({r.get('alloc_kind')}"
                   + (f", global {r['global_name']}" if r.get("global_name") else "")
                   + (", TRUNCATED by the capture" if r.get("truncated") else "") + ")"
                   + (f"; pointers {ptrs}" if ptrs else "") + (f"; unresolved (frontier) {unres}" if unres else "")
                   + (f"; functions {fns}" if fns else ""))
        raw = carve.region_bytes(rid)[:64]
        out.append(f"    first bytes: {raw.hex()}")
    for a in sorted(carve.d.get("args") or [], key=lambda a: a["index"]):
        out.append(f"  argument {a['index']} {a.get('name')}: {a.get('kind')}"
                   + (f" -> region {a['to_region']} + {a.get('to_off', 0)}" if a.get("kind") == "ptr" else "")
                   + (f" = {a.get('value')}" if a.get("kind") == "int" else ""))
    rec = (carve.d.get("calls") or {}).get("records") or {}
    if rec:
        out.append("THE CALLS F MADE ON THE POC RUN (recorded; the draft replays them through vp_rr_ret / vp_rr_out)")
        out.append("  LOCKED: on the PoC path each recorded call returns and writes what it did. A call past the "
                   "recording, or to a callee never recorded, is the frontier: a stub you add there must make its "
                   "outputs symbolic (klee_make_symbolic), never a guessed constant, and may not klee_assume.")
        for nm in sorted(rec):
            rs = rec[nm]
            out.append(f"  {nm}: {len(rs)} call(s): " + "; ".join(
                f"#{r['seq']} ret {r.get('ret') or '-'}" + (f", {len(r.get('writes') or [])} write(s)" if r.get("writes") else "")
                + (", returned a block" if (r.get("block") or {}).get("hex") else "") for r in rs[:6]))
    if plan is not None:
        locs = (plan.get("parts") or [])
        out.append("THE DRAFT'S INPUT LOCATIONS (the domain; you may add locations, never pin or narrow these)")
        out.append("  " + (plan.get("reason") or ""))
        if locs:
            out.append("  " + ", ".join((f"region {p_['region']} +{p_['off']}" if p_["kind"] == "region" else
                                         f"{p_['kind']} {p_.get('index', p_.get('callee', ''))}") for p_ in locs[:24]))
    out.append(f"  The PoC input (the carved values at those locations): {bytes(poc).hex() or '(none)'}. If you place the "
               f"input elsewhere, declare the input that reproduces the PoC state as /* vp_poc: <hex> */.")
    text = "\n".join(out)
    return text[:G_FACT_BUDGET] + ("\n  ... (cut)" if len(text) > G_FACT_BUDGET else "")


def session_on(env=None):
    """Whether synthesis's one agent works one question at a time in a CONTINUED conversation, rather than a fresh stateless call per question. VP_SESSION=0 turns it off, so a task can be run
    both ways."""
    return (env if env is not None else os.environ).get("VP_SESSION", "1") != "0"


def _questions_block():
    """The questions the contract must answer, for the non-loop prompt (questions.py)."""
    try:
        import questions
        return questions.prompt_block()
    except Exception:
        return ""


def synth_patches_on(env=None):
    """Whether synthesis's own prompts carry the candidates' diffs. Off: synthesis is patch-blind, which is what the
    contract claims. VP_SYNTH_PATCHES=1 puts the diffs in the prompts, for comparison."""
    return (env if env is not None else os.environ).get("VP_SYNTH_PATCHES") == "1"


def patches_text(target):
    """Every candidate's patch of the task: its diff against vul.c, the developer's included. Shown to
    this agent only; the locked items do not depend on them (harness_check)."""
    import difflib
    names = [c for c in (os.environ.get("VP_G_CANDIDATES") or os.environ.get("VP_CANDIDATES") or "").split(",") if c and c != "noop"]
    if not names:
        names = sorted(f[:-2] for f in os.listdir(target.directory)
                       if f.endswith(".c") and f not in ("vul.c", "noop.c") and not f.startswith("harness"))
    try:
        vul = read_text(target.path(target.vulnerable), errors="replace").splitlines(True)
    except OSError:
        return ""
    out = []
    for c in names:
        p = target.path(c + ".c")
        if not os.path.exists(p):
            continue
        d = "".join(difflib.unified_diff(vul, read_text(p, errors="replace").splitlines(True), "vul.c", c + ".c", n=6))
        if d:
            out.append(f"--- candidate {c} ---\n" + d[:G_PATCH_BUDGET] + ("\n... (cut)\n" if len(d) > G_PATCH_BUDGET else ""))
    if not out:
        return ""
    return ("THE CANDIDATE PATCHES OF THIS TASK (every one, the developer's included)\n"
            "  You see them so you can model what F and its callees do; they change nothing that is locked. The\n"
            "  harness is shared by every candidate: write it for the vulnerable program, never to make a patch pass.\n"
            "```diff\n" + "\n".join(out) + "```\n")


GUIDED_PROMPT = """You are editing a test harness for a symbolic execution engine. The tool's program analysis wrote a
draft harness from the crashing (PoC) run of a C program; the draft failed. Your job is to edit the draft so that
the PoC reproduces through it and the engine can explore a domain of inputs around it. You are not fixing the bug.

THE CRASH REPORT
{report}

THE FUNCTION UNDER TEST: {sig}

```c
{source}
```

{facts}

{patches}
THE CLOSURE (closure.h, which the module includes: the program's environment the module does not define)
```c
{closure}
```

THE DRAFT HARNESS (the analysis's; your edit is checked against it)
```c
{draft}
```

THE RULES (checked by the tool before the engine runs your harness; a failure comes back to you)
  C1 state: at {fn}'s entry every byte the carve captured keeps its carved value on the PoC input; you may add
     state only where the carve has none (the unresolved/frontier words, new objects they point to). An object
     {fn} receives as a struct closure.h defines and only closure.h's stand-ins read is theirs, not carved state:
     set its fields as the library left them in the PoC run; C1 then requires every recorded call of that run.
  C2 calls: every replayed call returns what the PoC run's call returned. A stub you add (a call past the
     recording or to an unrecorded callee) must make its outputs symbolic with klee_make_symbolic, must not
     return a constant and must not klee_assume, except a bound whose citation holds (below). A replayed result is
     its recorded value, a domain byte as it is, or a symbolic value, never computed from the input's bytes. A
     replayed callee whose call reads the domain and whose result decides reaching the vulnerable statement is
     summarized, not replayed: its own code, or a summary stub with constraint=definition citing its lines (the
     CALL SUMMARY block, when the tool finds one; a summary you offer before it asks, a stub with the entry
     preserves=summary and cited lines that hold, is admitted on the same terms, the callee out of vp_rr_names).
     On the PoC's path a summary makes nothing symbolic and asserts nothing: the PoC check runs concretely, and a
     symbolic object other than the input has no value there. A callee {fn}'s own file defines is summarized as its leaf
     vprr__<callee> in the harness (defining the callee again is a redefinition), its entry keyed by the callee.
  C3 locked: {fn}'s prototype, the whole vp_harness_call function, the target object line
     `vp_obj = (unsigned char *)vp_sink_object();` (called exactly once), and the runtime's functions and macros
     (vp_sink_*, vp_input*, vp_track, VP_S, VP_RZ, VP_INPUT_LAYOUT). closure.h (below) may be replaced by
     sending a second block whose first line is `/* closure.h */`: it may not define {fn} or #define any name
     {fn}'s body uses, and a stand-in you add or rewrite there is a stub (C2: outputs symbolic).
  Evidence: a bound you put on a symbolic value cites the program's code, as a reader would check it. A bound on a replayed or stubbed call's result (a length the callee writes back, at most what {fn} passed it): read the callee's code (read_source) and state constraint=source <file:line>, ...; bound=<output> <relation> in its VP_STUB_PLAN entry. The values one of {fn}'s parameters takes: list its callers (callers), and state /* VP_RANGE_PLAN\n * <name> (argument K): values={{...}} or [lo, hi]; callers=<file:line>, ... */ citing every call site, with a klee_assume over vp_aK alone. Every integer parameter of {fn} your harness leaves symbolic has such a line, unless the draft's vp_pair_bound names it: follow what each call site passes back to where it is set, through a caller that passes its own parameter on to that caller's callers. A value the code sets from a few literals, or one a switch or if selects before the call, is values={{...}}. Only where a caller takes it from the program's input with nothing bounding it on the way is the line <name> (argument K): values=any; source=<file:line>, ..., citing the lines that set it (the call that passes it does not show where it comes from), with no klee_assume. Where a caller computes one argument from another before the call (a buffer size from a precision), the two are not independent: state the relation that code establishes, one that holds at every call site, as the line <nameA>, <nameB> (arguments I, J): assume=<expression over vp_aI, vp_aJ and constants>; source=<file:line>, ..., citing the computing line and a line in the function around every call site (the relation is true of what each passes), each name on a cited line, and write klee_assume(<the same expression>). A bound on an input location of the state at {fn}'s entry is admitted only where the feedback lists a violation of M that is not at the reported access and the program never enters {fn} in the state its witness input gives: add the line <field> (input bytes K-L): assume=<expression over vp_in[K]..vp_in[L] and constants>; source=<file:line>, ... to the VP_RANGE_PLAN block, citing the program's code that establishes the bound, each cited line naming <field>, and write klee_assume(<the same expression>) after the input is placed. A relation the program's code establishes between two input locations before it enters {fn} (the order of two offsets, a size computed from another value) needs no such violation: add the line <fieldA>, <fieldB> (input bytes K-L, P-Q): assume=<expression over those bytes and constants>; source=<file:line>, ... to the VP_RANGE_PLAN block, citing the code that establishes it, each field named on a cited line, and write klee_assume(<the same expression>) after the input is placed. State each such relation: a state the program never builds is not in the domain. The checks verify each citation; a replayed result is never computed from the input's bytes.\n  DOMAIN: you may widen the domain (more input locations, relax a draft klee_assume), never narrow it: no new
     klee_assume, and no draft input location may stop following the input.
  C4: the PoC input reproduces the reported crash natively under ASan and the assertion fails on it.
{questions}
{feedback}
Reply with the whole edited harness in one ```c fenced block whose first line is `/* harness.c */`."""


def guided_prompt(target, carve, draft, plan, poc, n, signal, detail, prev, hist, closure_text, requests=None):
    """The agent's prompt for one edit round: everything it sees (built here so a test reads the real one)."""
    import harness_check as _hc
    fb = _hc.summary_block(requests)
    if signal:
        fb = (f"\nWHY THE LAST HARNESS WAS NOT ACCEPTED\n  {signal}: "
              f"{SIGNALS.get(signal) or SIG.ALL.get(signal, '')}\n  detail: {(detail or '')[:1200]}\n")
        if hist:
            fb += "".join(f"  earlier round {h['round']}: {h['signal']} -- {(h.get('detail') or '')[:200]}\n"
                          for h in hist[-6:])
        if prev:
            fb += "\nYOUR LAST EDIT\n```c\n" + prev[:30000] + "\n```\n"
    return GUIDED_PROMPT.format(
        report=report_for(target), sig=f"{target.ret} {target.function}({target.decl_params})",
        questions=_questions_block(),
        source=source_text(target), facts=carve_facts(carve, plan, poc),
        patches=(patches_text(target) if synth_patches_on() else
                 "(not shown: contract synthesis is patch-blind, so the contract does not depend on any "
                 "candidate. What a candidate's change needs is added on the candidate side, where the patch is "
                 "visible: a stub for a call it adds, the object's extent, and the widening its change needs.)"),
        draft=draft[:60000], fn=target.function, feedback=fb, closure=(closure_text or "")[:20000])



def domain_width_note(c, p):
    """Say so where the recorded crashing input is longer than the declared domain, so a failed search reads as a domain fact."""
    n = (c.get("domain") or {}).get("input_bytes")
    lens = [x for x in (p.get("supplied_lengths") or []) if isinstance(x, int)]
    if not isinstance(n, int) or not lens or n in lens:
        return ""
    bigger = sorted(x for x in lens if x > n)
    if not bigger:
        return ""
    return (f". The domain is {n} byte(s) and no crashing input was recorded at that "
            f"length; the recorded one(s) are {', '.join(str(x) for x in bigger[:4])} "
            f"byte(s). A crash whose input does not fit in the domain cannot be "
            f"reproduced at this width however the setup is written: declare VP_N as "
            f"one of those lengths instead of changing the setup again")


def others_note(searched):
    """Where a harness made objects symbolic besides the declared input, the search
    could not vary them: it enumerates the input and leaves everything else zero. A
    crash that needs another value is then unreachable by it, however the harness is
    written."""
    n = (searched or {}).get("others_symbolic") or 0
    if not n:
        return ""
    return (f" Your harness makes {n} object(s) symbolic besides the engine's. The search "
            f"lays the domain end to end and varies all of it, but it tries a small number "
            f"of candidates, so a crash needing a particular value for one of yours may not "
            f"be among them. Declare only what has to vary, and constrain the rest to what "
            f"the program would pass.")


def search_observation(seen, fn=None):
    """What the replay saw while searching, in the agent's terms. Two accesses on the
    engine's object against a hundred elsewhere says the object was never wired in as
    the function finds it, which is a different fix from one that reaches the object
    but not the reported line."""
    if not seen or not seen.get("inputs"):
        return ""
    n, on, off = seen["inputs"], seen.get("in_object", 0), seen.get("off_object", 0)
    out = ""
    # A crash in the setup is the first thing to fix: nothing after it was measured.
    if seen.get("outside"):
        out += (f". {seen['outside']} input(s) crashed before {fn or 'the function'} was "
                f"reached, in the harness's setup rather than at the access under test")
    out += (f". Over {n} input(s) the replay saw {on} checked access(es) on the engine's object "
            f"and {off} elsewhere")
    if on == 0:
        out += ", so the function never touched the object the harness wired in"
    elif off > on * 10:
        out += (", so the function works almost entirely on other memory: the object is "
                "probably not reached the way the program reaches it")
    lines = seen.get("lines") or {}
    if lines:
        top = sorted(lines.items(), key=lambda x: -x[1])[:3]
        out += ". Faults were at line(s) " + ", ".join(f"{ln} ({k} input(s))" for ln, k in top)
    if seen.get("excluded"):
        out += f". {seen['excluded']} input(s) your klee_assume excluded from the domain"
    return out + "."


def cycling(history):
    """Why the loop should stop, or None: the same signal and detail for the same harness
    three times, or two such keys alternating. A new harness with the same answer is not a loop."""
    if len(history) < 4:
        return None
    key = lambda h: (h.get("signal"), (h.get("detail") or "")[:120], h.get("harness"))
    ks = [key(h) for h in history]
    # Any signal seen three times, not only the last round's.
    for k in ks:
        if k[0] and ks.count(k) >= 3:
            return f"{k[0]} three times with the same detail: the agent is not moving it"
    a, b, c, d = ks[-4:]
    if a[0] and b[0] and a != b and a == c and b == d:
        return (f"{a[0]} and {b[0]} alternating: each change undoes the other, so a "
                f"further round repeats one of them")
    return None


def earlier_rounds(history):
    """The rounds already spent, so the agent is not left to rediscover what it has
    already been told. Their signals and details only: the harnesses themselves would
    crowd out the prompt, and the last one is quoted in full below anyway."""
    if not history:
        return ""
    return EARLIER.format(rounds="".join(
        f"  round {h['round']}: {h['signal']} -- {(h.get('detail') or '')[:220]}\n"
        for h in history))


def extract_files(reply):
    """The files the agent wrote, out of its reply: every fenced block, named by a
    first-line comment (`/* closure.h */`), else by what it holds: the block defining
    vp_harness_setup is the harness, any other the closure."""
    out = {}
    for m in re.finditer(r"```(?:c|C|h)?\s*\n(.*?)```", reply, re.S):
        text = m.group(1)
        first = text.lstrip().split("\n", 1)[0]
        named = re.match(r"\s*(?:/\*|//)\s*([\w.]+)\s*(?:\*/)?\s*$", first)
        name = named.group(1) if named else ("harness.c" if "vp_harness_setup" in text else "closure.h")
        out.setdefault(name, text)
    if not out and "vp_harness_setup" in reply:
        out["harness.c"] = reply
    return out


# How much of the module the prompt carries whole; the agent reads larger ones through its tools.
SOURCE_BUDGET = 40000
TOP_MATTER = 120        # the file's includes and types, which the harness needs
MARGIN = 40             # lines either side of the function under test


def source_text(target, budget=SOURCE_BUDGET):
    """The module as the prompt carries it: whole where it is small enough to read,
    otherwise its top matter and the function's own lines, with the rest left to the
    tools. The module keeps the file's own line numbers (`#line 1`), so what is shown
    and what is elided are both named in the program's terms."""
    text = read_text(target.path(target.vulnerable))
    if len(text) <= budget:
        return text
    lines = text.split("\n")
    mark = next((i for i, l in enumerate(lines) if l.startswith("#line 1 ")), -1)
    span = list((target.report or {}).get("lines") or [])
    if mark < 0 or len(span) != 2:
        # No line marker to map by: this module was not kept in place, so there is
        # nothing to elide but the function itself. Cut on a line boundary and say so.
        kept, size = [], 0
        for l in lines:
            if size + len(l) + 1 > budget:
                break
            kept.append(l); size += len(l) + 1
        where = (target.report or {}).get("file") or target.vulnerable
        return "\n".join(kept) + (f"\n/* ... {len(lines) - len(kept)} more line(s) of {where}; "
                                   f"read them with mcp__src__read */\n")
    # original line L is lines[mark + L]
    start, end = max(1, span[0] - MARGIN), span[1] + MARGIN
    top_end = min(TOP_MATTER, start - 1)
    where = (target.report or {}).get("file") or target.vulnerable
    out = lines[:mark + 1]
    out += lines[mark + 1:mark + 1 + top_end]
    if start - 1 > top_end:
        out.append(f"/* ... lines {top_end + 1} to {start - 1} of {where} are not shown; "
                   f"read them with mcp__src__read */")
    out += lines[mark + start:mark + end + 1]
    if mark + end + 1 < len(lines):
        out.append(f"/* ... lines {end + 1} to {len(lines) - mark - 1} of {where} are not shown; "
                   f"read them with mcp__src__read */")
    return "\n".join(out)


def module_text(target):
    """What the prompt says about the module: its own file kept in place, and what it
    still needs from the program."""
    if not target.source:
        return (f"  The module is the function's own file, closed: what it needs from libc comes\n"
                f"  from shim.h. It compiles as it is.")
    cl = target.closure or {}
    lines = [f"  The module is {target.function}'s own file, kept in place with its headers; what the",
             f"  entry cannot reach is blanked. The program's tree is yours to read through the",
             f"  tools mcp__src__read, mcp__src__grep and mcp__src__glob (paths relative to its root)."]
    if target.stubs:
        lines.append(f"  Functions the module calls and never defines are stood in by the engine with a\n"
                     f"  zero-returning stub, logged as a call event: {', '.join(target.stubs[:20])}"
                     + (" ..." if len(target.stubs) > 20 else "") + ".")
    if cl.get("stood_in"):
        lines.append(f"  Headers the tree does not have, stood in empty: {', '.join(cl['stood_in'])}.")
    if cl.get("missing"):
        lines.append(f"  THE MODULE DOES NOT COMPILE YET. It needs these names from the program:\n"
                     f"  {', '.join(cl['missing'])}.")
    elif cl.get("error"):
        lines.append(f"  THE MODULE DOES NOT COMPILE YET: {cl['error']}")
    else:
        lines.append("  The module compiles as it is.")
    return "\n".join(lines)


def string_rule(target):
    """What the prompt says about C strings. Under the object-gated runtime the engine
    pins the object's bytes past the declared input to zero, so every input is terminated
    already and an assume for it would exclude every input but one."""
    if (getattr(target, "runtime", "") or "") == "object-gated":
        return ("  A `char *` with no length beside it is a C string. The engine pins the object's\n"
                "  bytes past the declared input to zero, so every input is terminated, at the end\n"
                "  of the declared input at the latest. Do not assume a terminator: it would\n"
                "  exclude every input but the ones that put it where you asked.")
    return ("  A `char *` with no length beside it is a C string, and the function is only ever\n"
            "  given terminated ones: admit only inputs with a terminator inside the declared\n"
            "  object (klee_assume that some declared byte is zero), and keep the bound at the\n"
            "  object's end. A verdict over unterminated strings says nothing about the function.")


# What the engine already declared for the module, so the agent does not redeclare it.
_TYPEDEF = re.compile(r"^\s*typedef\s+struct\s+vp_opaque_\w+\s+(\w+)\s*;", re.M)
_SCALAR = re.compile(r"^\s*typedef\s+long\s+(\w+)\s*;", re.M)
_SHIM = re.compile(r"^\s*(?:static\s+)?[\w \*]+?\b(shim_\w+)\s*\(", re.M)


def already_declared(target):
    """The names the engine's own stand-ins declare, so the agent does not redeclare them.

    An opaque stand-in and the program's real struct are different types to the compiler,
    so supplying the real one for a name already stood in for is a redefinition, not a
    correction. Where the function needs the real fields, the stand-in is what has to go,
    and saying so here is cheaper than finding out one build at a time."""
    if not target.source:
        return ""
    def read(rel):
        try:
            with open(target.path(rel)) as fh:
                return fh.read()
        except OSError:
            return ""
    opaque_h = read(os.path.join("stubs", "vp_opaque.h"))
    opaque = sorted(set(_TYPEDEF.findall(opaque_h)))
    # an integer stand-in is a declaration too (uip_ipaddr_t, typedef long)
    scalar = sorted(set(_SCALAR.findall(opaque_h)))
    shims = sorted(set(_SHIM.findall(read("shim.h"))))
    if not opaque and not scalar and not shims:
        return ""
    out = ["\n\nALREADY DECLARED, DO NOT DECLARE AGAIN"]
    if opaque:
        out.append("  stubs/vp_opaque.h makes these opaque, one line each, and the module only\n"
                   "  passes them around: " + ", ".join(opaque[:16])
                   + (" and more." if len(opaque) > 16 else "."))
        out.append("  Declaring one of them again, as the program's real struct, is a typedef\n"
                   "  redefinition and fails to build. Where the function under test reads a\n"
                   "  field of one, say so in a comment and define the struct in closure.h\n"
                   "  WITHOUT its typedef line, which the stand-in already supplies.")
    if scalar:
        out.append("  stubs/vp_opaque.h makes these integers (typedef long), since the module counts\n"
                   "  with them: " + ", ".join(scalar[:16]) + (" and more." if len(scalar) > 16 else ".")
                   + "\n  Declaring one of them again, with any other type, is a typedef redefinition.")
    if shims:
        out.append("  shim.h already defines: " + ", ".join(shims[:16])
                   + (" and more." if len(shims) > 16 else ".")
                   + " Redefining one of these fails to build.")
    return "\n".join(out)


def closure_rule(target):
    """What the prompt says about closure.h, the second file the agent may write."""
    if not target.source:
        return ""
    cl = target.closure or {}
    return (closure_head() + closure_state(cl) + already_declared(target))


def closure_head():
    return ("THE CLOSURE\n"
            "  A second file, closure.h, is included by the module before its own headers. Put\n"
            "  in it what the module needs from the program and the tree does not give it:\n"
            "  the configuration macros a stood-in header would have defined, typedefs, the\n"
            "  structs with the fields the function touches, enum constants, prototypes, taken\n"
            "  from the program's own headers (read them). A callee whose zero-returning stub\n"
            "  would keep the reported crash from happening may be defined here instead, as a\n"
            "  static function that does what the crash needs and nothing more; never define\n"
            "  the function under test or the helpers of its own file, and never call the\n"
            "  engine (no klee_ calls) from it.")


def closure_state(cl):
    """Where the module already stands. The engine compiled it once when the target was
    built, so what is left to supply is known by name, and saying so is the difference
    between writing four lines and rebuilding the program's headers by hand."""
    missing, error = cl.get("missing") or [], cl.get("error")
    kinds = cl.get("kinds") or {}
    if error:
        # The error and the missing names are independent; report both.
        also = ""
        if missing:
            also = ("\n  Separately, these names are declared nowhere the tree provides, and supplying\n"
                    "  them will not clear the error above: " + ", ".join(missing[:12]) +
                    (" and more." if len(missing) > 12 else "."))
        return ("\n  The module does not compile yet, so closure.h is where to start. The error the\n"
                f"  engine saw first was:\n    {error}" + also)
    if not missing:
        return "\n  The module compiles; write closure.h only if the harness needs more."
    def listed(label, ns):
        return f"{label} " + ", ".join(ns[:12]) + (" and more" if len(ns) > 12 else "")
    if not kinds:                      # a target with no recorded kinds
        part = [listed("", missing).strip()]
    else:
        types = [n for n in missing if kinds.get(n) == "type"]
        names = [n for n in missing if kinds.get(n) != "type"]
        part = ([listed("the type(s)", types)] if types else []) + \
               ([listed("the name(s)", names)] if names else [])
    said = textwrap.fill("The module was compiled with its own headers when this target was built "
                         f"and everything resolved except {' and '.join(part)}. Supplying only "
                         "those closes it. Its own include chain is what resolves the rest, so "
                         "leave it in place; cutting it out by pre-defining include guards means "
                         "supplying everything it would have.", 86,
                         initial_indent="  ", subsequent_indent="  ")
    return "\n" + said


CALLER_SITES, CALLER_CONTEXT, CALLER_BUDGET = 3, 15, 4500
# At most this many calls are named past the excerpts and grep hits read, so a function called everywhere stays bounded.
CALLER_LISTED, CALLER_SCAN = 24, 400
# Of CALLER_BUDGET, what each level of excerpts keeps back to name the calls it does not show.
CALLER_RESERVE = 200
CALLER_FILES = ("*.c", "*.cc", "*.cpp", "*.cxx", "*.h", "*.hh", "*.hpp", "*.hxx", "*.h.in")
_HEADER_FILE = re.compile(r"\.(?:h|hh|hpp|hxx|h\.in)$")
_STATEMENT = re.compile(r"\b(?:return|else|do|throw|case|goto)\b")
_NO_SCOPE = re.compile(r"\b(?:extern|namespace(?:\s+[\w:]+)?)\s*$")
CALLERS_RULE = ("  The state your harness builds must be one a caller can produce. Keep the preconditions\n"
                "  the callers establish: a string they pass is NUL-terminated inside its buffer, a size\n"
                "  they pass matches what they allocate, and a value they bound before the call stays\n"
                "  bound. Express such a precondition by construction or with klee_assume, not by\n"
                "  leaving the value free.\n")


def _braces(text, stack, before=""):
    """`stack`, the braces open before `text`, after those of `text`: True for one that opens a
    scope, False for `extern "C" {` or `namespace x {` (`before` is the line above, for a brace
    that opens its line). A closing brace at column 0 closes them all."""
    for m in re.finditer(r"[{}]", text):
        if m.group() == "{":
            pre = text[:m.start()]
            stack += (not _NO_SCOPE.search(pre if pre.strip() else before),)
        else:
            stack = () if m.start() == 0 else stack[:-1]
    return stack


def _source(path):
    """(lines, the same lines with comments and literals blanked, the braces open at the start
    of each line, directives left out) of a file in the tree."""
    import from_task
    try:
        text = read_text(path, errors="replace")
    except OSError:
        text = ""
    raw = text.split("\n")
    code = from_task.COMMENTS_AND_LITERALS.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text).split("\n")
    opened, stack, before = [], (), ""
    for k, line in enumerate(code):
        opened.append(stack)
        if line.strip() and not from_task.in_directive(raw, k):
            stack, before = _braces(line, stack, before), line
    return raw, code, opened


def _has_body(code, k, col):
    """Whether the name at code[k][col:] opens a definition: a brace follows its parameter list
    before any semicolon does."""
    text, depth = "\n".join(code[k:k + 30])[col:], 0
    for i, c in enumerate(text):
        depth += {"(": 1, ")": -1}.get(c, 0)
        if c == ")" and not depth:
            nxt = re.search(r"[;{]", text[i:])
            return bool(nxt) and nxt.group() == "{"
    return False


def _included(root, own):
    """Whether a file of the tree other than `own` includes a file of its name; True where
    grep did not run."""
    name = re.sub(r"([.\[\\()*+?{|^$])", r"\\\1", os.path.basename(own))
    try:
        r = subprocess.run(["grep", "-rlEI"] + [f"--include={g}" for g in CALLER_FILES]
                           + [rf"^\s*#\s*include\s*[\"<]([^\">]*/)?{name}[\">]", root],
                           capture_output=True, text=True, errors="replace", timeout=60,
                           env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.TimeoutExpired):
        return True
    return any(os.path.relpath(p, root) != own for p in r.stdout.splitlines())


def _scan(root, fn, own="", span=(), tail=""):
    """Every mention of `fn` in the tree, read once: {"calls": [(file, line, column)], "macros":
    [(file, line, name)], "more", "static", "confined", "declared": [(header, line, text)], "own"}.
    At file scope a mention is a declaration or a definition, in a body a call unless a type comes
    before it, and in a #define the macro's. Calls are sorted with `fn`'s own file first, then its
    directory, then by path and line, the lines of `span` left out. "static" is read off its own
    file, None if not found there. A static `fn` in a translation unit no other file includes is
    "confined" to that file's calls; otherwise a file that defines its own `fn` calls that one, so
    its calls are left out. None where grep did not run."""
    import from_task
    pat = rf"\b{re.escape(fn)}\s*\("
    try:   # the C locale and -I: a byte that is not UTF-8 neither hides a match nor fails the decode
        r = subprocess.run(["grep", "-rnEI"] + [f"--include={g}" for g in CALLER_FILES] + [pat, root],
                           capture_output=True, text=True, errors="replace", timeout=60,
                           env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.TimeoutExpired):
        return None
    hits = {(os.path.relpath(m.group(1), root), int(m.group(2)))
            for m in (re.match(r"(.+?):(\d+):", h) for h in r.stdout.splitlines()) if m}
    if not own and tail:
        own = next((p for p, _ in sorted(hits) if p == tail or p.endswith("/" + tail)), "")
    home = os.path.dirname(own)
    hits = sorted(hits, key=lambda h: (h[0] != own, os.path.dirname(h[0]) != home, h))
    call, files, heads, defines = re.compile(pat), {}, [], set()
    out = {"calls": [], "macros": [], "more": False, "static": None, "confined": False,
           "declared": [], "own": own}
    for rel, ln in hits[:CALLER_SCAN]:
        if rel not in files:
            files[rel] = _source(os.path.join(root, rel))
        raw, code, opened = files[rel]
        k = ln - 1
        m = next((x for x in call.finditer(code[k] if k < len(code) else "")
                  if not re.search(r"(?:->|\.)\s*$", code[k][:x.start()])), None)
        if not m:
            continue                                   # a comment, a literal or a member's call
        if from_task.in_directive(raw, k):
            d = next(j for j in range(k, -1, -1) if not j or not raw[j - 1].rstrip().endswith("\\"))
            macro = re.match(r"\s*#\s*define\s+(\w+)", raw[d])
            if macro and macro.group(1) != fn:          # a macro of its own name does not call it
                out["macros"].append((rel, d + 1, macro.group(1)))
            continue
        head = code[k][:m.start()]
        if not any(_braces(head, opened[k])) and "=" not in head and head.count("(") == head.count(")"):
            # at file scope, a declaration or a definition; its type may sit on the line above
            above = "" if head.strip() else next((code[j] for j in range(k - 1, max(-1, k - 4), -1)
                                                  if code[j].strip()), "")
            kind = head if head.strip() else "" if re.search(r"[;{},#]\s*$|^\s*#", above) else above
            proto = not _has_body(code, k, m.start())
            if rel == own:
                heads.append(kind)
            elif not proto:
                defines.add(rel)
            if proto and _HEADER_FILE.search(rel):
                decl = (kind if not head.strip() else "") + " " + from_task.header_text(code, k)
                out["declared"].append((rel, ln, " ".join(decl.split())[:240]))
            continue
        if head.strip() and re.fullmatch(r"[\w\s*]+", head) and not _STATEMENT.search(head):
            continue                                   # a type before it: a declaration in a body
        if rel == own and len(span) == 2 and span[0] <= ln <= span[1]:
            continue                                   # inside the definition itself
        out["calls"].append((rel, ln, m.start()))
    if heads:
        out["static"] = any(re.search(r"\bstatic\b", h) for h in heads)
    out["confined"] = bool(out["static"]) and not _HEADER_FILE.search(own) and not _included(root, own)
    keep = lambda rel: rel == own or not (out["confined"] or heads and rel in defines)
    macros = {}
    for rel, ln, name in out["macros"]:
        if keep(rel):
            macros.setdefault((rel, name), (rel, ln, name))
    out["calls"], out["macros"] = [c for c in out["calls"] if keep(c[0])], list(macros.values())
    out["more"] = any(keep(rel) for rel, _ in hits[CALLER_SCAN:])
    return out


def caller_sites(target):
    """Where the program calls the function under test, from its own tree, as _scan's record.
    Its own file is the target's source file, else the report's file wherever the tree holds
    it. None where the target has no tree."""
    root = target.source_tree() if hasattr(target, "source_tree") else None
    fn = getattr(target, "function", "")
    if not root or not fn or not os.path.isdir(root):
        return None
    rep = getattr(target, "report", None) or {}
    own = getattr(target, "source_file", "") or ""
    return _scan(root, fn, own if own and os.path.isfile(os.path.join(root, own)) else "",
                 list(rep.get("lines") or []), rep.get("file") or "")


def _arguments(code, k, col):
    """The arguments of the call that opens at code[k][col:], as written, over at most 20 lines."""
    text = "\n".join(code[k:k + 20])[col:]
    out, depth, cur = [], 0, ""
    for c in text[text.find("("):]:
        if c in "([{":
            depth += 1
            if depth == 1:
                continue
        elif c in ")]}":
            depth -= 1
            if not depth:
                break
        elif c == "," and depth == 1:
            out.append(cur.strip()); cur = ""
            continue
        cur += c
    return out + [cur.strip()]


def _wrapper(root, rel, ln, col, sink):
    """(name, [its parameters passed], start, end) where the function around the call at rel:ln
    passes its own parameter as the sink argument, so its callers decide the object; else None."""
    if not isinstance(sink, int):
        return None
    import from_task
    raw, code, _ = _source(os.path.join(root, rel))
    try:
        start, end, header = from_task.enclosing_function(raw, ln)
        _, name, params = from_task.parse_signature(header)
    except (SystemExit, Exception):                    # not a definition the parser reads
        return None
    args, own = _arguments(code, ln - 1, col), {p for _, p in params}
    if sink >= len(args) or args[sink] not in own:
        return None
    return name, list(dict.fromkeys(a for a in args if a in own)), start, end


def _excerpt(root, rel, lns, seen, context=CALLER_CONTEXT):
    """(text, lines shown) for calls at `lns` of `rel`: a fenced excerpt headed by where they
    are, or a pointer back where `seen`, the excerpts of `rel` already shown, holds them all."""
    where = f"  {rel}:{', '.join(map(str, lns))}"
    if all(any(a < l <= b for a, b in seen) for l in lns):
        return where + ", in an excerpt above\n", None
    try:
        lines = read_text(os.path.join(root, rel), errors="replace").split("\n")
    except OSError:
        lines = []
    lo, hi = max(0, lns[0] - 1 - context), min(len(lines), lns[-1] + context)
    return where + "\n```c\n" + "\n".join(l[:300] for l in lines[lo:hi]) + "\n```\n", (lo, hi)


def _unshown(sites, width):
    """The line naming the (file, line) sites not shown, `file:line, line; file:line and K more`,
    at most CALLER_LISTED of them and no longer than `width`."""
    def line(parts, more):
        named = "; ".join(f"{r}:{', '.join(map(str, ls))}" for r, ls in parts)
        return (f"  Not shown: {named}" + (f" and {more} more" if more else "") + ".\n" if named
                else f"  Not shown: {more} call{'s' if more > 1 else ''}.\n")
    parts, best = [], line([], len(sites))
    for i, (rel, ln) in enumerate(sites[:CALLER_LISTED]):
        if parts and parts[-1][0] == rel:
            parts[-1][1].append(ln)
        else:
            parts.append((rel, [ln]))
        text = line(parts, len(sites) - i - 1)
        if len(text) > width:
            break
        best = text
    return best


def _excerpts(root, fn, calls, room, sink=None):
    """Excerpts of the calls in order, those whose lines overlap as one, at most CALLER_SITES;
    the calls left over are named. All of it comes out of room["chars"], each level keeping
    CALLER_RESERVE for that naming; room["shown"] keeps the lines shown per file. With `sink`, a
    caller that passes its own parameter as that argument is followed one frame up."""
    groups = []
    for rel, ln, col in calls:
        if groups and groups[-1][0] == rel and ln - groups[-1][1][0] <= 2 * CALLER_CONTEXT:
            groups[-1][1].append(ln)
        else:
            groups.append((rel, [ln], col))
    out = []
    for i, (rel, lns, col) in enumerate(groups):
        piece, lines = _excerpt(root, rel, lns, room["shown"].get(rel, []))
        if i >= CALLER_SITES or len(piece) > room["chars"] - CALLER_RESERVE:
            out.append(_unshown([(r, l) for r, ls, _ in groups[i:] for l in ls], room["chars"]))
            room["chars"] -= len(out[-1])
            break
        out.append(piece); room["chars"] -= len(piece)
        if lines:
            room["shown"].setdefault(rel, []).append(lines)
        w = _wrapper(root, rel, lns[0], col, sink) if sink is not None else None
        if not w:
            continue
        name, passed, start, end = w
        up = _scan(root, name, rel, [start, end])
        them = "them" if passed[:-1] else "it"
        said = (f"{name} passes its own {', '.join(passed[:-1]) + ' and ' if passed[:-1] else ''}"
                f"{passed[-1]} on to {fn}, so ")
        if not up or not up["calls"]:
            said = _fill(said + f"its callers decide {them}, and no call of {name} by name was found.")
            if len(said) <= room["chars"] - CALLER_RESERVE:
                out.append(said); room["chars"] -= len(said)
            continue
        said = _fill(said + f"the calls of {name} below decide {them}.")
        if len(said) <= room["chars"] - 2 * CALLER_RESERVE:
            out.append(said); room["chars"] -= len(said) + CALLER_RESERVE
            out += _excerpts(root, name, up["calls"], room)
            room["chars"] += CALLER_RESERVE
    return out


def _fill(text):
    """`text` wrapped as the prompt's prose is, two spaces in, with paths kept whole."""
    return textwrap.fill(text, 86, initial_indent="  ", subsequent_indent="  ",
                         break_long_words=False, break_on_hyphens=False) + "\n"


def callers_block(target):
    """The call sites in the prompt, with what they ask of the harness: the state it builds must
    be one a caller can produce. What the tree says of who else may call it comes first; where
    no call is found, how the function may be reached is offered, not asserted."""
    s = caller_sites(target)
    if s is None:
        return ""
    fn, calls, own, macros = target.function, s["calls"], s["own"], s["macros"]
    where = f"at the {len(calls)} places below" if len(calls) > 1 else "at the place below"
    if s["confined"]:
        said = (f"{fn} is static, so only {own} can call it, and " +
                (f"that file calls it by name {where}." if calls else "no call of it by name was found there."))
    elif s["static"]:
        said = (f"{fn} is static in {own}, so each file that includes that file can call it. " +
                (f"The tree calls it by name {where}." if calls else "No call of it by name was found."))
    else:
        said = (f"The tree calls {fn} by name {where}." if calls else
                f"No call of {fn} by name was found in the tree.")
    if s["more"]:
        said += f" The tree mentions {fn} in more places than were read, so there may be more."
    if macros:
        said += (f" It is {'also ' if calls else ''}called inside the macro{'s' if macros[1:] else ''} "
                 + ", ".join(f"{m} at {r}:{l}" for r, l, m in macros[:4])
                 + (f" and {len(macros) - 4} more" if macros[4:] else "")
                 + f", so it runs wherever {'they are' if macros[1:] else 'that macro is'} used.")
    if not calls:
        said += (" It may also be reached through a pointer to it" if macros else
                 " So it may be reached through a macro or a pointer to it") + \
                ("" if s["static"] else ", or by a caller outside the tree") + "; mcp__src__grep finds where."
    if not s["static"] and s["declared"]:
        hdr, ln, decl = s["declared"][0]
        said += (f" {fn} is not static, and {hdr}:{ln} declares it as `{decl}`. If that declaration "
                 f"exports it, with an API or export macro, programs outside this tree call it too, so "
                 f"the calls here are not all of its callers, and a state its own code tests for, such "
                 f"as a null pointer it checks, is one some caller produces. Otherwise the calls here "
                 f"are its callers.")
    body = _excerpts(target.source_tree(), fn, calls, {"chars": CALLER_BUDGET, "shown": {}},
                     getattr(target, "sink_arg", None))
    return "HOW THE PROGRAM CALLS IT\n" + _fill(said) + CALLERS_RULE + "".join(body) + "\n"


def prompt_for(target, N, report, feedback=""):
    """The prompt, everything the agent sees; built here so a test reads the real one."""
    return PROMPT.format(
        report=report, sig=f"{target.ret} {target.function}({target.decl_params})",
        source=source_text(target),
        api=read_text(os.path.join(L.CONTRACT_SYNTHESIS, "vp_harness.h")),
        fn=target.function, length_rule=length_rule(N), object_rule=object_rule(target),
        witness=witness_facts(target), poc=poc_facts(target, N),
        skeleton=skeleton_block(target),
        module=module_text(target), closure_rule=closure_rule(target), access=access_facts(target),
        callers=callers_block(target),
        string_rule=string_rule(target),
        headers=", ".join(target.headers) or "none", feedback=feedback)


def _where(o):
    """One origin, as the agent would name it."""
    if not o:
        return "?"
    k = o.get("kind")
    if k == "param":
        return f"argument {o.get('index')} ({o.get('name')})"
    if k == "global":
        return f"the global {o.get('name')}"
    if k == "field":
        return f"a field of {_where(o.get('of'))}"
    if k == "call":
        return f"what {o.get('callee')}() returns"
    return o.get("name") or o.get("ssa") or "?"


def skeleton(target):
    """The reference harness from_task wrote for this target (harness_reference.c), for the agent to repair."""
    try:
        return read_text(os.path.join(target.directory, "harness_reference.c"))
    except (OSError, AttributeError):
        return ""


def poc_facts(target, N):
    """The inputs find_poc found faulting at the reported line, and the plain call that found them."""
    poc = getattr(target, "poc", None) or {}
    if not poc:
        return ""
    out = ["AN INPUT THAT ALREADY REACHES THE ACCESS",
           "  Found before this round by calling the function directly: the sink argument",
           "  held these bytes, a length argument held their count, and every other",
           "  pointer was a zeroed block. Each one faults at the reported line."]
    for n in sorted(poc):
        b = poc[n]
        out.append(f"  {n} byte(s): {b.hex()}"
                   + (f"   as bytes: {bytes(b)!r}" if n <= 64 else ""))
    if N in poc:
        out.append(f"  The domain is {N} bytes and the {N}-byte input above is in it.")
    else:
        near = sorted(poc)
        out.append(f"  The domain is {N} bytes, and no input was recorded at that width; "
                   f"the widths recorded are {', '.join(str(x) for x in near)}.")
    return "\n".join(out) + "\n\n"


def skeleton_block(target):
    """The skeleton as the prompt carries it, or nothing where the tool wrote none."""
    src = skeleton(target)
    if not src.strip():
        return ""
    return ("A HARNESS THE TOOL ALREADY WROTE FOR THIS FUNCTION\n"
            "  Built from the facts above: the signature, the sink argument, the length\n"
            "  argument, the domain and the bound. It compiles and it calls the function.\n"
            "  What it does not do is build the state the API entry would have built by the\n"
            "  time the function is reached; it passes a zeroed block behind every pointer\n"
            "  that is not the sink. Repair it where that is wrong rather than starting\n"
            "  again, and keep the bound it declares unless you can say why it is wrong.\n\n"
            "```c\n" + src.strip() + "\n```\n\n")


def witness_facts(target):
    """The call the program's PoC made, as a probe saw it: argument values, object extents,
    shared objects. One pre-state, not the domain."""
    path = os.path.join(os.path.dirname(getattr(target, "spec_file", "") or ""),
                        "witnesses", target.name + ".json")
    if not os.path.exists(path):
        return ""
    try:
        with open(path) as fh:
            w = json.load(fh)
    except (ValueError, OSError):
        return ""
    args = w.get("args") or {}
    if not args:
        return ""
    out = ["WHAT THE PROGRAM'S OWN CRASHING RUN PASSED THIS FUNCTION",
           "  Observed in the project's build, at the call that faulted. One call, not "
           "the domain: it shows a pre-state that reaches the bug, not every one."]
    for name, v in args.items():
        if v.get("kind") == "int":
            out.append(f"  {name} = {v['value']}")
        elif v.get("kind") == "null":
            out.append(f"  {name} was NULL")
        elif v.get("kind") != "ptr":
            out.append(f"  {name} was not a kind the probe reads")
        elif not v.get("measured", True):
            out.append(f"  {name} was a pointer; its object could not be measured here")
        else:
            ahead, behind = v.get("extent", 0), v.get("before", 0)
            where = ("pointing at the object's first byte" if behind == 0
                     else f"pointing {behind} bytes into its object")
            more = " or more" if v.get("capped") else ""
            shown = bytes.fromhex(v.get("bytes") or "")[:48]
            out.append(f"  {name}: {where}, with {ahead}{more} addressable bytes ahead, "
                       f"so the object is {behind + ahead}{more} bytes. It held {shown!r}"
                       + ("..." if ahead > 48 else ""))
    for r in w.get("relations") or []:
        d = r.get("delta", 0)
        out.append(f"  {r['of']} was {r['to']}{'' if not d else ' + %d' % d}, "
                   f"the same object, not a separate one.")
    return "\n".join(out) + "\n\n"


def access_facts(target):
    """What the engine found by following the reported access back through the
    function, so the agent does not have to rediscover it. These are facts about the
    vulnerable program, read off its own instructions; the harness still has to reach
    the access, and only the harness knows how."""
    a = ((getattr(target, "environment", None) or {}).get("access")) or {}
    if not a:
        return ""
    out = ["WHAT THE ENGINE FOUND AT THE REPORTED ACCESS",
           f"  It is a {a.get('kind')} at line {a.get('line')}, through {_where(a.get('through'))}."]
    d = a.get("index_drivers") or []
    if d:
        out.append("  The offset it reads at comes from " + ", ".join(_where(x) for x in d) + ".")
    elif a.get("index_is_loop"):
        out.append("  The offset it reads at is a loop variable, so what drives the loop drives it.")
    elif (a.get("index_constants") in ([], [0]) and (a.get("through") or {}).get("kind") == "param"
          and not a.get("index_is_loop")):
        # The access is at a fixed offset through a pointer the caller supplied, so
        # nothing inside the function moves it. The bug is then where that pointer
        # points, an address relationship the slice cannot read off value flow.
        out.append(f"  The offset it reads at is fixed, so nothing inside the function moves it: the\n"
                   f"  access goes through {_where(a.get('through'))} at a constant offset. For the\n"
                   f"  reported crash to happen that pointer must already be outside the object when\n"
                   f"  the function is called. What varies is where it points, not what it reads.")
    else:
        out.append("  The offset it reads at is computed inside the function.")
    if a.get("index_constants"):
        out.append(f"  Constants on the way to it: {', '.join(str(c) for c in a['index_constants'])}.")
    if a.get("length_args"):
        out.append("  Integer arguments it depends on: "
                   + ", ".join(_where(x) for x in a["length_args"]) + ".")
    if a.get("reads_through"):
        out.append("  It reads through: " + ", ".join(_where(x) for x in a["reads_through"]) + ".")
    if a.get("callees"):
        out.append("  Values it uses come back from: " + ", ".join(a["callees"]) + ".")
    g = a.get("guards") or []
    if g:
        kept = [x for x in g if x.get("excludes")]
        out.append(f"  {len(g)} branch(es) lie on the way there"
                   + (f", {len(kept)} of which must go one way to reach it" if kept else "")
                   + ". Your pre-state has to satisfy them.")
    out.append("  This is what the access depends on. Declare symbolic exactly what has to vary\n"
               "  among these for the reported crash to happen.")
    return "\n".join(out) + "\n"


WIDTH_RERUNS = 3          # synthesis runs again at a wider plan's width at most this many times


def _reexecs():
    """How many times synthesis has run again at another width (VP_DOMAIN_REEXEC)."""
    try:
        return int(os.environ.get("VP_DOMAIN_REEXEC") or 0)
    except ValueError:
        return 1


def width_may_move(n_job, w):
    """Whether synthesis may run again at width w from a run at n_job: the first time at any width, then while
    the plan keeps widening, up to WIDTH_RERUNS runs in all."""
    k = _reexecs()
    return k == 0 or (w > n_job and k < WIDTH_RERUNS)


def _ran_again():
    k = _reexecs()
    return (f"synthesis has already run again {'once' if k == 1 else f'{k} times'}"
            + (", the most it may" if k >= WIDTH_RERUNS else ""))


def local_taken(target):
    """The local of the function under test its module takes from the engine (local_rewrite.py), or None."""
    if target is None or not getattr(target, "directory", None):
        return None
    import local_rewrite
    return local_rewrite.taken(target.directory, target.function)


def global_taken(target):
    """The array at file scope the vulnerable module takes from the engine (local_rewrite.rewrite_global), or None."""
    if target is None or not getattr(target, "directory", None):
        return None
    import local_rewrite
    return local_rewrite.taken_global(target.directory)


def object_rule(target=None):
    """What the prompt says about the object the reported access goes past and about
    the bytes the function reads: the harness's own under the default runtime, the
    engine's under the object-gated one, two objects where the report's is not what the
    function reads, and the function's own local where the module takes it from the engine."""
    if engine.sink_mode():
        split = not ((((target.environment if target else {}) or {}).get("domain") or {})
                     .get("sink_is_input", True))
        common = ("  THIS TARGET RUNS OBJECT-GATED (VP_SINK_OBJECT=1): the engine owns the object the\n"
                  "  report says the access went past. In setup obtain it exactly once with\n"
                  "  vp_sink_object() and wire that pointer into the pre-state as the function\n"
                  "  expects to find it. The engine sizes it as the report sizes it, gives it live\n"
                  "  bytes before and past it, and declares the bound on it itself: do not call\n"
                  "  vp_bound_set, and do not allocate or klee_make_symbolic a buffer of your own\n"
                  "  for that object.\n")
        local = local_taken(target)
        if local:
            common += textwrap.fill(
                f"THE OBJECT IS A LOCAL OF {target.function}, `{local}`. Its declaration in the module "
                f"takes it from the engine (vp_sink_local()), so the function finds it by itself: call "
                f"vp_sink_object() once in setup as above, and do not pass it to {target.function} or "
                f"store it anywhere. Its bytes are not compared after the call, since a local is dead "
                f"once the function returns.", 86, initial_indent="  ", subsequent_indent="  ") + "\n"
        glob_ = None if local else global_taken(target)
        if glob_:
            common += textwrap.fill(
                f"THE OBJECT IS `{glob_}`, AN ARRAY THE MODULE DECLARES AT FILE SCOPE. The module takes it "
                f"from the engine (vp_sink_global()) wherever it names it, so {target.function} finds it by "
                f"itself: call vp_sink_object() once in setup as above, and do not pass it to "
                f"{target.function} or store it anywhere. Its bytes are compared after the call, as every "
                f"effect of the function is.", 86, initial_indent="  ", subsequent_indent="  ") + "\n"
        common += ("  WHAT VARIES IS YOURS TO DECLARE. The domain is the bytes you make symbolic with\n"
                   "  klee_make_symbolic, and nothing else: declare exactly what has to vary for the\n"
                   "  reported crash to happen, and leave everything else at the value the program\n"
                   "  would give it. Making more symbolic than the bug needs does not make the\n"
                   "  verdict stronger, it only makes the domain larger and the counts unreadable;\n"
                   "  making less means the crash cannot be reached at all. If the access is driven\n"
                   "  by an index or a length the caller passes, that argument is what varies. If it\n"
                   "  is driven by the bytes of the object itself, those bytes are what varies.\n"
                   "  DECLARE WHERE THE INPUT LIVES, near the top of the harness, with exactly one of\n"
                   "    #define VP_INPUT_LAYOUT VP_INPUT_PREFIX   (the object's first VP_N bytes)\n"
                   "    #define VP_INPUT_LAYOUT VP_INPUT_OWN      (memory of its own, apart from the object)\n"
                   "  The engine lays the input out as you declare it, and PREFIX where you declare\n"
                   "  nothing. vp_input() returns the input in either layout. What follows is what\n"
                   "  the engine derived from the report and the slice, a hint and not a rule.\n")
        if not split:
            return common + ("  Derived: VP_INPUT_PREFIX. Its VP_N bytes are symbolic already, so if the\n"
                             "  object's own bytes are what drive the access you need declare nothing further.")
        return common + ("  Derived: VP_INPUT_OWN.\n"
                         "  It is written into, not read from, and it starts out zeroed, as the caller\n"
                         "  would leave it. The bytes the function READS are a separate object: obtain\n"
                         "  them with vp_input(), vp_input_size() of them, symbolic already, and feed\n"
                         "  them to the function the way the program does, which may mean returning\n"
                         "  them one at a time from a callee you stand in for. Those bytes are the\n"
                         "  domain; the sink object is not.")
    return ("  Allocate MORE memory than the bound you declare, and make all of it symbolic in\n"
            "  a single klee_make_symbolic call over the whole object. The engine only makes a\n"
            "  whole memory object symbolic. The extra room past the declared end is deliberate:\n"
            "  a read that goes past the bound must stay inside live memory, so that the\n"
            "  declared bound is what notices it rather than the allocator.")


def length_rule(n):
    """What the prompt says about the input length: fixed by the tool, or the agent's to choose."""
    if n is not None:
        return (f"  Declare the input length as VP_N, guarded by `#ifndef VP_N` / `#define VP_N {n}` /\n"
                f"  `#endif`, and use VP_N everywhere; the engine reads the length from that declaration.")
    return ("  Choose the input length and declare it as VP_N, guarded by `#ifndef VP_N` /\n"
            "  `#define VP_N n` / `#endif`, using VP_N everywhere; the engine reads the length from\n"
            "  that declaration. The domain is every input of that length, so it must contain the\n"
            "  reported crashing input (given above at each length it is known for) and stay small\n"
            "  enough to explore exhaustively.")


# How long one agent call may take (VP_AGENT_TIMEOUT, default 1800s); the agent's budget, not the exploration's.
def agent_timeout():
    try:
        return max(60, int(os.environ.get("VP_AGENT_TIMEOUT", "1800")))
    except ValueError:
        return 1800


def tool_calls_of(root, rnd):
    """The agent's in-round tool calls for round rnd (phase1_tools' tool_calls.jsonl): counts by kind, and each
    check_harness result."""
    out = {"by_kind": {}, "check_harness": []}
    try:
        with open(os.path.join(root, "tool_calls.jsonl")) as fh:
            for ln in fh:
                try:
                    c = json.loads(ln)
                except ValueError:
                    continue
                if str(c.get("round")) != str(rnd):
                    continue
                out["by_kind"][c["kind"]] = out["by_kind"].get(c["kind"], 0) + 1
                if c["kind"] == "check_harness":
                    out["check_harness"].append(c.get("result", "")[:300])
    except OSError:
        pass
    return out


def tool_budget(timeout=None):
    """The agent's tool budget for one call: VP_TOOL_BUDGET (default 1800 s), kept at two thirds of the call's
    timeout at most, so the instruments tell the agent to submit (phase1_tools._spend) before the call is killed."""
    try:
        b = int(os.environ.get("VP_TOOL_BUDGET") or 1800)
    except ValueError:
        b = 1800
    return max(60, min(b, int((timeout or agent_timeout()) * 2 / 3)))


TIMEOUT_NOTE = ("NOTE: your last call ran out of time without a reply. Reply with the whole harness first, then "
                "explore if time is left; the tool budget warns you when it is spent.\n\n")


class ClaudeProposer(Proposer):
    """The real agent. It reads the program's tree through src_tools.py and runs the
    instruments of phase1_tools.py, which compile only the vulnerable module and only
    against a candidate-free view of its directory (blind.build_view); it has no tool of
    the CLI's own. So the patch is not on any path it can read: no candidate module, patch
    or patched source, and no verdict or classifier."""

    def __init__(self, target, N, report, model=None, timeout=None):
        self.target, self.N, self.report = target, N, report
        self.model, self.timeout = model, timeout or agent_timeout()
        self.transcript = []
        self.history = []        # every round's signal and detail, so the agent sees them all
        self.last = None
        self.retried_timeout = 0   # a slow call is retried once per run, not once per round
        self.usage = []          # one record per call: tokens, cost, seconds
        self.unavailable = None  # the agent's error text, where the last call was not a reply
        self.refused = None      # a safety classifier refused the prompt, not the account
        self.rate_limited = None # set instead when that text is a usage cap
        self.limit_waits = []    # each usage cap waited out in place: the message, until when, seconds
        # One agent, one question at a time: the CLI's session from the last call, continued on the next,
        # so the domain question follows the harness question rather than starting cold. Per instance, and the
        # candidate side builds its own, so no conversation crosses from there into patch-blind synthesis.
        self.session_id = None
        self.session_resets = []  # each session that could not be continued: the round and why

    def readable_roots(self, workdir):
        """The program's tree: the file tools serve it and the prompt quotes its call sites."""
        tree = self.target.source_tree()
        return [tree] if tree else []

    def instrument_view(self):
        """The candidate-free copy of the target directory the instruments compile against."""
        return blind.build_view(self.target)

    def instrument_roots(self, workdir):
        """The view, where the instruments run (run_claude offers them only where the agent
        has a tree); its include path reaches nothing else of the target directory."""
        return [self.instrument_view()] if self.target.source_tree() else []

    def ask(self, prompt, workdir):
        """The model's reply. It reads the tree through src_tools.py and may run the engine's
        build, slice, validate and explore on the vulnerable module before submitting."""
        from agent import claude_cli
        tree = next(iter(self.readable_roots(workdir)), None)
        reply = claude_cli.run_claude(prompt, cwd=workdir, model=self.model, tools="",
                                      timeout=self.timeout, label="vp_harness_synthesis",
                                      usage=self.usage, source_root=tree,
                                      target=self.target.name,
                                      work=os.path.join(workdir, "tools"),
                                      blind_dir=self.instrument_view() if tree else None,
                                      tool_budget=tool_budget(self.timeout),
                                      resume=self.session_id if session_on() else None)
        # the reply's own session, for the next question. record_usage already lifted it out of the CLI's JSON.
        if self.usage:
            self.session_id = self.usage[-1].get("session_id") or self.session_id
        return reply

    def ready(self):
        """(ok, why): the agent the environment selects can be called (claude_cli.agent_ready)."""
        from agent import claude_cli
        return claude_cli.agent_ready(self.model)

    def propose(self, rnd, signal, detail, workdir):
        if signal:
            self.history.append({"round": rnd, "signal": signal, "detail": detail})
        fb = ""
        if signal and self.last:
            # The honesty boundary, checked here rather than trusted upstream. This
            # is the only place a signal becomes text the agent reads, so it is the
            # only place the check has to hold.
            if not SIG.agent_visible(signal):
                raise AssertionError(
                    f"{signal} is not in the agent's vocabulary and must not reach "
                    f"a prompt; it is a fact about a candidate or the engine")
            fb = PREVIOUS.format(signal=signal, why=SIGNALS[signal],
                                 detail=detail[:600], harness=self.last,
                                 earlier=earlier_rounds(self.history[:-1]))
        prompt = prompt_for(self.target, self.N, self.report, fb)
        reply = self.answer(prompt, workdir)
        if reply is None:
            return os.path.join(workdir, "__missing__")
        files = extract_files(reply)
        code = files.get("harness.c")
        self.transcript.append({"round": rnd + 1, "signal": signal,
                                "prompt_bytes": len(prompt),
                                "got_code": bool(code), "got_closure": "closure.h" in files,
                                "reply_tail": reply[-300:]})
        out = os.path.join(workdir, "harness_agent.c")
        if code is None:
            return os.path.join(workdir, "__missing__")
        self.last = code
        write_text(out, code)
        place_closure(self.target, workdir, files.get("closure.h"))
        return out

    def answer(self, prompt, workdir):
        """The model's reply to `prompt`, or None where there is none: the reason is then in
        `unavailable`, and in `refused` or `rate_limited` where it was that. They name this call alone."""
        self.unavailable = self.refused = self.rate_limited = None
        reply = self.ask(prompt, workdir)
        if reply.startswith("[agent timed out]") and self.retried_timeout < 1:
            # A timed-out call was still working, so it is retried once per run, not per round.
            self.retried_timeout += 1
            reply = self.ask(prompt, workdir)
        if reply.startswith("[agent rate limited]"):
            # A usage cap with a reset time is waited out in place, then the same question asked again.
            now = _utcnow()
            at = reset_at(reply, now)
            if at is not None:
                import datetime
                until = at + datetime.timedelta(seconds=RATE_LIMIT_PAD)
                wait = (until - now).total_seconds()
                if 0 < wait <= RATE_LIMIT_MAX_WAIT:
                    self.limit_waits.append({"message": reply.strip()[:200], "until": until.isoformat(timespec="seconds"),
                                             "seconds": int(wait)})
                    print(f"  RATE_LIMIT_WAIT: {reply.strip()[len('[agent rate limited] '):][:160]}: waiting in place "
                          f"until {until:%Y-%m-%dT%H:%MZ} ({int(wait)} s), then the same question again", flush=True)
                    time.sleep(wait)
                    reply = self.ask(prompt, workdir)
        if reply.startswith("[agent rate limited]"):
            # A usage cap is waited out a bounded number of times rather than failing the task.
            for _ in range(RATE_LIMIT_TRIES):
                time.sleep(RATE_LIMIT_WAIT)
                reply = self.ask(prompt, workdir)
                if not reply.startswith("[agent rate limited]"):
                    break
            if reply.startswith("[agent rate limited]"):
                self.rate_limited = reply.strip()
                self.unavailable = reply.strip()
                return None
        if reply.startswith("[agent refused]"):
            # A classifier, not the account. Retrying the same prompt gets the same
            # answer, so the round budget is not spent on it and the run says which it
            # was: the remedy is verification for the account, not a different harness.
            self.refused = reply.strip()
            self.unavailable = reply.strip()
            return None
        if reply.startswith("[agent server error]"):
            # A server error is waited out, since abandoning the task discards the rounds already spent.
            for i in range(SERVER_ERROR_TRIES):
                time.sleep(SERVER_ERROR_WAIT * (i + 1))
                reply = self.ask(prompt, workdir)
                if not reply.startswith("[agent server error]"):
                    break
            if reply.startswith("[agent server error]"):
                self.unavailable = reply.strip()
                return None
        if reply.startswith("[agent error]") and getattr(self, "session_id", None) and _stale_session(reply):
            # The session could not be continued. One fresh start, so a question is not lost to a session
            # that expired between calls, and the run records that this answer did not follow the last.
            self.session_resets.append({"why": reply.strip()[:200], "at": len(self.usage)})
            print(f"  SESSION_RESET: the previous session could not be continued, asking again as a new one "
                  f"({reply.strip()[:120]})", flush=True)
            self.session_id = None
            reply = self.ask(prompt, workdir)
        if reply.startswith("[agent error]"):
            # not a reply: the round budget is not what ran out
            self.unavailable = reply.strip()
            return None
        # a call that timed out again comes back as its marker: a failed round, and the loop goes on
        return reply


def _stale_session(reply):
    """Whether an [agent error] is the CLI refusing the session id rather than a real failure. The exact text is
    the CLI's and may change, so this is deliberately broad: a false positive costs one fresh call, which is the
    safe direction, and a miss only costs the continued conversation."""
    low = (reply or "").lower()
    return "session" in low and any(w in low for w in ("not found", "no conversation", "does not exist",
                                                       "no such", "invalid", "expired", "unknown"))


class CommandProposer(ClaudeProposer):
    """Any model behind a command: the prompt on its stdin, the reply on its stdout.
    VP_AGENT names the command; VP_MODEL is passed through in its environment."""

    def __init__(self, target, N, report, command, model=None, timeout=None):
        super().__init__(target, N, report, model=model, timeout=timeout)
        self.command = command

    def ask(self, prompt, workdir):
        env = dict(os.environ, VP_MODEL=self.model or os.environ.get("VP_MODEL", ""))
        t0 = time.time()
        try:   # run from the tool directory, so `python3 agent/openai_compat.py` resolves anywhere
            r = subprocess.run(self.command, shell=True, input=prompt, capture_output=True,
                               text=True, timeout=self.timeout, cwd=L.SRC, env=env)
        except subprocess.TimeoutExpired:
            self.usage.append({"label": "command", "duration_ms": int((time.time() - t0) * 1000), "timed_out": True})
            return "[agent timed out]"
        # a command reports no tokens or cost; its wall time is what is known
        self.usage.append({"label": "command", "duration_ms": int((time.time() - t0) * 1000)})
        return r.stdout + (f"\n[stderr]\n{r.stderr[-1500:]}" if r.returncode and r.stderr else "")


class OpenAIProposer(ClaudeProposer):
    """The same agent through any OpenAI-compatible chat-completions endpoint with tool
    calling (agent/openai_agent.py), selected by VP_AGENT_BACKEND=openai. Only ask() differs:
    it makes ClaudeProposer.ask's call through run_agent rather than the claude CLI, with the
    same prompt, tree, instruments, candidate-free view, work root and budgets, and the reply
    comes back as the CLI's does."""

    def ask(self, prompt, workdir):
        from agent import openai_agent
        tree = next(iter(self.readable_roots(workdir)), None)
        return openai_agent.run_agent(prompt, cwd=workdir, model=self.model,
                                      timeout=self.timeout, label="vp_harness_synthesis",
                                      usage=self.usage, source_root=tree,
                                      target=self.target.name,
                                      work=os.path.join(workdir, "tools"),
                                      blind_dir=self.instrument_view() if tree else None,
                                      tool_budget=tool_budget(self.timeout),
                                      resume=self.session_id if session_on() else None)


def usage_log_path(target):
    """The one file every agent call of this task appends a usage row to. Under the work root, which `vp` mounts
    into every container, so the total survives the phases being separate processes and separate containers."""
    name = getattr(target, "name", None) or str(target or "task")
    return os.path.join(L.WORK, "usage_%s.jsonl" % re.sub(r"[^A-Za-z0-9_.-]", "_", str(name)))


def agent_proposer(target, N, report, model=None):
    """The agent the environment selects: VP_AGENT's command, VP_AGENT_BACKEND=openai's
    endpoint, else the claude CLI.

    Every proposer built here appends its calls to one usage log for the task (claude_cli.USAGE_LOG_ENV), so the
    cost cap covers the candidate-side harness agent and the stub and summary agents, not only this module's. An
    already-set value is left alone, so a caller may point it elsewhere."""
    from agent import claude_cli as _cc
    if not os.environ.get(_cc.USAGE_LOG_ENV):
        try:
            os.makedirs(L.WORK, exist_ok=True)
            os.environ[_cc.USAGE_LOG_ENV] = usage_log_path(target)
        except OSError:
            pass
    command = os.environ.get("VP_AGENT")
    if command:
        return CommandProposer(target, N, report, command, model=model)
    if (os.environ.get("VP_AGENT_BACKEND") or "claude") == "openai":
        return OpenAIProposer(target, N, report, model=model)
    return ClaudeProposer(target, N, report, model=model)


# ---------------------------------------------------------------- the loop
EMPTY_CLOSURE = "/* closure.h: what the module needs from the program, the agent's to supply */\n"


def place_closure(target, workdir, text):
    """The round's closure, where the module includes it (the target's closure.h) and
    beside the harness; none given means the empty one, so no earlier round's lingers."""
    text = text if text is not None else EMPTY_CLOSURE
    write_text(os.path.join(workdir, "closure_agent.h"), text)
    if target.closure or os.path.exists(target.path("closure.h")):
        write_text(target.path("closure.h"), text)
    derive_environment(target)


def derive_environment(target):
    """The checker and the domain, derived again each round until both are, since the agent's
    closure is what lets the module compile, and written to the target so later phases read
    the layout the contract was admitted under. A derived checker is kept and saved even when
    the domain is not: the object is then named in the program's terms, not only the harness's."""
    env = getattr(target, "environment", None) or {}
    if env.get("status") == "READY":
        return env
    try:
        import from_task
        got = from_task.derive_environment(target.directory, list(target.cflags), target.function,
                                           target.report, [n[2:] if n.startswith("a_") else n
                                                           for _, n in target.params],
                                           param_types=[t for t, _ in target.params])
    except Exception as e:
        return env
    if got.get("pending") or ("checker" not in got and env.get("reason")):
        return env                        # not read this round: keep what an earlier one found
    target.environment = got              # the run reads it from here
    derived = got.get("status") == "READY" or (got.get("checker") or {}).get("status") == "READY"
    if derived and getattr(target, "spec_file", ""):
        save_environment(target.spec_file, got)
    return target.environment


def save_environment(spec_file, env):
    """The derived environment into the target's file, replaced whole and atomically."""
    try:
        with open(spec_file) as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return
    d["environment"] = env
    tmp = spec_file + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(d, fh, indent=2); fh.write("\n")
    os.replace(tmp, spec_file)


def closure_facts(text):
    """What a closure supplies: its definitions by kind, for the contract to record."""
    body = re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)
    types = re.findall(r"^\s*typedef\b[^;{]*?\b([A-Za-z_]\w*)\s*;|^\s*(?:typedef\s+)?(?:struct|union|enum)\s+([A-Za-z_]\w*)\s*\{", body, re.M)
    return {"bytes": len(text),
            "macros": sorted(set(re.findall(r"^\s*#\s*define\s+([A-Za-z_]\w*)", body, re.M))),
            "types": sorted({n for pair in types for n in pair if n}),
            "functions": sorted(set(re.findall(r"^\s*(?:static\s+)?(?:inline\s+)?[\w\s*]+?\b([A-Za-z_]\w*)\s*\([^;{)]*\)\s*\{", body, re.M)))}


def agent_workdir(target, root):
    """What the agent can see. The vulnerable source and the harness contract, and
    nothing that would tell it what answer to produce."""
    d = os.path.join(root, "agent")
    os.makedirs(d, exist_ok=True)
    shutil.copy(target.path(target.vulnerable), d)
    for h in target.headers:
        shutil.copy(target.path(h), d)
    shutil.copy(os.path.join(L.CONTRACT_SYNTHESIS, "vp_harness.h"), d)
    return d


def usage_totals(records):
    """Calls, tokens, cost and seconds summed over the agent's usage records; a field no
    record carries (a command agent reports no tokens) stays None."""
    tot = {"calls": len(records), "input_tokens": None, "output_tokens": None,
           "cache_read_tokens": None, "cost_usd": None, "seconds": 0.0,
           "model": next((r.get("model") for r in records if r.get("model")), None)}
    for r in records:
        tot["seconds"] += (r.get("duration_ms") or 0) / 1000.0
        for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cost_usd"):
            if r.get(k) is not None:
                tot[k] = (tot[k] or 0) + r[k]
    tot["seconds"] = round(tot["seconds"], 1)
    tot["cost_unknown_calls"] = sum(1 for r in records if r.get("cost_unknown"))
    if tot["cost_usd"] is not None:
        tot["cost_usd"] = round(tot["cost_usd"], 4)
    return tot


def round_leak(target, harness_c, adir, n):
    """Why the agent's harness or closure pulls a candidate or a patch into this round's
    compiles (blind.compile_leak), naming the offending file, or None. The flags are the
    round's own, so the include record is the one the real build reads, and the module it
    reads pulls in the agent's closure where the build does."""
    arts = blind.Artifacts(target)
    try:
        sink = [f"-D{x}" for x in engine.sink_defines(target, n, harness_c)] if engine.sink_mode() else []
    except engine.BuildError:   # a refusal of the harness's shape is derive's to record
        sink = []
    flags = ([f"-DVP_N={n}", "-DVP_UNDER_KLEE", *sink, f"-I{L.CONTRACT_SYNTHESIS}",
              f"-I{engine.KINC}", *target.cflags, f"-I{engine.RT}"])
    cl = target.path("closure.h") if os.path.exists(target.path("closure.h")) \
        else os.path.join(adir, "closure_agent.h")
    texts = [("harness.c", read_text(harness_c, errors="replace"))]
    if os.path.exists(cl):
        texts.append(("closure.h", read_text(cl, errors="replace")))
    hit = blind.compile_leak(arts, [harness_c, target.path(target.vulnerable)], texts, flags, adir)
    return f"{hit[0]} {hit[1]}; the harness reaches it from {target.function}'s own build" if hit else None


def guard_shim(target):
    """shim.h ends by including the agent's closure.h, which may include shim.h back.
    A target built
    before from_task wrote the guard gets it here; the text is otherwise unchanged."""
    p = target.path("shim.h") if target.source else ""
    if not p or not os.path.exists(p):
        return
    t = read_text(p)
    if "VP_SHIM_H" not in t:
        write_text(p, "#ifndef VP_SHIM_H\n#define VP_SHIM_H\n" + t + ("" if t.endswith("\n") else "\n")
                   + "#endif /* VP_SHIM_H */\n")


def _shim_errors(target, files):
    out = set()
    for f in files:
        r = subprocess.run(["clang-14", "-fsyntax-only", "-ferror-limit=0", "-Wno-everything", *target.cflags, f],
                           capture_output=True, text=True, errors="replace")
        out |= {l for l in r.stderr.splitlines() if ": error: " in l}
    return out


def top_up_shim(target):
    """A shim.h written before a routine joined from_task's table gains it as close_module writes it: the
    redirect and the definition, ahead of closure.h. A routine a module file does not compile with (the
    program's own copy) is left out. Returns the names added."""
    import from_task
    p = target.path("shim.h") if target.source else ""
    if not p or not os.path.exists(p):
        return []
    old, mark = read_text(p), '#include "closure.h"\n'
    have = set(re.findall(r"^#define (\w+) (?:shim|vp__own)_\1$", old, re.M))
    add = [n for n in sorted(from_task.LIBC) if n not in have]
    if "shim_digit" not in old and "strtol" not in add:
        add = [n for n in add if n not in ("strtoll", "strtoul", "strtoull")]
    if not add or old.count(mark) != 1 or not re.search(r"^#define \w+ shim_\w+$", old, re.M):
        return []
    files = [target.path(f) for f in sorted(os.listdir(target.directory)) if f.endswith((".c", ".cpp"))
             and '#include "shim.h"' in read_text(target.path(f), errors="replace")[:4000]]
    base = _shim_errors(target, files)
    while add:
        write_text(p, old.replace(mark, "".join(f"#undef {n}\n#define {n} shim_{n}\n" for n in add) + "\n"
                                  + "".join(from_task.LIBC[n] + "\n" for n in add) + mark))
        new = _shim_errors(target, files) - base
        if not new:
            return add
        hit = {n for n in add if any(re.search(rf"\b(?:shim_)?{n}\b", l) for l in new)}
        add = [n for n in add if n not in hit] if hit else []
    write_text(p, old)
    return []


def synthesize(target, N, proposer, rounds, root, report="", max_time=900, verbose=True):
    os.makedirs(root, exist_ok=True)
    guard_shim(target)
    top_up_shim(target)
    adir = agent_workdir(target, root)
    # Synthesis is patch-blind, so no round starts while any tree the agent can reach -- the
    # source tree its file tools serve, or its instruments' include view -- holds a candidate or a patch.
    why = blind.exposed(target, proposer.readable_roots(adir) + proposer.instrument_roots(adir))
    if why:
        raise blind.CandidateVisible(why)
    history, signal, detail = resume_from(root)
    if history and verbose:
        print(f"  resuming: {len(history)} round(s) already spent here, the last on "
              f"{signal}", flush=True)
    usage = getattr(proposer, "usage", [])
    # harnesses already run at the escalated budget here, earlier in this tree included
    spent = escalated_spent(root, history)
    # `rounds` is this run's budget; resumed rounds do not count against it.
    start = len(history)
    # the contract synthesis loop (loop.py, VP_L_LOOP=1): the carve proposer's rounds only
    L4 = loop_start(target, N, root, proposer, bool(history), verbose) \
        if LOOP.enabled() and isinstance(proposer, CarveProposer) else None

    def _agent_mark():
        # in the loop the cycling guard counts the agent's rounds only: the analysis's identical drafts are not
        # the agent repeating itself
        if L4 is not None and history:
            history[-1]["agent_round"] = bool(getattr(proposer, "g_on", False))

    def _cycling():
        return cycling([h for h in history if h.get("agent_round")] if L4 is not None else history)

    def _end(**named):
        """No contract this round and no further round: the loop admits its best round or records UNDECIDED."""
        if L4 is not None:
            return loop_finish(L4, target, proposer, history, rounds, max_time, usage, root, adir, verbose, **named)
        _file(root, _record(proposer, history, rounds, max_time, usage, **named))
        return None, history
    for rnd in range(start, start + rounds):
        t0 = time.time()
        calls_before = len(usage)
        try:
            harness = proposer.propose(rnd, signal, detail, adir)
        except RoundSignal as e:
            # The proposer's own signal, before any harness: agent-visible ones go to the next
            # round, any other ends the run, as a signal from the derivation would.
            signal, detail = e.signal, e.detail
            history.append({"round": rnd + 1, "signal": signal, "detail": detail[:400],
                            "harness": None, "seconds": round(time.time() - t0, 1), "paths": 0,
                            "agent": usage_totals(usage[calls_before:])})
            _agent_mark()
            if verbose:
                print(f"  round {rnd+1}: {signal} -- {_headline(detail)}", flush=True)
            if not SIG.agent_visible(signal):
                return _end()
            why = _cycling()
            if why:
                if verbose:
                    print(f"\n  stopping after round {rnd+1}: {why}", flush=True)
                return _end(stopped_cycling=why)
            if L4 is not None:
                stop = loop_stop(L4, proposer, signal, usage)
                if stop:
                    if verbose:
                        print(f"\n  stopping after round {rnd+1}: {stop['stopped_loop']}", flush=True)
                    return _end(**stop)
            continue
        if getattr(proposer, "unavailable", None):
            if verbose:
                print(f"  round {rnd+1}: the agent gave no reply: {proposer.unavailable[:120]}", flush=True)
            return _end(unavailable=proposer.unavailable[:300])
        if not os.path.exists(harness):
            signal, detail = "BUILD_FAILED", "the harness file was not written"
            history.append({"round": rnd + 1, "signal": signal, "detail": detail})
            _agent_mark()
            if verbose:
                print(f"  round {rnd+1}: {signal} -- {detail}", flush=True)
            continue
        n = N if N is not None else L.declared_input_bytes(harness)
        if n is None:
            signal, detail = "BUILD_FAILED", "the harness declares no input length (#define VP_N n)"
            history.append({"round": rnd + 1, "signal": signal, "detail": detail})
            _agent_mark()
            if verbose:
                print(f"  round {rnd+1}: {signal} -- {detail}", flush=True)
            continue
        # An agent-written harness or closure that pulls a candidate or a patch into this
        # round's compiles has seen the patch: the run stops, it is not a harness to refine.
        leak = round_leak(target, harness, adir, n)
        if leak:
            raise blind.CandidateVisible(leak)
        # a harness this tree already ran at the escalated budget is not run again: that outcome stands
        last = getattr(proposer, "last", None)
        dig = hashlib.sha256(last.encode()).hexdigest()[:16] if last else None
        inputs = inputs_digest(adir, target.directory)
        if inputs in spent:
            was = spent[inputs]
            signal, detail = was["signal"], was["detail"]
            history.append({"round": rnd + 1, "signal": signal, "detail": detail[:400], "harness": dig,
                            "inputs": inputs, "seconds": round(time.time() - t0, 1), "paths": was.get("paths", 0),
                            "budget": dict(was["budget"], reused_from_round=was["budget"].get(
                                "reused_from_round", was["round"])),
                            "agent": usage_totals(usage[calls_before:])})
            _agent_mark()
            if verbose:
                print(f"  round {rnd+1}: {signal} -- the same harness as round {was['round']}, already run "
                      f"at {was['budget']['escalated'] or max_time}s"
                      + (f" with the backing capacity {was['budget']['sym_cap']['escalated']}"
                         if (was['budget'].get('sym_cap') or {}).get('escalated') else "")
                      + "; not run again", flush=True)
            why = _cycling()
            if why is not None:
                if verbose:
                    print(f"\n  stopping after round {rnd+1}: {why}", flush=True)
                return _end(stopped_cycling=why)
            continue
        work = os.path.join(root, f"round{rnd+1}")
        # the loop explores at the agent's bound value t (bounded.at); C4 stays at the real size
        t_round = L4.t if L4 is not None else None
        # Every run of the agent's harness derive makes -- native (declared_span, admission)
        # and under KLEE -- confines itself first, so the harness cannot read a candidate it
        # never named (blind.runtime_confiner); the engine in this process still reads the module.
        engine.HARNESS_PREEXEC = blind.runtime_confiner(target)
        try:
            with LOOP.at_t(t_round):
                c, facts, paths, notes = contract_mod.derive(target, harness, n, work, max_time=max_time)
            err = None
        except engine.BuildError as e:
            c = facts = paths = notes = None
            err = str(e)
        finally:
            engine.HARNESS_PREEXEC = None
        if err is None:
            signal, detail = diagnose(c, facts, paths, notes)
        else:
            signal, detail = "BUILD_FAILED", err
        # A round its time or memory limit stopped undecided runs once more at the escalated budget;
        # paths lost past a backing capacity of the allocation model raise the capacity in that same rerun.
        # In the loop no round takes a time or memory rerun: a run its limit stopped goes to the agent as it is,
        # whose edits (a bound, a recorded value, the boundary) are the designed answer; the capacity rerun stays,
        # since it keeps paths, not time. With the loop off, engine.escalation decides.
        budget = engine.budget(max_time, facts)
        agent_round = L4 is not None and bool(getattr(proposer, "g_on", False))
        # In the loop a run its clock merely ran out on still goes to the agent, whose edits are
        # the designed answer. One the driver had to kill with the solver among what stopped it is not:
        # the agent cannot edit its way out of a query the solver is stuck in, and the escalated run is
        # where engine.escalated_limits switches to STP with a per-query limit.
        stuck = bool(facts and facts.get("killed") and "solver" in engine.stopped_by(facts))
        esc = (engine.escalation(facts, max_time, signal)
               if err is None and (L4 is None or stuck) else None)
        caps0 = engine.run_caps()
        cesc = engine.cap_escalation(facts, signal) if err is None else None
        budget["sym_cap"] = engine.cap_budget(caps0, None)
        if esc or cesc:
            lim = engine.escalated_limits(facts) if esc else None
            if lim and engine.escalated_search():   # phase 1 only
                lim["search"] = engine.escalated_search()
            if verbose:
                print(f"  round {rnd+1}: {signal}"
                      + (f" stopped by {'/'.join(engine.stopped_by(facts))} at {max_time}s" if esc else "")
                      + f" -- {_headline(detail)}; the same harness again"
                      + (f" at {esc}s, {lim['memory']} MB" + (f", solver {lim['solver']}" if lim.get("solver") else "")
                         if esc else "")
                      + (f" with the backing capacity raised to {cesc}" if cesc else ""), flush=True)
            budget.update(escalated=esc, verdict_from=esc or max_time, base_outcome=signal,
                          base_detail=detail[:200], base_seconds=round(time.time() - t0, 1),
                          base_paths=len(paths) if paths else 0)
            base = f"{work}_{max_time}s" if esc else f"{work}_cap{caps0['block']}"
            shutil.rmtree(base, ignore_errors=True)
            os.replace(work, base)
            engine.HARNESS_PREEXEC = blind.runtime_confiner(target)
            saved = {k: os.environ.get(k) for k in ("VP_SYM_CAP_RUN", "VP_SINK_BACK_RUN")}
            if cesc:
                os.environ["VP_SYM_CAP_RUN"] = str(cesc["block"])
                if cesc["target"]:
                    os.environ["VP_SINK_BACK_RUN"] = str(cesc["target"])
            try:
                with engine.limits(lim), LOOP.at_t(t_round):
                    c, facts, paths, notes = contract_mod.derive(target, harness, n, work,
                                                                 max_time=esc or max_time)
                err = None
            except engine.BuildError as e:
                c = facts = paths = notes = None
                err = str(e)
            finally:
                engine.HARNESS_PREEXEC = None
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            if cesc:
                budget["sym_cap"] = engine.cap_budget(caps0, cesc)
            signal, detail = diagnose(c, facts, paths, notes) if err is None else ("BUILD_FAILED", err)
            if esc:
                engine.escalated_budget(budget, esc, facts)
            else:
                # a capacity-only rerun: the same time limit, the memory klee_limits gave it
                budget["verdict_rests_on"] = (facts or {}).get("budget_used") or budget["verdict_rests_on"]
                budget["escalated_stopped_at_limit"] = bool(facts and facts.get("halted"))
        if L4 is not None:
            # the KLEE feedback of every round, and V, VAL and COV where diagnose admitted (C4 holds)
            signal, detail = L4.after_round(
                rnd, target, harness, n, work, c, facts, paths, err, signal, detail, agent_round,
                lambda: loop_snapshot(target, proposer, harness, adir, n, c, rnd, budget), notes=notes)
            if getattr(L4, "named_calls", None):
                # the run left a recording: the callees go to the no-way-back rule, the requests to the next prompt
                for nm, at in L4.named_calls.items():
                    getattr(proposer, "g_named", {}).setdefault(nm, at)
                if L4.summary_requests and hasattr(proposer, "g_requests"):
                    proposer.g_requests = list(L4.summary_requests)
        # Which harness produced this round, so cycling() can tell a repeated answer from
        # a repeated attempt. The text itself would bloat the record; its digest is enough
        # to say whether two rounds submitted the same thing.
        rec = {"round": rnd + 1, "signal": signal, "detail": detail[:400], "harness": dig,
               "inputs": inputs, "seconds": round(time.time() - t0, 1),
               "paths": len(paths) if paths else 0, "budget": budget,
               "agent": usage_totals(usage[calls_before:])}
        if L4 is not None:
            rec["loop"] = (L4.rounds[-1] if L4.rounds else {}).get("criteria")
        history.append(rec)
        _agent_mark()
        if (budget["escalated"] or budget["sym_cap"]["escalated"]) and signal is not None:
            spent[inputs] = rec
        # A signal outside the agent's vocabulary is a fact about the engine or the
        # program, not something a further round could change. The loop ends on it here
        # rather than handing it to the proposer, whose honesty check would then stop the
        # run with a traceback instead of an outcome.
        if signal is not None and not SIG.agent_visible(signal):
            if verbose:
                print(f"  round {rnd+1}: {signal} -- {_headline(detail)}", flush=True)
                print(f"\n{signal}: it is a fact about the program or the engine, so no "
                      f"further round would change it", flush=True)
            return _end()
        if verbose:
            if signal is None:
                print(f"  round {rnd+1}: contract ADMITTED "
                      f"({rec['paths']} paths, {rec['seconds']}s"
                      + (f", at the escalated {esc}s budget" if esc else "") + ")", flush=True)
            else:
                print(f"  round {rnd+1}: {signal} -- {_headline(detail)}", flush=True)
            if L4 is not None and L4.last_criteria is not None:
                print(f"  loop: {LOOP.criteria_line(L4.last_criteria)}", flush=True)
        # A loop that has started repeating itself will keep repeating: end it and say so,
        # rather than spending the rest of the budget on rounds already seen.
        if signal is not None:
            why = _cycling()
            if why is not None:
                if verbose:
                    print(f"\n  stopping after round {rnd+1}: {why}", flush=True)
                return _end(stopped_cycling=why)
            if L4 is not None:
                stop = loop_stop(L4, proposer, signal, usage)
                if stop:
                    if verbose:
                        print(f"\n  stopping after round {rnd+1}: {stop['stopped_loop']}", flush=True)
                    return _end(**stop)
        if signal is None:
            return _admit(target, proposer, history, rounds, max_time, usage, root, adir, c, harness, n,
                          rnd + 1, budget, verbose, L4=L4, t=t_round)
    return _end()


def _includer_record(target):
    """A module that is a header: the includer it was built from and how it was chosen (includer.json), or None."""
    try:
        with open(target.path("includer.json")) as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    return {k: d.get(k) for k in ("status", "header", "includer", "chain", "how", "evidence", "generated")} \
        if d.get("status") == "chosen" else None


def frontier_stops(work):
    """The paths of a specification run under `work` that ended at the frontier (vp__frontier_spec's warning)."""
    k = 0
    for d, _dirs, files in os.walk(work):
        if "warnings.txt" in files:
            k += read_text(os.path.join(d, "warnings.txt")).count("vp_frontier_stop")
    return k


def frontier_same(c, c2, stops):
    """Whether the specification run is the same with the frontier on: both runs completed with the same paths
    and violating paths, and no path of the second ended at the frontier."""
    d, d2 = (c or {}).get("domain") or {}, (c2 or {}).get("domain") or {}
    v, v2 = (c or {}).get("violation") or {}, (c2 or {}).get("violation") or {}
    return bool(not stops and d.get("exploration_completed") and d2.get("exploration_completed")
                and d.get("paths") and d.get("paths") == d2.get("paths") and v.get("paths") == v2.get("paths"))


def frontier_unreached(target, c, harness, n, max_time, t=None):
    """Turn the frontier on (stubs.redirect_frontier) where the specification run never reaches it: F's capture
    wrapped callees the PoC run never called, and the admitted harness's run with the frontier on is the same run
    (frontier_same). C_vul is then one contract either way, and a candidate's path that runs on to such a call
    ends there, as it does under the probe's frontier (frontier_on). Patch-blind: the admitted harness and the
    vulnerable program."""
    if getattr(target, "frontier", False) or os.environ.get("VP_NO_FRONTIER_CHECK"):
        return False
    names = engine.frontier_names(target)
    if not names or not ((c or {}).get("domain") or {}).get("exploration_completed"):
        return False
    work = os.path.join(L.WORK, f"frontier_{target.name}_N{n}")
    shutil.rmtree(work, ignore_errors=True)
    ok, why, stops = False, "", 0
    target.frontier = True
    engine.HARNESS_PREEXEC = blind.runtime_confiner(target)
    try:
        with LOOP.at_t(t):
            c2 = contract_mod.derive(target, harness, n, work, max_time=max_time)[0]
        stops = frontier_stops(work)
        ok = frontier_same(c, c2, stops)
    except (Exception, SystemExit) as e:
        why = f"{type(e).__name__}: {str(e)[:160]}"
    finally:
        engine.HARNESS_PREEXEC = None
        target.frontier = ok
    if ok:
        p = os.path.join(target.directory, "carve_plan.json")
        try:
            cp = json.loads(read_text(p))
        except (OSError, ValueError):
            cp = {}
        if not isinstance(cp, dict) or not cp:
            cp = {"rz": materialize._vp_rz(), "split": False}
        cp["frontier"] = True
        write_text(p, json.dumps(cp))
    print("  frontier: " + (f"on, the specification run has the same {c['domain']['paths']} path(s) with it and "
                            f"none ends at a call the PoC run never reached ({', '.join(names[:6])}); a "
                            f"candidate's path that runs on to such a call ends there" if ok else
                            f"off, {stops} path(s) of the specification run end at a call the PoC run never reached"
                            if stops else f"off, the specification run with it is not the same run"
                            + (f" ({why})" if why else "")), flush=True)
    return ok


def _admit(target, proposer, history, rounds, max_time, usage, root, adir, c, harness, n, admitted_round, budget,
           verbose, L4=None, provenance=None, named=None, t=None):
    """The contract of round `admitted_round` written as the target's, with the harness and closure kept
    beside it and who wrote them (provenance); the loop's record (contract["loop"]) where the loop ran."""
    keep = os.path.join(L.WORK, f"harness_{target.name}_agent.c")
    path = contract_mod.contract_path(target, n)
    # Recorded rather than recomputed by the caller, so the run reports the
    # files it actually wrote and the naming rule lives in one place.
    c["synthesis"] = _record(proposer, history, rounds, max_time, usage,
                             harness=os.path.basename(keep), contract=os.path.basename(path), **(named or {}))
    # the exploration budget the admitted contract was derived at
    c["exploration_budget"] = budget
    shutil.copy(harness, keep)
    cl = os.path.join(adir, "closure_agent.h")
    if os.path.exists(cl):
        keep_cl = os.path.join(L.WORK, f"closure_{target.name}_agent.h")
        shutil.copy(cl, keep_cl)
        c["closure"] = dict(closure_facts(read_text(cl)), name=os.path.basename(keep_cl))
        c["synthesis"]["closure"] = os.path.basename(keep_cl)
    # The contract names the kept copy, which is the one a later run can find.
    c["harness"]["name"] = os.path.basename(keep)
    # who wrote the harness: the analysis's draft as emitted, or the agent's checked edit of it,
    # whose draft and diff are kept beside the harness
    if hasattr(proposer, "provenance"):
        c["provenance"] = provenance if provenance is not None else proposer.provenance(admitted_round)
        if c["provenance"]["kind"] != "analysis":
            for src, dst in (("harness_draft.c", f"harness_{target.name}_draft.c"),):
                shutil.copy(os.path.join(proposer.g_dir, src), os.path.join(L.WORK, dst))
            write_text(os.path.join(L.WORK, f"harness_{target.name}_agent.diff"),
                       harness_diff(proposer.g_draft, read_text(harness)))
            c["provenance"].update(draft=f"harness_{target.name}_draft.c",
                                   diff=f"harness_{target.name}_agent.diff")
        inc = _includer_record(target)
        if inc:
            c["provenance"]["module_includer"] = inc
        if L4 is not None:
            u = usage_totals(usage)
            # the totals of the whole loop; `round` stays the admitted one
            c["provenance"].update(agent_rounds=getattr(proposer, "g_rounds", 0), agent_calls=u["calls"],
                                   cost_usd=u["cost_usd"])
            c["loop"] = L4.record()
            c["provenance"]["loop"] = loop_provenance(L4, admitted_round)
            if t is not None:
                # a bounded contract is a family (loop.family), one contract per planned t from the admitted
                # harness; the master at the unsuffixed path is this one with "bounds" and "per_t"
                fam = LOOP.family(target, keep, n, max_time)
                if fam:
                    master, record = fam
                    c["bounds"], c["per_t"] = (master or {}).get("bounds"), (master or {}).get("per_t")
                    c["loop"]["t_explore"] = t
                    write_text(os.path.join(L.WORK, f"bounds_{target.name}.json"),
                               json.dumps(record, indent=1, default=str))
            write_text(os.path.join(L.WORK, f"loop_{target.name}.json"),
                       json.dumps({"loop": c["loop"], "provenance": c["provenance"]}, indent=1, default=str))
        # Who decided the domain, so no report rests on a width the tool chose in silence.
        # Guarded as well as guarding: this is a line of the report, and an admitted contract must not
        # go unwritten because of it.
        try:
            dp = domain_provenance(getattr(proposer, "domain_rec", None),
                                   getattr(proposer, "domain_widen", None))
            if dp:
                c["provenance"]["domain"] = dp
                # Printed here rather than in contract.py's report, which runs before this attachment.
                print(f"  domain: {dp.get('by')}, {dp.get('released')} location(s) free, "
                      f"{dp.get('held')} held, {dp.get('steps')} step(s)", flush=True)
                for _why in dp.get("agent_domain_failed") or []:
                    print(f"  DOMAIN_NARROWED_BY_TOOL: the agent's domain did not hold: {str(_why)[:200]}",
                          flush=True)
        except Exception as _e:
            print(f"  domain provenance not recorded: {type(_e).__name__}: {str(_e)[:160]}", flush=True)
        c["synthesis"]["provenance"] = c["provenance"]
        if verbose:
            pv = c["provenance"]
            print(f"  PROVENANCE: {pv['kind']} (agent rounds {pv['agent_rounds']}, agent calls "
                  f"{pv['agent_calls']}, cost {pv['cost_usd']})"
                  + (f" label={c['loop'].get('label')}" if L4 is not None else ""), flush=True)
    if getattr(proposer, "records_plan", False):
        frontier_unreached(target, c, harness, n, max_time, t)
    contract_mod.write_contract(c, path)
    _file(root, c["synthesis"])
    return c, history


def _dcount(v):
    """A count from a field the widening records either as a collection or as an already-made number.
    self.domain_rec holds "steps" as len(...) of the steps in some places and as the steps themselves in others."""
    if isinstance(v, (list, tuple, dict, set)):
        return len(v)
    if isinstance(v, bool):
        return 0
    if isinstance(v, (int, float)):
        return max(0, int(v))
    return 0


def _dreasons(v):
    """The agent's failed-validation reasons as a list, whatever the record holds: a list of them, one
    string, or nothing."""
    if isinstance(v, (list, tuple)):
        return [str(x)[:300] for x in v if x]
    return [str(v)[:300]] if v else []


def domain_provenance(rec, extra=None):
    """Who decided the domain, out of the widening's record: the agent's submitted domain, or the tool's own
    stepping after the agent's did not hold up validation.

    widen.py records the reasons in rec["submit_failed"] and dumps them to widen.json. This report makes them visible, so a verdict
    that rests on a width the tool chose says so. It reports and does not gate.

    `extra` is the fuller record beside the summary (CarveProposer.domain_widen, every key of the
    widening but steps and closure), read for what a summary drops: released, agent_rounds,
    submit_failed. Fields are taken from rec first, then extra.

    This function cannot raise. It exists to print a line.
    A shape it has not seen costs a line of the report, never the run."""
    try:
        if not isinstance(rec, dict):
            return {}
        ex = extra if isinstance(extra, dict) else {}
        get = lambda k: rec.get(k) if rec.get(k) is not None else ex.get(k)
        failed = _dreasons(get("submit_failed"))
        rounds = _dcount(get("agent_rounds")) or _dcount(get("rounds"))
        # Only from evidence. A missing assumes_kept is not proof that the tool chose the width: on the
        # summary path it is simply absent.
        if failed:
            by = "the tool's stepping, the agent's domain having failed validation"
        elif get("assumes_kept") is not None:
            by = "the agent's submitted domain"
        elif rounds:
            by = f"the agent's domain, accepted after {rounds} round(s)"
        else:
            by = "not recorded"
        out = {"source": get("source") or "path widening", "by": by,
               "held": _dcount(get("held")), "released": _dcount(get("released")),
               "separates": bool(get("separates")), "steps": _dcount(get("steps")),
               "agent_rounds": rounds}
        if failed:
            out["flags"] = ["DOMAIN_NARROWED_BY_TOOL"]
            out["agent_domain_failed"] = failed
        if get("stop"):
            out["stop"] = str(get("stop"))[:300]
        return out
    except Exception as e:                      # never the reason a contract goes unwritten
        return {"by": "not recorded", "error": f"{type(e).__name__}: {str(e)[:200]}"}


def _record(proposer, history, rounds, max_time, usage, **named):
    """The synthesis record: every round's signal and detail, the budget, and what
    the agent cost, whether or not a contract came of it."""
    return {"rounds": len(history), "history": history,
            "budget": {"rounds": rounds, "max_time": max_time, "max_memory": engine.base_memory(),
                       "escalated_time": engine.escalated_time(), "escalated_memory": engine.escalated_memory()},
            "seconds": round(sum(h.get("seconds", 0) for h in history), 1),
            "agent": type(proposer).__name__.replace("Proposer", "").lower(),
            "model": getattr(proposer, "model", None) or usage_totals(usage)["model"],
            "usage": usage_totals(usage),
            **({"cost_prior": LOOP.cost_prior(),
                "cost_total": round((usage_totals(usage)["cost_usd"] or 0.0) + LOOP.cost_prior(), 4)}
               if LOOP.cost_prior() else {}),
            "transcript": getattr(proposer, "transcript", []), **_callee_drops(proposer),
            "draft_validation": draft_validation(history),
            **({"limit_waits": waits} if (waits := getattr(getattr(proposer, "agent", None) or proposer,
                                                         "limit_waits", None)) else {}),
            # whether the questions were one continued conversation, and each session that could not be continued
            "session": {"continued": bool(session_on()),
                        "resets": list(getattr(getattr(proposer, "agent", None) or proposer,
                                               "session_resets", None) or [])},
            **({"agent_edit": {"rounds": proposer.g_rounds, "log": proposer.g_log}}
               if getattr(proposer, "g_on", False) else {}), **named}


def draft_validation(history):
    """The analysis's draft before any agent edit (the ablation "draft only"): its rounds and how the last one ended,
    admitted (signal None) or the failing check, with the loop's criteria line where the loop ran."""
    drafts = []
    for h in history:
        if h.get("agent_round"):
            break
        drafts.append(h)
    if not drafts:
        return None
    last = drafts[-1]
    return {"rounds": len(drafts), "admitted": last.get("signal") is None, "signal": last.get("signal"),
            "detail": str(last.get("detail") or "")[:400], "criteria": last.get("loop")}


def _callee_drops(proposer):
    """The carve's Step 9 rules the caps left out (from_task's callee_rules.json), or nothing."""
    tdir = getattr(getattr(proposer, "target", None), "directory", None)
    try:
        with open(os.path.join(tdir, "callee_rules.json")) as fh:
            d = json.load(fh)
        return {"callee_rules_dropped": int(d.get("dropped") or 0), "callee_rules_dropped_why": d.get("why") or {}}
    except (OSError, TypeError, ValueError):
        return {}


# ---------------------------------------------------------------- the contract synthesis loop (loop.py)
def loop_start(target, N, root, proposer, resumed, verbose=True):
    """The loop's state for this task: the facts, F's call tree and the lines COV asks for."""
    st = LOOP.LoopState(target, N if N is not None else (L.DEFAULT_N or 2), root)
    # every KLEE run of the loop keeps what the feedback reads (klee_feedback: the exec tree, stderr, run.json)
    os.environ["VP_KLEE_FEEDBACK"] = "1"
    try:
        carve = materialize.Carve.load(proposer.carve_dir)
        text = carve_facts(carve, None, b"")
    except Exception:                     # the facts then come without the carve's summary
        carve, text = None, ""
    try:
        st.start(carve, text)
    except Exception as e:                # the loop runs on; COV then has no lines to ask for
        st.start_error = f"{type(e).__name__}: {str(e)[:300]}"
        st.scope = {"slice": {"in": [], "out": [], "no_code": []}, "impacted": {}, "tree": []}
        st.facts, st.facts_md = st.facts or {}, st.facts_md or ""
    if resumed:
        st.load_held()
    proposer.loop = st
    if verbose:
        sc = st.scope or {}
        print(f"  loop: facts from {st.facts_source or 'nowhere'}"
              + (f" ({st.start_error})" if getattr(st, "start_error", None) else "")
              + f"; F's call tree {len(sc.get('tree') or [])} function(s); COV asks for slice lines "
              f"{' '.join(map(str, sc.get('slice', {}).get('in') or [])) or '-'}"
              + "".join(f", {p} {' '.join(map(str, x.get('in') or [])) or '-'}"
                        for p, x in sorted((sc.get("impacted") or {}).items()))
              + "".join(f"; {p} outside the call tree {' '.join(map(str, x['out']))}"
                        for p, x in sorted((sc.get("impacted") or {}).items()) if x.get("out")), flush=True)
    return st


def loop_snapshot(target, proposer, harness, adir, n, c, rnd, budget):
    """What admitting this round later needs: its contract, harness, closure, plan and PoC input."""
    import copy
    cl, cp = os.path.join(adir, "closure_agent.h"), target.path("carve_plan.json")
    return {"c": copy.deepcopy(c), "harness": read_text(harness),
            "closure": read_text(cl) if os.path.exists(cl) else None,
            "carve_plan": read_text(cp) if os.path.exists(cp) else None,
            "poc": bytes(target.poc_for(n) or b"") or None, "n": n, "budget": dict(budget),
            "provenance": proposer.provenance(rnd + 1) if hasattr(proposer, "provenance") else None}


def loop_stop(L4, proposer, signal, usage):
    """Why the loop stops after this round, or None: its cost cap, or a criterion only the agent can act on
    with no agent to ask (VP_NO_AGENT)."""
    u = usage_totals(usage)
    cost, prior = u["cost_usd"] or 0.0, LOOP.cost_prior()
    try:                                   # what this attempt has spent so far, for the runner's tracker
        with open(os.path.join(L4.dir, "usage_live.json"), "w") as fh:
            json.dump({"calls": u.get("calls"), "cost_usd": round(cost, 4), "cost_prior": prior,
                       "t": time.time()}, fh)
    except (OSError, AttributeError, TypeError):
        pass
    # every agent of every phase, not this proposer alone; its own total stands where the log is absent
    shared = max(cost, LOOP.spent())
    if shared > cost:
        print(f"  cost: ${shared:.2f} spent on this task by every agent, of which ${cost:.2f} by this one",
              flush=True)
    if shared + prior >= LOOP.cost_cap():
        return {"stopped_loop": f"cost cap: ${shared + prior:.2f} spent of ${LOOP.cost_cap():.2f}"
                                + (f" (${prior:.2f} in earlier attempts)" if prior else "")}
    if signal in LOOP.LOOP_SIGNALS and not getattr(proposer, "edit", False):
        return {"stopped_loop": f"{signal} and no agent to edit the harness; the analysis has no further move"}
    return None


def loop_finish(L4, target, proposer, history, rounds, max_time, usage, root, adir, verbose, **named):
    """The loop is over without a round meeting every criterion: the best round that met V, VAL and C4 is
    admitted, its missing lines labelled partial; without one the task is UNDECIDED with its cause. A lost
    agent leaves the run to be resumed (AGENT_UNAVAILABLE)."""
    if named.get("unavailable"):
        _file(root, _record(proposer, history, rounds, max_time, usage, loop=L4.record(), **named))
        return None, history
    h = L4.held
    if h is not None:
        harness = os.path.join(adir, "harness_held.c")
        write_text(harness, h["harness"])
        place_closure(target, adir, h["closure"])
        if h.get("carve_plan") is not None:
            write_text(target.path("carve_plan.json"), h["carve_plan"])
        if h.get("poc"):
            target.poc[h["n"]] = bytes(h["poc"])
        if verbose:
            print(f"  loop: the best round, {h['round']}, is admitted: V, VAL and C4 hold; "
                  f"{LOOP.criteria_line(h['criteria'])}", flush=True)
        return _admit(target, proposer, history, rounds, max_time, usage, root, adir, h["c"], harness, h["n"],
                      h["round"], h["budget"], verbose, L4=L4, provenance=h.get("provenance"), t=h.get("t"),
                      named=dict(named, loop_end=named.get("stopped_loop") or named.get("stopped_cycling")
                                 or (history[-1]["signal"] if history else None)))
    stopped = named.get("stopped_loop") or ""
    L4.undecided = L4.cause(history[-1]["signal"] if history else None,
                            "cost cap" if stopped.startswith("cost cap") else None)
    _file(root, _record(proposer, history, rounds, max_time, usage, loop=L4.record(), undecided=L4.undecided,
                        **named))
    return None, history


def loop_provenance(L4, admitted_round):
    """The loop's part of the provenance: the label and criteria, E, and every edit with the feedback behind it."""
    rec = L4.record()
    edits = []
    for r in L4.rounds:
        if r.get("agent"):
            edits.append({"round": r["round"], "kinds": L4.edits.get(r["round"]) or [],
                          "outcome": r.get("signal") or "admitted", "criteria": r.get("criteria"),
                          "feedback": r.get("feedback"), "t": r.get("t")})
    adm = L4.edits.get(admitted_round) or []
    kinds = {e["kind"]: e for e in adm}
    return {"label": rec.get("label"), "criteria": rec.get("criteria"), "coverage": rec.get("coverage"),
            "admitted_round": admitted_round,
            "E": {"t_explore": rec.get("t_explore"), "bounds": getattr(L4, "bound", None),
                  "symbolic_added": (kinds.get("widen") or {}).get("at") or [],
                  "stubs": (kinds.get("stub") or {}).get("at") or [],
                  "replay_drops": (kinds.get("replay drop") or {}).get("at") or [],
                  "additions": (kinds.get("addition") or {}).get("at") or [],
                  # the carved bytes E keeps at their PoC values (an agent-admitted round: its checked
                  # symbolic locations; the draft: the analysis's input locations, not listed by location)
                  "kept_at_poc": LOOP.kept_at_poc(L4.regions, L4.locs.get(admitted_round), L4.facts),
                  "symbolic_at": L4.locs.get(admitted_round) or "the draft's input locations"},
            "edits": edits, "facts": L4.facts_source, "feedback": L4.feedback_source}


# The target's own files a derivation reads besides the harness directory: the carve and its
# pre-state (never a candidate, nor a patched PoC record).
PRESTATE_FILES = ("carve.json", "carve_plan.json", "allocator.json", "closure.h", "shim.h", "witness.json")


def inputs_digest(adir, tdir=None):
    """One digest of every file of the round's harness directory (harness, closure, carved
    regions, module copy) and of the target's carve files, so a round is known to rerun
    exactly what an earlier one ran."""
    files = []
    for dp, dns, fns in os.walk(adir):
        dns.sort()
        files += [os.path.join(dp, fn) for fn in sorted(fns)]
    if tdir and os.path.isdir(tdir):
        files += [os.path.join(tdir, fn) for fn in sorted(os.listdir(tdir))
                  if fn in PRESTATE_FILES or re.fullmatch(r"region_\d+\.bin", fn)]
    h = hashlib.sha256()
    for p in files:
        if os.path.isfile(p) and not os.path.islink(p):
            h.update(os.path.basename(p).encode() + b"\0")
            with open(p, "rb") as fh:
                h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()[:16]


def escalated_spent(root, history=()):
    """{inputs digest: round record} for each round run at the escalated budget without a
    contract, in this run's history or the synthesis.json an earlier run left in root."""
    recs = list(history)
    try:
        with open(os.path.join(root, "synthesis.json")) as fh:
            recs = (json.load(fh).get("history") or []) + recs
    except (OSError, ValueError):
        pass
    spent = {}
    # the round that ran it first; a reused record carries its outcome on when that one is gone
    # (a candidate's re-derive rewrites synthesis.json with its reused round only)
    for first in (True, False):
        for h in recs:
            b = h.get("budget") or {}
            # a run at a lower memory cap than today's escalated one is not today's escalation
            mem = (b.get("escalated_limits") or {}).get("memory", 0)
            if (h.get("inputs") and h.get("signal") and b.get("escalated")
                    and mem >= engine.escalated_memory()
                    and ("reused_from_round" not in b) == first):
                spent.setdefault(h["inputs"], h)
    return spent


def resume_from(root):
    """Rounds already spent, carried forward only when the last run lost its agent
    (AGENT_UNAVAILABLE): (history, last signal, last detail)."""
    p = os.path.join(root, "synthesis.json")
    if not os.path.exists(p):
        return [], None, ""
    try:
        with open(p) as fh:
            rec = json.load(fh)
    except (ValueError, OSError):
        return [], None, ""
    if not rec.get("unavailable"):
        return [], None, ""
    hist = [h for h in (rec.get("history") or []) if h.get("signal")]
    if not hist:
        return [], None, ""
    return hist, hist[-1].get("signal"), hist[-1].get("detail") or ""


def _file(root, record):
    """The record under the synthesis tree, where a run without a contract still finds it."""
    with open(os.path.join(root, "synthesis.json"), "w") as fh:
        json.dump(record, fh, indent=1)


def object_fits(target, N):
    """Why an N-byte domain cannot stand for the reported object, or None.

    The engine sizes the sink object as the report sizes it and lets the input be the
    object's first N bytes, so the two differing is the ordinary case and nothing is
    refused. Only a report that names no size leaves the object standing in at the
    domain's length, which asks a question the function was never asked.
    """
    o = (getattr(target, "report", None) or {}).get("object") or {}
    if not (N and o.get("kind") in ("stack", "global")):
        return None
    if o.get("size"):
        return None            # the engine sizes it from the report; the input is a prefix of it
    where = f" in {o['frame']}" if o.get("frame") else ""
    return (f"the reported object is a {o['kind']} object '{o.get('name')}'{where} whose size the "
            f"report does not give, so a {N}-byte object would stand in for one of unknown size")


def object_reachable(target):
    """Why the reported object is a local of the function under test, by the module's own
    reading of the access, or None. take_local() makes such a local the engine's object."""
    base = (((getattr(target, "environment", None) or {}).get("checker") or {}).get("base") or {})
    if base.get("kind") != "local":
        return None
    return (f"the reported object is {base.get('name')!r}, a local of {target.function}, "
            f"which the module's own reading of the access confirms")


def take_local(target):
    """Where the reported object is a local of the function under test, the vulnerable module
    rewritten so the engine's object takes its place (local_rewrite.py) and the run made
    under VP_LOCAL_OBJECT, as by hand; why that cannot be done, or None. run.py rewrites
    each candidate alike before it is judged."""
    why = object_reachable(target)
    if why is None:
        return None
    import local_rewrite
    name = target.environment["checker"]["base"].get("name")
    if not name:
        return f"{why}, and it carries no name for local_rewrite.py to take"
    obj = (getattr(target, "report", None) or {}).get("object") or {}
    at = obj.get("line") if obj.get("kind") == "stack" and obj.get("name") == name else None
    try:
        got = local_rewrite.rewrite_versions(target.directory, target.function, name, only=(), line=at)
    except local_rewrite.Refused as e:
        return f"{why}, and local_rewrite.py cannot make it the engine's object: {e}"
    os.environ["VP_LOCAL_OBJECT"] = "1"
    line = (got.get(target.vulnerable) or {}).get("line")
    print(f"{why}: {target.vulnerable} takes the engine's object in its place at line {line} "
          f"(local_rewrite.py), and each candidate is rewritten alike before it is judged")
    return None


def take_global(target):
    """Where the reported object is an array the module declares at file scope and the carve holds no
    target region (CARVE_NO_TARGET) or holds that array as its target region, the module
    rewritten so the engine's object takes its place (local_rewrite.rewrite_global) and the run made
    under VP_LOCAL_OBJECT; why that cannot be done, or None where it is done or does not apply.
    run.py rewrites each candidate alike."""
    obj = (getattr(target, "report", None) or {}).get("object") or {}
    name = obj.get("name")
    if obj.get("kind") != "global" or not name or not getattr(target, "directory", None):
        return None
    import local_rewrite
    if local_rewrite.taken_global(target.directory) == name:
        os.environ["VP_LOCAL_OBJECT"] = "1"
        return None
    cd = materialize.carve_dir(target)
    if cd is None:
        return None
    try:
        carve = materialize.Carve.load(cd)
    except Exception:
        return None
    if (carve.d.get("split") or {}).get("size"):
        return None
    held = carve.target_region in carve.regions
    if held and not materialize.carved_global(carve, name):
        return None
    try:
        got = local_rewrite.rewrite_global_versions(target.directory, name, only=())
    except local_rewrite.Refused as e:
        return (f"the reported global {name!r} is "
                + ("carved, but the function names the module's own array" if held else "in no carved region")
                + f", and local_rewrite.py cannot take it: {e}")
    os.environ["VP_LOCAL_OBJECT"] = "1"
    line = (got.get(target.vulnerable) or {}).get("line")
    print(f"the reported object is {name!r}, an array {target.vulnerable} declares at file scope and "
          + ("the carve holds as its target region" if held else "no carved region holds")
          + f": it takes the engine's object in its place at line {line} (local_rewrite.py), "
          + ("that object is filled with the carved bytes, " if held else "")
          + "and each candidate is rewritten alike before it is judged")
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("N", nargs="?", type=int, default=L.DEFAULT_N,
                    help="input length in bytes; by default the agent chooses and declares it")
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--scripted", action="store_true",
                    help="use the fixed sequence instead of an agent")
    ap.add_argument("--model", default=os.environ.get("VP_MODEL") or None)   # as record_run and verify
    ap.add_argument("--max-time", type=int, default=900)
    a = ap.parse_args()

    target = targetspec.TARGETS[targetspec.default_target()]
    why = object_fits(target, a.N)
    if why:
        print(f"OBJECT_SIZE_FIXED: {why}")
        return 1
    why = None if os.environ.get("VP_LOCAL_OBJECT") else take_local(target)
    if why:
        print(f"OBJECT_IS_LOCAL: {why}")
        return 1
    if not os.environ.get("VP_LOCAL_OBJECT") and not a.scripted:
        why = take_global(target)
        if why:
            print(f"the reported global stays the module's own: {why}")
    # A carve makes the harness mechanical: when carve.json sits in the target's
    # directory, the pre-state is the real one and CarveProposer materializes the harness
    # with no agent. Targets without a carve keep the agent path. VP_NO_CARVE forces the
    # agent even where a carve exists.
    carve_dir = None if a.scripted else materialize.carve_dir(target)
    use_carve = carve_dir is not None and not os.environ.get("VP_NO_CARVE")
    if not a.scripted and not use_carve:
        from agent import claude_cli
        ok, why = claude_cli.agent_ready(a.model)
        if not ok:
            print(f"AGENT_UNAVAILABLE: {why}")
            return 1
        print(f"agent: {why}")
    command = os.environ.get("VP_AGENT")
    backend = os.environ.get("VP_AGENT_BACKEND") or "claude"     # agent_ready refused any other name
    report = report_for(target)
    root = os.path.join(L.WORK, f"synth_{target.name}" + (f"_N{a.N}" if a.N else ""))
    prop = (ScriptedProposer() if a.scripted else
            CarveProposer(target, a.N, carve_dir, agent=agent_proposer(target, a.N, report, a.model))
            if use_carve else agent_proposer(target, a.N, report, a.model))
    if use_carve:
        # the carve may name functions its pointer words reach: inside the analysis boundary
        try:
            import boundary
            b = boundary.close(target)
            if b["appended"]:
                print(f"boundary: the program's own {', '.join(b['appended'])} appended")
        except RuntimeError as e:
            print(f"boundary: not closed: {str(e)[:200]}")
    print(f"contract synthesis: synthesising a harness for {target.function}, "
          f"domain = {f'all {a.N}-byte inputs' if a.N else 'chosen by the agent'}, up to {a.rounds} rounds")
    print(f"proposer: {'scripted' if a.scripted else 'carve' if use_carve else command or backend}\n")
    try:
        c, hist = synthesize(target, a.N, prop, a.rounds, root, report=report,
                             max_time=a.max_time)
    except blind.CandidateVisible as e:
        print(f"CANDIDATE_VISIBLE: {e}")
        return 1
    print()
    w = DG.width_of(target)
    if c is None and hist and hist[-1].get("signal") == "DOMAIN_WIDTH" and w and w != a.N \
            and width_may_move(a.N, w):
        # the domain is the deciding bytes as needed: synthesis again at the gated plan's width, while it widens
        print(f"DOMAIN_WIDTH: {hist[-1]['detail']}", flush=True)
        argv = list(sys.argv)
        if len(argv) > 1 and argv[1] == str(a.N):
            argv[1] = str(w)
        else:
            argv.insert(1, str(w))
        sys.stdout.flush()
        os.execve(sys.executable, [sys.executable] + argv, dict(os.environ, VP_DOMAIN_REEXEC=str(_reexecs() + 1)))
    if c is None and getattr(prop, "rate_limited", None):
        print(f"\nAGENT_RATE_LIMITED: {prop.rate_limited[len('[agent rate limited] '):]}")
        return None
    if c is None and getattr(prop, "refused", None):
        print(f"\nAGENT_REFUSED: {prop.refused[len('[agent refused] '):]}")
        return 2
    if c is None and getattr(prop, "unavailable", None):
        print(f"\nAGENT_UNAVAILABLE: {prop.unavailable[len('[agent error] '):] if prop.unavailable.startswith('[agent error] ') else prop.unavailable}"
              f" (after {len(hist)} round(s))")
        return 1
    if c is None and hist and hist[-1]["signal"] in ("CARVE_NEEDS_EXTENT", "CARVE_NO_TARGET", "CARVE_EXTENT_TOO_LARGE",
                                                     "CARVE_UNPLACED"):
        print(f"\n{hist[-1]['signal']}: {hist[-1]['detail']}")
        return 1
    lp = getattr(prop, "loop", None)
    if c is None and lp is not None and lp.undecided:
        u = lp.undecided
        print(f"\nUNDECIDED: {u['criterion']}: {u.get('signal') or '-'}: {u.get('detail') or ''} "
              f"(after {len(hist)} round(s))")
        u = usage_totals(getattr(prop, "usage", []))
        print(f"  agent: {u['calls']} call(s), {u['seconds']}s" + (f", ${u['cost_usd']}" if u["cost_usd"] is not None else ""))
        return 1
    if c is None:
        last = hist[-1]["signal"] if hist else "none"
        print(f"\nSYNTHESIS_BUDGET_EXHAUSTED: no contract after {len(hist)} of {a.rounds} "
              f"round(s); the last signal was {last}")
        u = usage_totals(getattr(prop, "usage", []))
        print(f"  agent: {u['calls']} call(s), {u['seconds']}s"
              + (f", {u['input_tokens']} in / {u['output_tokens']} out tokens" if u["input_tokens"] is not None else "")
              + (f", ${u['cost_usd']}" if u["cost_usd"] is not None else ""))
        return 1
    print(f"contract admitted after {c['synthesis']['rounds']} round(s)")
    print(f"  bound declared by the harness: {c['bound_expression']}")
    print(f"  domain: {c['domain']['paths']} paths, "
          f"exploration {'completed' if c['domain']['exploration_completed'] else 'PARTIAL'}")
    print(f"  violation: {c['violation']['paths']} path(s), witness "
          f"{bytes(c['violation']['witness'])!r}")
    print(f"  bound checked on {c['bound_validation']['scope']}, "
          f"{c['bound_validation']['missed']} missed, "
          f"{c['bound_validation']['spurious']} spurious")
    _ef = c["bound_validation"].get("env_faults") or 0
    if _ef:
        # Faults off the target object, in off-criteria code reached through the null frontier
        # the criteria leave: an environment boundary the checker does not score, not a missed
        # violation. Reported, and admission continues.
        print(f"  environment note: {_ef} replayed input(s) faulted off the target object, in "
              f"off-criteria code reached through null-frontier words, for example "
              f"{bytes(c['bound_validation'].get('first_env') or b'')!r}; not a missed violation "
              f"(the checker scores only the target object)")
    if c.get("loop"):
        lp, cov = c["loop"], c["loop"].get("coverage") or {}
        miss = ([f"slice {' '.join(map(str, cov['slice_missing']))}"] if cov.get("slice_missing") else []) + [
            f"{k} {' '.join(map(str, v))}" for k, v in sorted((cov.get("impacted_missing") or {}).items()) if v]
        print(f"  loop: exploration {lp.get('label')}; V, VAL and C4 hold; COV "
              + ("complete" if not miss else "partial, not reached: " + "; ".join(miss)))
        _oth = LOOP.other_access_line(lp)
        if _oth:
            print(f"  {_oth}")
    print(f"  harness kept as {c['synthesis']['harness']}, "
          f"contract as {c['synthesis']['contract']}")
    u = c["synthesis"]["usage"]
    print(f"  budget: {c['synthesis']['rounds']} of {a.rounds} round(s), {c['synthesis']['seconds']}s; "
          f"agent: {u['calls']} call(s), {u['seconds']}s"
          + (f", {u['input_tokens']} in / {u['output_tokens']} out tokens" if u["input_tokens"] is not None else "")
          + (f", ${u['cost_usd']}" if u["cost_usd"] is not None else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
