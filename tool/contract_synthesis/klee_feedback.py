#!/usr/bin/env python3
"""klee_feedback.py -- what one KLEE run of a harness tells the agent, and the agent's draft runs.

    feedback(kleeout, linked, facts) -> dict     the build, the run's statistics, where the solver time went
                                                 (run.istats), where the states stood at the halt (exec_tree.db),
                                                 the large symbolic arrays, the violations of M with their inputs,
                                                 and the coverage of the slice and of each patch's impacted lines
    render(d) -> str                             the text the agent reads
    draft_run(target, harness, n, work, max_time, facts)
                                                 derive's symbolic step on a draft harness, then feedback()

    python3 klee_feedback.py run <harness.c> [--closure closure.h] [--max-time N] [--facts facts.json] [--out DIR]

The halt positions need `--write-exec-tree`, which engine.run_klee adds under VP_KLEE_FEEDBACK=1 (draft_run sets it);
it also keeps KLEE's stderr and exit in kleeout/stderr.txt and run.json (keep_run).
"""
from __future__ import annotations
import collections, glob, json, os, re, signal, sqlite3, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
sys.path.insert(0, HERE)

AGENT_KLEE = 300            # VP_L_AGENT_KLEE: KLEE's seconds for one agent draft run
BUILD_LIMIT = 600           # VP_DRAFT_BUILD_TIME: seconds for the draft's build, the CLI only
TOP = 10
MAX_VIOLATIONS = 20
MAX_REPLAYED = 16
RENDER_BUDGET = 6000
# StateTerminationType (include/klee/Core/TerminationTypes.h)
HALTED, OUT_OF_MEMORY = 10, 12
RUNTIME_PREFIXES = ("vp_", "vp__", "klee_", "__sanitizer", "__vp", "llvm.")
RUNTIME_FILES = ("wrapper_spec.c", "wrapper.c", "vp_probes.c", "vp_undolog.c", "vp_havoc.c", "replay.c",
                 "stubs.c", "vp_harness.h")
# what a runtime function is, in the agent's terms
ROLE = {"vp_bound_check_w": "M's check of an access", "vp__gate": "M's check of an access",
        "vp_bound_check_range": "M's check of a bulk access", "vp_bound_check": "M's check of an access",
        "memcpy": "KLEE's memcpy", "memmove": "KLEE's memmove", "memset": "KLEE's memset",
        "vp_rr_ret": "the recorded calls' replay", "vp_rr_out": "the recorded calls' replay",
        "vp_rr_at": "the recorded calls' replay", "vp_rr_mod": "the recorded calls' replay",   # into the module's own
        "__sanitizer_cov_trace_pc": "coverage instrumentation", "vp_cov_hit": "coverage instrumentation"}


def read_text(path, default=""):
    try:
        with open(path, errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


# ------------------------------------------------------------------ the observed run (engine.run_klee's hook)
def keep_run(outdir, cmd, stderr, code, killed):
    """KLEE's stderr and how it ended, beside its output (engine.run_klee under VP_KLEE_FEEDBACK=1)."""
    if not os.path.isdir(outdir):
        return
    with open(os.path.join(outdir, "stderr.txt"), "w") as fh:
        fh.write(stderr or "")
    with open(os.path.join(outdir, "run.json"), "w") as fh:
        json.dump({"exit_code": code, "killed": bool(killed), "cmd": list(cmd)}, fh)


# ------------------------------------------------------------------ program code and runtime
def _base(f):
    return os.path.basename(f or "")


def is_program(fn, fl):
    """Code of the program or of the harness, not the engine's runtime, KLEE's libc or the generated wrapper."""
    if not fl or not fn:
        return False
    if fn.startswith(RUNTIME_PREFIXES) and not fn.startswith("vp_harness_"):
        return False
    if _base(fl) in RUNTIME_FILES or "/runtime/" in fl and ("klee" in fl or "/opt/vp/runtime" in fl):
        return False
    return True


def is_runtime(fn, fl):
    """The engine's runtime or KLEE's libc, whose time belongs to the program line that called it; not the
    generated wrapper, through which the harness calls F."""
    if not fn or fn.startswith("vp_harness_"):
        return False
    return fn.startswith(RUNTIME_PREFIXES) or not fl or "/runtime/" in fl


def bare(fn):
    """A module function's name as the program spells it (the build suffixes the vulnerable module's)."""
    return re.sub(r"_(?:vul|patched)$", "", fn or "")


def same_file(a, b):
    if not a or not b:
        return False
    return a == b or a.endswith("/" + b) or b.endswith("/" + a) or _base(a) == _base(b)


def fact_key(facts, fl, line):
    """The facts' key of a run's (file, line): an int in F's file, "file:line" elsewhere."""
    main = ((facts or {}).get("f") or {}).get("file")
    return line if main and same_file(fl, main) else f"{_base(fl)}:{line}"


# ------------------------------------------------------------------ run.istats
def read_istats(path):
    """(events, {asm line: (file, function, line, costs)}, [(function, file, line, callee, calls, inclusive costs)])."""
    ev, instr, calls = None, {}, []
    fl = fn = cfn = None
    pending = None
    try:
        fh = open(path, errors="replace")
    except OSError:
        return None, {}, []
    with fh:
        for ln in fh:
            if ln.startswith("events:"):
                ev = ln.split()[1:]
                continue
            if ln.startswith("fl="):
                fl = ln[3:].strip()
                continue
            if ln.startswith("fn="):
                fn = ln[3:].strip()
                continue
            if ln.startswith("cfl="):
                continue
            if ln.startswith("cfn="):
                cfn = ln[4:].strip()
                continue
            if ln.startswith("calls="):
                pending = int(ln[6:].split()[0])
                continue
            p = ln.split()
            if not ev or len(p) != len(ev) + 2 or not p[0].isdigit():
                continue
            vals = dict(zip(ev, map(int, p[2:])))
            if pending is not None:
                calls.append((fn, fl, int(p[1]), cfn, pending, vals))
                pending = None
                continue
            instr[int(p[0])] = (fl, fn, int(p[1]), vals)
    return ev, instr, calls


def hot(instr, calls, facts):
    """Solver time (s) and instructions by function (self) and by program line (self, and inclusive through the
    calls made there into runtime functions)."""
    fns, lines, fn_file = {}, {}, {}
    for _asm, (fl, fn, line, v) in instr.items():
        fn_file.setdefault(fn, fl)
        f = fns.setdefault(fn, {"function": fn, "file": _base(fl), "solver_s": 0.0, "instructions": 0, "forks": 0,
                                "queries": 0})
        f["solver_s"] += v.get("Qtime", 0) / 1e6
        f["instructions"] += v.get("I", 0)
        f["forks"] += v.get("Forks", 0)
        f["queries"] += v.get("Q", 0)
        if is_program(fn, fl):
            k = (fl, line)
            r = lines.setdefault(k, {"at": f"{_base(fl)}:{line}", "line": fact_key(facts, fl, line), "function": bare(fn),
                                     "solver_s": 0.0, "via": {}, "instructions": 0, "forks": 0, "queries": 0})
            r["solver_s"] += v.get("Qtime", 0) / 1e6
            r["instructions"] += v.get("I", 0)
            r["forks"] += v.get("Forks", 0)
            r["queries"] += v.get("Q", 0)
    for fn, fl, line, cfn, _n, v in calls:
        if not is_program(fn, fl) or not is_runtime(cfn, fn_file.get(cfn)):
            continue                      # a program callee's time is on its own lines already
        t = v.get("Qtime", 0) / 1e6
        if not t and not v.get("I"):
            continue
        k = (fl, line)
        r = lines.setdefault(k, {"at": f"{_base(fl)}:{line}", "line": fact_key(facts, fl, line), "function": bare(fn),
                                 "solver_s": 0.0, "via": {}, "instructions": 0, "forks": 0, "queries": 0})
        r["via"][cfn] = round(r["via"].get(cfn, 0.0) + t, 3)
    for r in lines.values():
        r["total_s"] = round(r["solver_s"] + sum(r["via"].values()), 3)
        r["solver_s"] = round(r["solver_s"], 3)
    for f in fns.values():
        f["solver_s"] = round(f["solver_s"], 3)
    top_f = sorted(fns.values(), key=lambda x: (-x["solver_s"], -x["instructions"]))[:TOP]
    top_l = sorted(lines.values(), key=lambda x: (-x["total_s"], -x["instructions"]))[:TOP]
    return {"functions": top_f, "lines": top_l}


# ------------------------------------------------------------------ where the states stood at the halt
def _loc(instr, asm):
    x = instr.get(asm)
    return (x[0], x[1], x[2]) if x else (None, None, None)


def halted_at(kleeout, instr, run, facts):
    """[{at, line, function, count, how, inside}]: each halted state's last executed instruction (exec_tree.db),
    placed at its nearest fork in program code where that instruction is in a runtime function. A run that never
    finished (killed) has no halt leaves; its last periodic run.istats then gives each live state's pc. Also the
    states the memory cap killed. Returns (halted, killed_for_memory, how it was read)."""
    db = os.path.join(kleeout, "exec_tree.db")
    agg, oom = collections.Counter(), collections.Counter()
    how = None
    if os.path.exists(db):
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            rows = con.execute("select ID, leftID, rightID, asmLine, kind from nodes").fetchall()
            con.close()
        except sqlite3.Error:
            rows = []
        parent, asm_of = {}, {}
        for nid, left, right, asm, _kind in rows:
            asm_of[nid] = asm
            for ch in (left, right):
                if ch:
                    parent[ch] = nid
        for nid, left, right, asm, kind in rows:
            if left or right or kind not in (HALTED, OUT_OF_MEMORY):
                continue
            fl, fn, line = _loc(instr, asm)
            key = (fl, fn, line, "pc", None)
            if not is_program(fn, fl):
                x, hops = nid, 0
                while x in parent and hops < 100000:
                    x, hops = parent[x], hops + 1
                    pfl, pfn, pline = _loc(instr, asm_of.get(x))
                    if is_program(pfn, pfl):
                        key = (pfl, pfn, pline, "last fork", fn)
                        break
            (agg if kind == HALTED else oom)[key] += 1
        how = "exec tree" if rows else None
    if not agg and run.get("stopped_by") in ("killed", "unknown"):
        for _asm, (fl, fn, line, v) in instr.items():
            if v.get("States"):
                agg[(fl, fn, line, "last istats write", None)] += v["States"]
        how = "last periodic run.istats" if agg else how

    def out(c):
        return [{"at": f"{_base(fl)}:{line}" if fl else f"{fn}", "line": fact_key(facts, fl, line) if fl else None,
                 "function": bare(fn), "count": k, "how": h, "inside": inside}
                for (fl, fn, line, h, inside), k in c.most_common(TOP)]
    return out(agg), out(oom), how


# ------------------------------------------------------------------ large arrays
_LARGE = re.compile(r"array of (\d+) bytes to the constraint solver.*?MO\d+\[\d+\] allocated at (.*)$")


def large_arrays(kleeout, facts):
    """[(bytes, allocation site, region)] from KLEE's warning for arrays above 4,096 bytes (Memory.cpp)."""
    tr = ((facts or {}).get("carve") or {}).get("target_region")
    seen, out = set(), []
    for ln in (read_text(os.path.join(kleeout, "warnings.txt")) + read_text(os.path.join(kleeout, "stderr.txt"))
               ).splitlines():
        m = _LARGE.search(ln)
        if not m:
            continue
        size, site = int(m.group(1)), m.group(2).strip()
        short = re.sub(r"\s+%.*$", "", site).strip().rstrip(":")
        if (size, short) in seen:
            continue
        seen.add((size, short))
        g = re.match(r"global:vp_r(\d+)\b", short)
        region = (tr if short.startswith("vp_sink_object") else int(g.group(1)) if g else None)
        out.append([size, short, region])
    return sorted(out, key=lambda x: -x[0])


# ------------------------------------------------------------------ violations and other terminations
_FRAME = re.compile(r"^\s*#\d+\s+in\s+([\w.$]+)\s*\((.*)\)\s*(?:at\s+(\S+):(\d+))?\s*$")


def err_stack(text):
    """[(function, file, line)] of an .err file's stack, innermost first."""
    out, on = [], False
    for ln in text.splitlines():
        if ln.startswith("Stack:"):
            on = True
            continue
        if on:
            m = _FRAME.match(ln)
            if m:
                out.append((m.group(1), m.group(3), int(m.group(4)) if m.group(4) else None))
            elif ln.strip() and not ln.startswith((" ", "\t")):
                on = False
    return out


def program_frame(stack):
    return next(((fn, fl, ln) for fn, fl, ln in stack if is_program(fn, fl)), None)


# the tool's own replacements for library code (shim.h's libc, closure.h's stand-ins): an access in one is its caller's
SHIM_FILES = ("shim.h", "closure.h")


def access_frame(stack):
    """The program frame an access belongs to: the innermost one outside the runtime and outside SHIM_FILES."""
    return next(((fn, fl, ln) for fn, fl, ln in stack if is_program(fn, fl) and _base(fl) not in SHIM_FILES),
                None) or program_frame(stack)


def reported(facts):
    """(F, the report's line, its column) the violations are compared with."""
    rep = ((facts or {}).get("report") or {}).get("site") or {}
    fn = ((facts or {}).get("f") or {}).get("name") or rep.get("function")
    return fn, rep.get("line"), rep.get("column")


def _witness(kleeout, stem, n):
    try:
        import engine
        return engine.witness(kleeout, stem, n).hex()
    except Exception:
        return None


def restore(kleeout):
    """The escaping stores of this run, as facts: {ktest, addr, width} per path.

    The undo log refuses a store that leaves the registered pre-state. The runtime emits the first escaping address of each state as the named objects
    vp_unsound_addr and vp_unsound_size, so the agent can be told WHICH address left the pre-state and
    on which path, and can replay that path with run_harness. A reason that carries no address, such as
    a full engine table, contributes nothing here."""
    import ktest
    out = []
    for k in sorted(glob.glob(os.path.join(kleeout, "*.ktest"))):
        try:
            objs = ktest.read(k)
        except (ValueError, OSError):
            continue
        a = next((bytes(b) for nm, b in objs if nm == "vp_unsound_addr"), None)
        if not a:
            continue
        w = next((bytes(b) for nm, b in objs if nm == "vp_unsound_size"), b"")
        out.append({"ktest": os.path.basename(k)[:-len(".ktest")],
                    "addr": int.from_bytes(a, "little"),
                    "width": int.from_bytes(w, "little") if w else None})
    return out


def mismatched(kleeout):
    """The ktest stems of the paths on which a replayed call got other arguments than its recording (vp_mismatch),
    which the engine leaves unexplored (engine.replay_mismatched), so no violation is read off them."""
    import ktest
    out = []
    for k in sorted(glob.glob(os.path.join(kleeout, "*.ktest"))):
        try:
            objs = ktest.read(k)
        except (ValueError, OSError):
            continue
        if any(nm == "vp_mismatch" for nm, _b in objs):
            out.append(os.path.basename(k)[:-len(".ktest")])
    return out


def violations(kleeout, facts, replay=None):
    """(violations of M, other terminations). An M failure that left the object ends its path in a .vpm.err, KLEE's
    out-of-bound pointer on the target object in a .ptr.err; one inside the redzone shows only in the path's record
    (vp_rec, vp_mfail) and is located by replaying its input natively. A path the engine leaves unexplored (a
    replayed call given other arguments, mismatched) is neither. The list stops at MAX_VIOLATIONS;
    violations_sided also returns every violation's side for VAL, which replays them all."""
    viol, errs, total, _sides = violations_sided(kleeout, facts, replay)
    return viol, errs, total


def violations_sided(kleeout, facts, replay=None):
    """violations() plus a fourth value, {ktest: [at the reported access, pointer on the object]} for every
    violating path, listed or not."""
    import kleefacts, ktest, engine
    fn, line, _col = reported(facts)
    n = ((facts or {}).get("poc") or {}).get("n") or 0
    sink = engine.sink_span(read_text(os.path.join(kleeout, "stderr.txt")))
    viol, errs, by_err, redzone = [], collections.OrderedDict(), set(), []
    errors = kleefacts.error_paths(kleeout)
    unexplored = set(mismatched(kleeout))
    for stem in sorted(errors):
        kind, text = errors[stem]
        if kind == "early" or stem in unexplored:
            continue
        stack = err_stack(text)
        site = program_frame(stack)
        msg = next((l[len("Error: "):] for l in text.splitlines() if l.startswith("Error: ")), "").strip()
        if kind == "vpm" or (kind == "ptr" and engine.based_on_sink(text, sink) is not False):
            by_err.add(stem)
            try:
                objs = ktest.read(os.path.join(kleeout, stem + ".ktest"))
            except (OSError, ValueError):
                objs = None
            if objs is not None and 0 in ktest.m_failed(objs):
                # M failed first inside the redzone (vp_mfail) and the path went on to this error: the
                # violation is that first failure, located natively like any redzone one
                later = f"{_base(site[1])}:{site[2]}" if site else None
                redzone.append((stem, objs, later))
                continue
            site = access_frame(stack)
            viol.append({"ktest": stem, "kind": kind, "site": f"{_base(site[1])}:{site[2]}" if site else None,
                         "function": bare(site[0]) if site else None, "line": site[2] if site else None,
                         "at_reported_access": bool(site and bare(site[0]) == fn and site[2] == line),
                         "ptr_on_object": kind == "ptr" and engine.based_on_sink(text, sink) is True,
                         "input": _witness(kleeout, stem, n), "message": msg[:160]})
            continue
        e = errs.setdefault(kind, {"kind": kind, "count": 0, "first_site": None, "message": msg[:160]})
        e["count"] += 1
        if e["first_site"] is None and site:
            e["first_site"] = f"{_base(site[1])}:{site[2]} in {bare(site[0])}"
    for h in kleefacts.harness_errors(kleeout):
        errs.setdefault("harness", {"kind": "harness", "count": 0, "first_site": f"{h['file']}:{h['line']} in "
                                    f"{h['function']}", "message": h["message"][:160]})["count"] += 1
    for k in sorted(glob.glob(os.path.join(kleeout, "*.ktest"))):
        stem = os.path.basename(k)[:-len(".ktest")]
        if stem in by_err or stem in unexplored:
            continue
        try:
            objs = ktest.read(k)
        except ValueError:
            continue
        rec = ktest.record(objs)
        if (rec and rec["viol_v"]) or 0 in ktest.m_failed(objs):
            redzone.append((stem, objs, None))
    sites = locate([(s, o) for s, o, _l in redzone[:MAX_REPLAYED]], facts, replay, kleeout) if redzone else {}
    for stem, _objs, later in redzone:
        ln = sites.get(stem)
        viol.append({"ktest": stem, "kind": "redzone", "site": None if ln is None else f"{_base(reported_file(facts))}:{ln}",
                     "function": fn if ln is not None else None, "line": ln,
                     "at_reported_access": None if ln is None else ln == line,
                     "input": _witness(kleeout, stem, n),
                     "message": "M failed inside the redzone" + ("" if ln is not None else
                                                                 "; the native replay locates it")
                                + (f"; the path then left the allocation at {later}" if later else "")})
    total = len(viol)
    sides = {v["ktest"]: [v["at_reported_access"], bool(v.get("ptr_on_object"))] for v in viol}
    viol.sort(key=lambda v: (not v["at_reported_access"], v["ktest"]))
    return viol[:MAX_VIOLATIONS], list(errs.values()), total, sides


def reported_file(facts):
    return (((facts or {}).get("report") or {}).get("site") or {}).get("file") or ((facts or {}).get("f") or {}).get("file")


def locate(paths, facts, replay, kleeout):
    """{ktest stem: line of F} for redzone violations: the first fault of the native replay with the object against
    its guard pages (contract._replay_lines, _fault_lines, the code derive's fault-line census uses)."""
    if callable(replay):
        try:
            replay = replay()
        except Exception:
            return {}
    if not replay or not os.path.exists(replay):
        return {}
    try:
        import contract
        fn = ((facts or {}).get("f") or {}).get("name")
        lines = [contract._witness_line(objs) for _stem, objs in paths]
        recs = list(contract._replay_lines(replay, lines, os.path.join(os.path.dirname(kleeout), "feedback_replay"),
                                           full=True))
        got = contract._fault_lines(replay, [r.frames if r else [] for r in recs], fn, reported_file(facts) or "")
    except Exception:
        return {}
    return {stem: ln for (stem, _o), ln in zip(paths, got) if ln is not None and ln > 0}


# ------------------------------------------------------------------ coverage
def coverage(instr, facts):
    """covered, total and missing lines of the slice and of each patch's impacted lines (those outside F's call
    tree listed apart); a line the run's module has no instruction at is absent, not missing."""
    present, covered = collections.defaultdict(set), collections.defaultdict(set)
    for _asm, (fl, _fn, line, v) in instr.items():
        if not fl:
            continue
        present[fl].add(line)
        if v.get("I", 0) > 0:
            covered[fl].add(line)
    main = ((facts or {}).get("f") or {}).get("file")

    def files_for(k):
        if isinstance(k, int):
            return [f for f in present if same_file(f, main)], k
        f, _, ln = str(k).rpartition(":")
        return [x for x in present if same_file(x, f)], int(ln) if ln.isdigit() else None

    def measure(lines, outside=()):
        lines = [k for k in lines if k not in set(outside)]
        cov, miss, absent = [], [], []
        for k in lines:
            fs, ln = files_for(k)
            if ln is None or not any(ln in present[f] for f in fs):
                absent.append(k)
            elif any(ln in covered[f] for f in fs):
                cov.append(k)
            else:
                miss.append(k)
        return {"covered": len(cov), "total": len(cov) + len(miss), "missing": miss, "absent": absent,
                "outside": list(outside)}

    sl = (facts or {}).get("slice") or {}
    out = {"slice": measure(sl.get("lines") or []), "impacted": {}}
    for p in (facts or {}).get("patches") or []:
        out["impacted"][p["name"]] = measure(p.get("impacted_lines") or [], p.get("outside_f") or [])
    return out


# ------------------------------------------------------------------ the run
def _stats(kleeout):
    db = os.path.join(kleeout, "run.stats")
    if not os.path.exists(db):
        return None, 0
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        cols = [r[1] for r in con.execute("pragma table_info(stats)")]
        last = con.execute("select * from stats order by rowid desc limit 1").fetchone()
        mem = con.execute("select max(MallocUsage) from stats").fetchone()[0] if "MallocUsage" in cols else 0
        con.close()
    except sqlite3.Error:
        return None, 0
    return (dict(zip(cols, last)) if last else None), int(mem or 0)


def run_facts(kleeout):
    import kleefacts
    rj = {}
    try:
        with open(os.path.join(kleeout, "run.json")) as fh:
            rj = json.load(fh)
    except (OSError, ValueError):
        pass
    stderr = read_text(os.path.join(kleeout, "stderr.txt"))
    text = read_text(os.path.join(kleeout, "info")) + "\n" + read_text(os.path.join(kleeout, "messages.txt"))
    code, killed = rj.get("exit_code", 0), bool(rj.get("killed"))
    kf = kleefacts.facts(kleeout, stderr, exit_code=code if code is not None else 0, killed=killed)
    st, mem = _stats(kleeout)
    st = st or {}
    def num(rx):
        m = re.search(rx, text)
        return int(m.group(1)) if m else None
    done = "KLEE: done:" in text
    halted = bool(re.search(r"HaltTimer invoked", text))
    if killed:
        stopped = "killed"
    elif halted:
        stopped = "max-time"
    elif done and not code:
        stopped = "completed"
    elif code:
        stopped = "engine-error"
    else:
        stopped = "unknown"
    err = (next((l for l in (text + "\n" + stderr).splitlines()
                 if "KLEE: ERROR" in l and "location information missing" not in l), None)
           if stopped == "engine-error" else None)
    kills = sum(int(x) for x in re.findall(r"killing (\d+) states \(over memory cap",
                                            text + read_text(os.path.join(kleeout, "warnings.txt"))))
    return {"time_s": round((st.get("WallTime") or 0) / 1e6, 1), "memory_mb": round(mem / 2 ** 20, 1),
            "stopped_by": stopped, "completed": num(r"done: completed paths = (\d+)"),
            "partial": num(r"done: partially completed paths = (\d+)"),
            "queries": int(st.get("SolverQueries", st.get("Queries", 0)) or 0),
            "solver_s": round((st.get("SolverTime") or 0) / 1e6, 1),
            "exhaustive": bool(kf.get("exploration_completed")), "reasons": kf.get("reasons") or [],
            "memory_kills": kills, "exit_code": code, "engine_error": err, "instructions": st.get("Instructions")}


def warnings(kleeout):
    import kleefacts
    text = read_text(os.path.join(kleeout, "warnings.txt")) + "\n" + read_text(os.path.join(kleeout, "messages.txt"))
    out = []
    for c in sorted(set(kleefacts.CONCRETIZED_RE.findall(text)))[:5]:
        out.append(f"the engine concretized a symbolic value ({c}): inputs that differ in it are dropped on that path")
    ext = sorted(set(re.findall(r"calling external: ([\w.$]+)", text)))
    if ext:
        out.append("external calls (run natively, their symbolic arguments concretized): " + ", ".join(ext[:12]))
    und = sorted(set(re.findall(r"undefined reference to function: ([\w.$]+)", text)))
    if und:
        out.append("functions nothing defines: " + ", ".join(und[:12]))
    for g in sorted(set(kleefacts.UNDEF_RE.findall(text)))[:4]:
        out.append(f"global {g} could not be initialised")
    if re.search(r"Large alloc", text):
        out.append("a large allocation (KLEE: Large alloc)")
    return out


def build_facts_of(linked, build_error):
    if build_error:
        import engine
        return {"ok": False, "errors": engine.compiler_errors(build_error, keep=20).splitlines(), "stubbed": []}
    stubbed, replayed = set(), set()
    if linked:
        ll = read_text(os.path.join(os.path.dirname(linked), "stubs.ll"))
        # a stub whose body takes the PoC run's recorded results (vp_rr_ret, vp_rr_out) replays; any other returns zero
        for m in re.finditer(r"^define [^\n]*?@\"?([\w.$]+)\"?\((.*?)^\}", ll, re.M | re.S):
            (replayed if re.search(r"@vp_rr_(?:ret|out)\(", m.group(2)) else stubbed).add(m.group(1))
    return {"ok": True, "errors": [], "stubbed": sorted(stubbed), "replayed": sorted(replayed)}


# ------------------------------------------------------------------ the whole
def feedback(kleeout, linked, facts, *, build_error=None, replay=None):
    """Every stage of one run. kleeout None (and build_error) for a harness that did not build."""
    d = {"kleeout": kleeout, "build": build_facts_of(linked, build_error)}
    if build_error or not kleeout or not os.path.isdir(kleeout):
        d.update(run={"stopped_by": "not-run", "time_s": 0, "memory_mb": 0, "completed": None, "partial": None,
                      "queries": 0, "solver_s": 0, "exhaustive": False, "reasons": [], "memory_kills": 0},
                 hot={"functions": [], "lines": []}, halted_at=[], killed_for_memory_at=[], large_arrays=[],
                 violations=[], violations_total=0, errors=[], val_sides={},
                 coverage=coverage({}, facts), warnings=[])
        return d
    marker = os.path.join(kleeout, "enumerated.json")
    if os.path.exists(marker):
        # the round's verdict rests on every input run natively (enumerate_native.spec_hook): that is its feedback
        try:
            with open(marker) as fh:
                return dict(json.load(fh), build=d["build"])
        except (OSError, ValueError):
            pass
    if replay is None and linked:
        rnd = os.path.dirname(os.path.dirname(os.path.abspath(linked)))
        replay = next((p for p in (os.path.join(rnd, "poc", "replay"), os.path.join(rnd, "replay", "replay"))
                       if os.path.exists(p)), None)
    d["run"] = run_facts(kleeout)
    _ev, instr, calls = read_istats(os.path.join(kleeout, "run.istats"))
    d["hot"] = hot(instr, calls, facts)
    d["halted_at"], d["killed_for_memory_at"], d["halted_read_from"] = halted_at(kleeout, instr, d["run"], facts)
    d["large_arrays"] = large_arrays(kleeout, facts)
    d["violations"], d["errors"], d["violations_total"], d["val_sides"] = violations_sided(kleeout, facts, replay)
    n = ((facts or {}).get("poc") or {}).get("n") or 0
    d["mismatched"] = [{"ktest": m, "input": _witness(kleeout, m, n)} for m in mismatched(kleeout)]
    d["coverage"] = coverage(instr, facts)
    d["warnings"] = warnings(kleeout)
    d["restore"] = restore(kleeout)        # which address left the pre-state, per path
    return d


# ------------------------------------------------------------------ render
def _txt(facts, k):
    t = ((facts or {}).get("lines_text") or {}).get(str(k))
    return f"  | {t.strip()[:90]}" if t else ""


def standins_before(e, stubbed, facts):
    """For an engine error at a line of F: the calls F makes before that line to a function the link stood in for
    with a zero return and the PoC run never called, one line each."""
    m = re.match(r"[^:]+:(\d+) in (\S+)", (e or {}).get("first_site") or "")
    f = (facts or {}).get("f") or {}
    if not m or not stubbed or m.group(2) not in (f.get("name"), f"{f.get('name')}_vul"):
        return []
    at, out = int(m.group(1)), []
    for x in ((facts or {}).get("call_sites") or {}).get("sites") or []:
        ln = [int(k) for k in x.get("lines") or [] if int(k) < at]
        if x.get("callee") not in stubbed or x.get("recorded") or not ln:
            continue
        op = ", ".join(f"argument {p['arg']}" + (f" ({p['local']})" if p.get("local") else "")
                       for p in x.get("out_params") or [])
        out.append(f"before line {at} F calls {x['callee']} (line {', '.join(map(str, ln))}), which the link stood "
                   f"in for with a zero return and the PoC run never called: it returns 0"
                   + (f" and writes nothing to its out-parameter {op}" if op else ""))
    return out


def render(d, facts=None):
    """The agent's reading of feedback(): every stage, facts first, no advice."""
    o = []
    b = d["build"]
    if not b["ok"]:
        o.append("BUILD: failed, nothing ran")
        o += ["  " + e for e in b["errors"][:20]]
        return "\n".join(o) + "\n"
    o.append("BUILD: ok" + (f"; the link stood in for {len(b['stubbed'])} undefined function(s) with zero returns: "
                            + ", ".join(b["stubbed"][:12]) if b["stubbed"] else "")
             + (f"; {len(b['replayed'])} function(s) replay the PoC run's recorded results: "
                + ", ".join(b["replayed"][:12]) if b.get("replayed") else ""))
    r = d["run"]
    why = {"max-time": "its time limit", "killed": "a kill past its time limit (the engine was stuck)",
           "completed": "exploring every path", "engine-error": "an engine error", "unknown": "an unknown cause",
           "not-run": "nothing"}.get(r["stopped_by"], r["stopped_by"])
    o.append(f"RUN: ended by {why} after {r['time_s']} s; {r['completed']} completed and {r['partial']} partial "
             f"path(s); {'exhaustive' if r['exhaustive'] else 'partial exploration'}; {r['queries']} solver "
             f"queries, {r['solver_s']} s in the solver; {r['memory_mb']} MB"
             + (f"; {r['memory_kills']} state(s) killed at the memory cap" if r.get("memory_kills") else "")
             + (f"; {r['engine_error']}" if r.get("engine_error") else ""))
    for x in (r.get("reasons") or [])[:4]:
        o.append(f"  {x}")
    if d["hot"]["lines"]:
        o.append("SOLVER TIME BY LINE (self, and inside the runtime functions called there):")
        for x in d["hot"]["lines"][:6]:
            if not x["total_s"] and not x["instructions"]:
                continue
            via = "; ".join(f"{s} s via {c}" + (f" ({ROLE[c]})" if c in ROLE else "") for c, s in
                            sorted(x["via"].items(), key=lambda y: -y[1]) if s)
            o.append(f"  {x['at']} in {x['function']}: {x['total_s']} s ({x['solver_s']} s self"
                     + (f"; {via}" if via else "") + f"), {x['instructions']} instr, {x['forks']} forks"
                     + _txt(facts, x["line"]))
    if d["hot"]["functions"]:
        o.append("SOLVER TIME BY FUNCTION (self): " + ", ".join(
            f"{x['function']} {x['solver_s']} s/{x['instructions']} instr" for x in d["hot"]["functions"][:8]
            if x["solver_s"] or x["instructions"]))
    if d["halted_at"]:
        o.append(f"STATES AT THE HALT ({sum(x['count'] for x in d['halted_at'])}, read from {d.get('halted_read_from')}):")
        for x in d["halted_at"]:
            o.append(f"  {x['count']} at {x['at']} in {x['function']}"
                     + (f" (inside {x['inside']}; this is its last fork in the program)" if x["how"] == "last fork"
                        else "" if x["how"] == "pc" else f" ({x['how']})") + _txt(facts, x["line"]))
    elif r["stopped_by"] in ("max-time", "killed"):
        o.append("STATES AT THE HALT: not obtainable from this run's output")
    if d.get("killed_for_memory_at"):
        o.append("KILLED AT THE MEMORY CAP: " + ", ".join(f"{x['count']} at {x['at']}" for x in d["killed_for_memory_at"]))
    if d.get("restore"):
        o.append(f"STORES OUTSIDE THE REGISTERED PRE-STATE ({len(d['restore'])} path(s)): the undo log cannot "
                 f"restore the state between the two runs, so each of these refuses the harness. Register the "
                 f"object each address falls in with vp_track in setup, or, where the address is in the "
                 f"runtime's own tables, the engine's capacity is the limit and no harness change reaches it.")
        for x in d["restore"][:8]:
            o.append(f"  0x{x['addr']:x}" + (f" for {x['width']} byte(s)" if x.get("width") else "")
                     + f" on {x['ktest']}")
    if d["large_arrays"]:
        o.append("LARGE SYMBOLIC ARRAYS (each access at a symbolic offset sends the whole array to the solver):")
        for size, site, region in d["large_arrays"]:
            o.append(f"  {size} bytes allocated at {site}" + (f" (region {region})" if region is not None else ""))
    fn, line, _c = reported(facts)
    if d.get("mismatched"):
        poc = ((facts or {}).get("poc") or {}).get("input")
        o.append(f"UNEXPLORED, A REPLAYED CALL GIVEN OTHER ARGUMENTS: {len(d['mismatched'])} path(s); a replayed call's "
                 f"argument differed from the one its result was recorded with (vp_rr_arg), so the engine left the "
                 f"path there and nothing on it is counted")
        for x in d["mismatched"][:8]:
            o.append(f"  {x['ktest']}" + (f", input {x['input']}" if x.get("input") else "")
                     + ("  (the reported input)" if poc and x.get("input") == poc else ""))
    v = d["violations"]
    at = [x for x in v if x["at_reported_access"]]
    o.append(f"VIOLATIONS OF M: {d['violations_total']} path(s)" + (      # an enumeration counts them all
        f", {d.get('violations_at_access', len(at))} at the reported access ({fn} line {line})" if v else ""))
    for x in v[:8]:
        o.append(f"  {x['ktest']} {x['kind']} at {x['site'] or 'an unlocated access'}"
                 + (f" in {x['function']}" if x.get("function") else "") + (f", input {x['input']}" if x.get("input") else "")
                 + ("" if x["at_reported_access"] is not False else "  (not the reported access)"))
    if d["errors"]:
        o.append("OTHER TERMINATIONS: " + "; ".join(
            f"{e['count']} x {e['kind']}" + (f" first at {e['first_site']}" if e.get("first_site") else "")
            + (f" ({e['message'][:80]})" if e.get("message") else "") for e in d["errors"][:6]))
        for x in dict.fromkeys(y for e in d["errors"][:6] for y in standins_before(e, b["stubbed"], facts)):
            o.append("  " + x)
    c = d["coverage"]
    s = c["slice"]
    o.append(f"COVERAGE OF THE SLICE: {s['covered']} of {s['total']} line(s)"
             + (f"; missing {', '.join(map(str, s['missing']))}" if s["missing"] else "")
             + (f"; not in the run's module {', '.join(map(str, s['absent']))}" if s["absent"] else ""))
    for k in s["missing"][:12]:
        o.append(f"  {k}{_txt(facts, k)}")
    for p, x in c["impacted"].items():
        o.append(f"COVERAGE OF {p}'s IMPACTED LINES: {x['covered']} of {x['total']}"
                 + (f"; missing {', '.join(map(str, x['missing']))}" if x["missing"] else "")
                 + (f"; outside F's call tree (not in the contract's scope) {', '.join(map(str, x['outside']))}"
                    if x["outside"] else "")
                 + (f"; not in the run's module {', '.join(map(str, x['absent']))}" if x["absent"] else ""))
        for k in x["missing"][:6]:
            o.append(f"  {k}{_txt(facts, k)}")
    for w in d.get("warnings") or []:
        o.append(f"WARNING: {w}")
    if d.get("kleeout"):
        o.append(f"KLEE's output: {d['kleeout']}")
    text = "\n".join(o) + "\n"
    return text if len(text) <= RENDER_BUDGET else text[:RENDER_BUDGET] + "\n... (cut)\n"


# ------------------------------------------------------------------ the agent's draft runs
class _Env:
    """Environment variables set for a block and put back after it."""

    def __init__(self, **kv):
        self.kv, self.old = {k: v for k, v in kv.items()}, {}

    def __enter__(self):
        for k, v in self.kv.items():
            self.old[k] = os.environ.get(k)
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = str(v)

    def __exit__(self, *a):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def agent_klee_time():
    return int(os.environ.get("VP_L_AGENT_KLEE") or AGENT_KLEE)


def draft_run(target, harness, n, work, max_time, facts=None, closure=None, bound_t=None, build_limit=None):
    """derive's symbolic step on a draft harness and nothing else: the layout and declaration checks, build_spec,
    run_klee (VP_KLEE_FEEDBACK on, the run confined as derive's), then feedback(). Writes work/feedback.json."""
    import engine, blind
    os.makedirs(os.path.join(work, "probe"), exist_ok=True)
    if closure is not None:
        import synthesize
        synthesize.place_closure(target, os.path.dirname(os.path.abspath(harness)), closure)
    out = os.path.join(work, "spec", "kleeout")
    linked = err = None
    alarm = _alarm(build_limit)
    with _Env(VP_KLEE_FEEDBACK="1", **({"VP_BOUND_T": bound_t} if bound_t is not None else {})):
        try:
            with alarm:
                engine.input_layout(target, n, harness)
                engine.check_harness(target, os.path.join(work, "probe"), harness,
                                     (f"VP_N={n}", *engine.sink_defines(target, n, harness)))
                linked, _blocks = engine.build_spec(target, harness, n, os.path.join(work, "spec"), info={})
        except (engine.BuildError, TimeoutError) as e:
            err = str(e) or "the build did not finish in time"
        except Exception as e:                  # the build's own failure, in the agent's hands as text
            err = f"{type(e).__name__}: {e}"
        if err is None:
            prev = engine.HARNESS_PREEXEC
            if prev is None:
                engine.HARNESS_PREEXEC = blind.runtime_confiner(target)
            try:
                engine.run_klee(linked, out, max_time=int(max_time), fn=target.function)
            finally:
                engine.HARNESS_PREEXEC = prev
    def replay():
        import contract
        binary, _n = contract._build_replay_sink(target, harness, n, os.path.join(work, "replay"))
        return binary
    d = feedback(None if err else out, linked, facts, build_error=err, replay=replay)
    with open(os.path.join(work, "feedback.json"), "w") as fh:
        json.dump(d, fh, indent=1, default=str)
    with open(os.path.join(work, "feedback.txt"), "w") as fh:
        fh.write(render(d, facts))
    return d


class _alarm:
    """SIGALRM after `seconds` raises TimeoutError inside the block (the CLI's build bound); None does nothing."""

    def __init__(self, seconds):
        self.s = seconds

    def _fire(self, *_a):
        raise TimeoutError(f"the build did not finish in {self.s} s")

    def __enter__(self):
        if self.s:
            self.prev = signal.signal(signal.SIGALRM, self._fire)
            signal.alarm(int(self.s))

    def __exit__(self, *a):
        if self.s:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, self.prev)


def find_facts(harness, given=None):
    """facts.json: --facts, VP_FACTS, else synth/facts/facts.json beside the harness's synth/agent directory."""
    for p in (given, os.environ.get("VP_FACTS"),
              os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(harness))), "facts", "facts.json"),
              os.path.join(os.getcwd(), "..", "facts", "facts.json"), os.path.join(os.getcwd(), "facts", "facts.json")):
        if p and os.path.exists(p):
            return os.path.abspath(p)
    return None


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="klee_feedback.py", description="the agent's KLEE run of a draft harness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="build the harness as derive does, run KLEE, print what the run tells")
    r.add_argument("harness")
    r.add_argument("--closure", help="closure.h to place for this run")
    r.add_argument("--max-time", type=int, help="KLEE's seconds, at most VP_L_AGENT_KLEE (default 300)")
    r.add_argument("--facts", help="facts.json (default: <synth>/facts/facts.json)")
    r.add_argument("--out", help="the run's directory (default: <synth>/agent/tools/klee_<k>)")
    r.add_argument("--bound-t", type=int, help="the bound value to build and run at (VP_BOUND_T)")
    r.add_argument("--target")
    r.add_argument("--n", type=int)
    a = ap.parse_args(argv)
    fp = find_facts(a.harness, a.facts)
    facts = json.load(open(fp)) if fp else None
    ctx = (facts or {}).get("context") or {}
    for k, v in (ctx.get("knobs") or {}).items():
        os.environ.setdefault(k, str(v))
    if ctx.get("targets_dir"):
        os.environ.setdefault("VP_TARGETS", ctx["targets_dir"])
    import targetspec, engine
    name = a.target or ctx.get("target") or os.environ.get("VP_TARGET")
    if not name or name not in targetspec.TARGETS:
        print(f"no target: give --target or a facts.json with a context (looked for {fp})", file=sys.stderr)
        return 2
    target = targetspec.TARGETS[name]
    import vp_layout as L
    n = a.n or ctx.get("n") or L.declared_input_bytes(a.harness)
    if not n:
        print("no input length: give --n, a facts.json with a context, or #define VP_N in the harness", file=sys.stderr)
        return 2
    if ctx.get("rz") and int(ctx["rz"]) > engine.RZ:
        engine.adopt_rz(int(ctx["rz"]))
    cap = agent_klee_time()
    t = min(a.max_time or cap, cap)
    synth = ctx.get("synth") or os.path.dirname(os.path.dirname(os.path.abspath(a.harness)))
    out = a.out or _next_dir(os.path.join(synth, "agent", "tools"), "klee_")
    lock = os.path.join(synth, "facts", "draft.lock")
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    import fcntl
    with open(lock, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        closure = read_text(a.closure) if a.closure else None
        d = draft_run(target, os.path.abspath(a.harness), int(n), out, t, facts, closure=closure, bound_t=a.bound_t,
                      build_limit=int(os.environ.get("VP_DRAFT_BUILD_TIME") or BUILD_LIMIT))
    print(render(d, facts), end="")
    return 0 if d["build"]["ok"] else 1


def _next_dir(root, prefix):
    os.makedirs(root, exist_ok=True)
    k = 1
    while os.path.exists(os.path.join(root, f"{prefix}{k}")):
        k += 1
    return os.path.join(root, f"{prefix}{k}")


if __name__ == "__main__":
    sys.exit(main())
