"""Did the exploration complete?"""
from __future__ import annotations
import glob, os, re, sqlite3

HALT_RE = re.compile(r"HaltTimer invoked|halting execution, dumping remaining states",
                     re.I)
# The engine fixed a symbolic value to one of its values (a float conversion, an external call's
# argument): the path goes on with that value alone and the inputs that differ in it are dropped.
CONCRETIZED_RE = re.compile(r"silently concretizing \(reason: ([^)]*)\)")
# A symbol the module references and nothing defines; the engine stops before the first instruction.
UNDEF_RE = re.compile(r"Unable to load symbol\(([^)]+)\) while initializing globals")
# States KLEE killed, and forks it skipped, at its --max-memory cap.
MEMCAP_KILL_RE = re.compile(r"killing (\d+) states \(over memory cap")
MEMCAP_FORK_RE = re.compile(r"skipping fork \(memory cap exceeded\)")


def _stats_row(outdir):
    """The last row of KLEE's statistics, or None if it could not be read."""
    db = os.path.join(outdir, "run.stats")
    if not os.path.exists(db):
        return None
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    except Exception:
        return None
    try:
        cols = [r[1] for r in con.execute("pragma table_info(stats)")]
        row = con.execute("select * from stats order by rowid desc limit 1").fetchone()
    except Exception:
        return None
    finally:
        con.close()
    return dict(zip(cols, row)) if row else None

# A finished path, and a program error, which is a finding rather than a gap.
NOT_LOSS = ("TerminationExit", "TerminationProgramError")
# KLEE's Model kind shares that column but is the engine's own limit, a symbolic
# allocation size it concretized, every other size killed. Only the suffix tells.
# The allocation model's own ends (runtime vp_undolog.c / vp_probes.c, common/allocmodel.py):
# vpcap, an access inside a symbolic extent n but past the backing B (n > B); vpabort and vpoom, a
# request the real run itself fails (ASan's abort above its maximum, libFuzzer's malloc-limit exit,
# vpxexit an x-allocator's exit on a failed request). Not explored, never clean.
CAP_LIMIT = ("vpcap",)
REQUEST_FAILS = ("vpabort", "vpoom", "vpxexit")
ENGINE_LIMIT = ("model",) + CAP_LIMIT + REQUEST_FAILS
# the marker the runtime leaves where it modelled a request of symbolic size
SYMALLOC_RE = re.compile(r"vp: a request of symbolic size was modelled")

# Read from the schema, so a termination class KLEE adds still counts as loss.
def loss_columns(st):
    """The Termination columns of one stats row that count as lost domain."""
    return [c for c in st if c.startswith("Termination") and c not in NOT_LOSS]


# The engine's own frames, so an error raised in the harness can be told from one
# raised in the program under test.
_HARNESS_FRAME = re.compile(r"in (vp_harness_setup|vp_harness_call)\(\) at ([^\s:]+):(\d+)")
_ERROR_LINE = re.compile(r"^Error: (.+)$", re.M)


def harness_errors(outdir):
    """Errors the symbolic run raised inside the harness, as {message, function, file, line}."""
    out = []
    for p in sorted(glob.glob(os.path.join(outdir, "*.err"))):
        with open(p, errors="replace") as fh:
            text = fh.read()
        m = _HARNESS_FRAME.search(text)
        if not m:
            continue
        # an error inside a version of the function under test is that version's, not the harness's
        if re.search(r"in \w+_(?:vul|patched)\(", text):
            continue
        msg = _ERROR_LINE.search(text)
        out.append({"message": (msg.group(1) if msg else "the run stopped").strip(),
                    "function": m.group(1), "file": os.path.basename(m.group(2)),
                    "line": int(m.group(3))})
    return out


def facts(outdir, stderr_text="", exit_code=0, killed=False, sym_caps=None):
    """The run-level facts, each with its reason. Nothing in the output directory
    records an engine that was killed, hence exit_code, and `killed` for one the
    driver had to kill because it did not stop at its own limit."""
    reasons = []

    text = stderr_text
    for fn in ("messages.txt", "warnings.txt"):
        p = os.path.join(outdir, fn)
        if os.path.exists(p):
            with open(p, errors="replace") as fh:
                text += "\n" + fh.read()
    halted = bool(HALT_RE.search(text))
    symalloc = bool(SYMALLOC_RE.search(text))
    if killed:
        halted = True
        reasons.append("the engine did not stop at its time limit and was killed")
    elif halted:
        reasons.append("the run hit its limit and dumped remaining states")

    early = glob.glob(os.path.join(outdir, "*.early"))
    if early:
        reasons.append(f"{len(early)} state(s) terminated early")
    # the memory cap: a state's .early reads "Memory limit exceeded", the warnings count them
    capped = 0
    for p in early:
        with open(p, errors="replace") as fh:
            capped += "Memory limit exceeded" in fh.read()
    capped = max(capped, sum(int(n) for n in MEMCAP_KILL_RE.findall(text)))
    fork_capped = bool(MEMCAP_FORK_RE.search(text))
    if capped or fork_capped:
        reasons.append(f"{capped} state(s) killed at the engine's memory cap"
                       + (", forks skipped there" if fork_capped else ""))
    limit = [p for s in ENGINE_LIMIT for p in glob.glob(os.path.join(outdir, f"*.{s}.err"))]
    model = glob.glob(os.path.join(outdir, "*.model.err"))
    if model:
        reasons.append(f"{len(model)} state(s) killed where the engine concretized a "
                       f"symbolic allocation size")
    cap_lost = {"block": 0, "target": 0}
    for p in glob.glob(os.path.join(outdir, "*.vpcap.err")):
        with open(p, errors="replace") as fh:
            cap_lost["target" if "target object" in fh.read() else "block"] += 1
    caps = sym_caps or {}
    if cap_lost["block"]:
        reasons.append(f"{cap_lost['block']} state(s) went past the backing capacity of a "
                       f"symbolic-size block (B = {caps.get('block', '?')} bytes, n > B): not explored")
    if cap_lost["target"]:
        reasons.append(f"{cap_lost['target']} state(s) went past the backing capacity of the target "
                       f"object's symbolic extent (B = {caps.get('target', '?')} bytes, n > B): not explored")
    for kind, what in (("vpabort", "ASan aborts above its maximum allocation size"),
                       ("vpoom", "libFuzzer's malloc limit exits the program"),
                       ("vpxexit", "the program's x-allocator exits on the failed request")):
        k = len(glob.glob(os.path.join(outdir, f"*.{kind}.err")))
        if k:
            reasons.append(f"{k} state(s) where the request itself fails in the real run ({what}): "
                           f"not explored")

    st = _stats_row(outdir)
    # No statistics is not statistics reporting nothing lost.
    unreadable = st is None
    if unreadable:
        reasons.append("run.stats could not be read, so nothing is known about loss")
        st = {}
    missing = [c for c in NOT_LOSS if not unreadable and c not in st]
    if missing:
        reasons.append(f"run.stats has no column {', '.join(missing)}, so this is not "
                       f"the schema this reader knows")
    lost = {c: int(st.get(c, 0) or 0) for c in loss_columns(st)}
    n_lost = sum(lost.values())
    for c, n in lost.items():
        if n and not (c == "TerminationEarly" and early):
            reasons.append(f"run.stats reports {n} state(s) under {c}")
    concretized = sorted(set(CONCRETIZED_RE.findall(text)))
    if concretized:
        reasons.append("the engine concretized a symbolic value (" + ", ".join(concretized)
                       + "), so the inputs that differ in it were dropped on that path")
    inhibited = int(st.get("InhibitedForks", 0) or 0)
    if inhibited:
        reasons.append(f"{inhibited} fork(s) were inhibited, so paths were lost silently")

    has_info = os.path.exists(os.path.join(outdir, "info"))
    if not has_info:
        reasons.append("no info file, the run did not start cleanly")

    if exit_code != 0:
        reasons.append(f"the engine exited with status {exit_code}, so it did not "
                       f"finish on its own terms")

    exploration_completed = (has_info and not halted and not early and not limit and not n_lost
               and not inhibited and exit_code == 0
               and not unreadable and not missing)
    # Queries, not paths: one path can be fully symbolic, and a harness that made
    # nothing symbolic issues no queries.
    queries = int(st.get("Queries", 0) or 0)
    # paths that ran to an end: an exit or a program error
    finished = sum(int(st.get(c, 0) or 0) for c in NOT_LOSS)

    # Undefined symbols and harness errors are named first, since they explain the rest.
    undefined = sorted(set(UNDEF_RE.findall(text)))
    if undefined:
        reasons.insert(0, "the engine could not initialise globals: "
                          + ", ".join(undefined[:4]) + " undefined")

    mine = harness_errors(outdir)
    for e in mine:
        reasons.insert(0, f"the harness stopped the run: {e['message']} "
                          f"at {e['file']}:{e['line']} in {e['function']}")
    return {"exploration_completed": exploration_completed, "queries": queries,
            "halted": halted, "killed": bool(killed), "finished_paths": finished,
            "mem_capped": bool(capped or fork_capped), "mem_capped_states": capped,
            "harness_errors": mine, "undefined": undefined,
            "path_loss": bool(inhibited) or bool(n_lost) or bool(early) or bool(limit) or bool(concretized),
            "reasons": reasons,
            "n_early": max(n_lost, len(early)),
            "inhibited_forks": inhibited,
            "cap_lost": cap_lost, "symalloc": symalloc,
            "exit_code": exit_code}


def error_paths(outdir):
    """Test ids that terminated abnormally, mapped to their error kind."""
    out = {}
    for p in glob.glob(os.path.join(outdir, "*.err")):
        base = os.path.basename(p)
        m = re.match(r"(test\d+)\.(\w+)\.err$", base)
        if m:
            with open(p, errors="replace") as fh:
                out[m.group(1)] = (m.group(2), fh.read())
    for p in glob.glob(os.path.join(outdir, "*.early")):
        stem = os.path.basename(p).split(".")[0]
        out.setdefault(stem, ("early", ""))
    return out
