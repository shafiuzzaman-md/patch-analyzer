"""loop.py -- the contract synthesis loop.

The contract is (F, M, D, E). The analysis fixes F, M, the target object and the input locations of the
vulnerable access and writes a draft harness from the PoC run; the agent writes E by editing it. Every round
the tool checks the edit (harness_check: C1-C3, the domain; here: NO-TOUCH, no invented value, the bound
rules), derives the contract (C4 at the real size, KLEE at the agent's t), and hands the agent every stage
of the KLEE run (I2 feedback). The criteria:
  V    a violation of M at the reported access,
  VAL  every violating input KLEE found, replayed natively under ASan through the harness at the same t,
       crashes with the report's class at the report's line,
  COV  every slice line and every impacted line in F's call tree is reached.
Admission needs V, VAL and C4. COV is the loop's goal: the loop goes on while lines are missing, and at the
round cap the best round that met V, VAL and C4 is admitted with the missing lines labelled partial (per
patch; the slice's for every candidate). Without such a round the task is UNDECIDED, with its cause.

Gated: enabled() needs VP_L_LOOP=1; off, nothing here runs.
"""
from __future__ import annotations
import difflib, json, os, re, shutil, time

HERE = os.path.dirname(os.path.abspath(__file__))

SIG_SITE = "VIOLATION_NOT_AT_ACCESS"
SIG_VAL = "REPLAY_NOT_CONFIRMED"
SIG_COV = "COVERAGE_INCOMPLETE"
SIG_ENV = "ENVIRONMENT_INCOMPLETE"     # envfault.py: a path dies on a null pointer off the target object
SIG_RED = "COVERAGE_REDUCED"           # the edit covers fewer of F's lines than the best earlier round
SIG_OTHER = "VIOLATION_AT_OTHER_ACCESS"  # M also fails at an access to the target object other than the reported one
SIG_BR = "BRANCH_OUTCOME_NOT_REACHED"  # a condition a patch inserts or alters is taken one way only.
SIG_REC = "CALL_PAST_RECORDING"        # the run called a replayed callee past its recording
# Recorded on the round and reported on that candidate's own result, never a blocking signal in phase 1
#: own_harness.delta_reach raises the same sentence over that candidate's own harness, which is the
# phase that owns it, and provenance_suffix reports it there as partly exercised.
LOOP_SIGNALS = frozenset({SIG_SITE, SIG_VAL, SIG_COV, SIG_ENV, SIG_RED, SIG_BR, SIG_OTHER})
REDUCED_MARK = re.compile(r"VP_COVERAGE_REDUCED:\s*([^*\n][^*]*)\*/")
OTHER_MARK = re.compile(r"VP_OTHER_ACCESS:\s*([^*\n][^*]*)\*/")
UNDECIDED = "UNDECIDED"
# the criterion a refused derivation fails: the PoC's (C4), no violation (V), else the derivation's own condition
C4_SIGNALS = frozenset({"POC_NOT_REPRODUCED", "POC_OUTSIDE_DOMAIN", "POC_NOT_FOUND", "SANITIZER_NOT_REPRODUCED",
                        "ASSERTION_NOT_FAILED", "BOUND_NOT_VALIDATED"})
V_SIGNALS = frozenset({"NO_VIOLATION", "EXPLORATION_PARTIAL", "NO_SYMBOLIC_WORK"})
FACTS_BUDGET = 40000
FEEDBACK_BUDGET = 16000
PTR = 8



def _b():
    """(bounds, bounded): the bound modules, or (None, None) where this tree lacks them; then a harness that
    bounds a size is refused (fail closed)."""
    try:
        import bounds, bounded
        return bounds, bounded
    except ImportError:
        return None, None


def at_t(t):
    """Builds inside run at bound t (bounded.at: VP_BOUND_T, which engine.sink_defines reads); t None, or no
    bounded.py in this tree, builds at the real size."""
    import contextlib
    _bs, bd = _b()
    return bd.at(t) if bd is not None and t is not None else contextlib.nullcontext()


def enabled(env=None):
    return (env if env is not None else os.environ).get("VP_L_LOOP") == "1"


def _num(name, default, cast=int):
    try:
        return cast(os.environ.get(name) or default)
    except ValueError:
        return default


def cost_cap():
    """VP_L_COST_CAP: USD the agent may spend on one task. Unset means no cap, so a task ends on
    its rounds or on a criterion and never on spend. Set it to cap a run."""
    return _num("VP_L_COST_CAP", float("inf"), float)


def spent(path=None):
    """USD every agent call of this task has cost, summed from the usage log (claude_cli.USAGE_LOG_ENV), which each
    phase appends to in its own process and container. 0.0 where there is no log or it cannot be read: the caller
    then falls back to its own proposer's total."""
    p = path or os.environ.get("VP_USAGE_LOG")
    if not p:
        return 0.0
    total = 0.0
    try:
        with open(p) as fh:
            for ln in fh:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    total += float(json.loads(ln).get("cost_usd") or 0.0)
                except (ValueError, TypeError, AttributeError):
                    continue
    except OSError:
        return 0.0
    return total


def over_cap(extra=0.0):
    """Whether this task has reached its cap, counting every agent of every phase and any earlier attempt. The
    sites that build their own proposer ask this before spending, so the cap is not one agent's alone."""
    return spent() + cost_prior() + max(0.0, extra) >= cost_cap()


def cost_prior():
    """VP_L_COST_PRIOR: USD the agent already spent on this task in earlier attempts (the runner sums them; default
    0). It counts toward cost_cap(), so a task stopped by the account's rate limit and run again has one budget."""
    return max(0.0, _num("VP_L_COST_PRIOR", 0.0, float))


def agent_klee_time():
    """VP_L_AGENT_KLEE: seconds one KLEE run of the agent's own may take (default 300)."""
    return max(10, _num("VP_L_AGENT_KLEE", 300))


def val_cap():
    """VP_L_VAL_CAP: violating inputs replayed under ASan per round (default 4096; a cap reached is recorded)."""
    return max(1, _num("VP_L_VAL_CAP", 4096))


def _read(path, default=""):
    try:
        with open(path, errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def _write(path, text):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def _strip_comments(text):
    return re.sub(r"/\*.*?\*/|//[^\n]*", " ", text or "", flags=re.S)


def declared_t(text):
    """The bound value the harness declares it explores at, `/* vp_bound_t: <t> */`, or None."""
    m = re.search(r"/\*\s*vp_bound_t:\s*(\d+)\s*\*/", text or "")
    return int(m.group(1)) if m else None


def bounded_sizes(text):
    """The names the harness bounds through vp_bounded(name, real)."""
    return re.findall(r'\bvp_bounded\s*\(\s*"([^"]*)"', _strip_comments(text))


# ---------------------------------------------------------------- the module: F's call tree, lines with code
_DEFINE = re.compile(r"^define [^@]*@([\w.$]+)\((.*)$", re.M)
_SUBPROGRAM = re.compile(r"^(![0-9]+) = distinct !DISubprogram\(([^\n]*)\)$", re.M)
_DIFILE = re.compile(r'^(![0-9]+) = !DIFile\(filename: "([^"]*)"', re.M)
_DILOC = re.compile(r"^(![0-9]+) = !DILocation\(line: (\d+)", re.M)


class ModuleIndex:
    """What the vulnerable module's IR says about functions and lines: the functions it defines, their direct
    callees and source lines, the functions whose address it takes, and F's file. Built from vul.ll."""

    def __init__(self, ll, fn):
        self.fn = fn
        files = {m.group(1): m.group(2) for m in _DIFILE.finditer(ll)}
        locs = {m.group(1): int(m.group(2)) for m in _DILOC.finditer(ll)}
        sp_file = {}
        for m in _SUBPROGRAM.finditer(ll):
            fm = re.search(r"\bfile: (![0-9]+)", m.group(2))
            sp_file[m.group(1)] = os.path.basename(files.get(fm.group(1), "")) if fm else ""
        self.defined, self.callees, self.lines, self.file, self.indirect = set(), {}, {}, {}, set()
        bodies = {}
        for m in _DEFINE.finditer(ll):
            name = m.group(1)
            end = ll.find("\n}\n", m.end())
            body = ll[m.end():end if end >= 0 else len(ll)]
            bodies[name] = body
            self.defined.add(name)
            spm = re.search(r"!dbg (![0-9]+)", m.group(2))
            self.file[name] = sp_file.get(spm.group(1), "") if spm else ""
            self.callees[name] = set(re.findall(r"\bcall [^@%\n]*@([\w.$]+)\(", body))
            if re.search(r"\bcall [^@\n]*%[\w.$-]+\(", body):
                self.indirect.add(name)
            self.lines[name] = {locs[x] for x in re.findall(r"!dbg (![0-9]+)", body) if x in locs}
        refs = {}
        for name in self.defined:
            for other, body in bodies.items():
                uses = len(re.findall(r"@%s\b(?!\()" % re.escape(name), body))
                if uses and other != name:
                    refs[name] = refs.get(name, 0) + uses
        glob = "\n".join(l for l in ll.split("\n") if l.startswith("@"))
        self.address_taken = {n for n in self.defined if refs.get(n) or re.search(r"@%s\b" % re.escape(n), glob)}
        self.f_file = self.file.get(fn, "")

    def call_tree(self):
        """F and every function the module defines that F can reach: direct calls, and every
        address-taken function once some function of the tree calls through a pointer."""
        tree, work = set(), [self.fn]
        while work:
            n = work.pop()
            if n in tree or n not in self.defined:
                continue
            tree.add(n)
            work += [c for c in self.callees.get(n, ()) if c in self.defined]
            if n in self.indirect:
                work += sorted(self.address_taken - tree)
        return tree

    def function_of(self, line):
        """The function of F's file whose code carries `line`, or None (no code on it)."""
        for n in sorted(self.defined):
            if self.file.get(n) == self.f_file and line in self.lines.get(n, ()):
                return n
        return None


def module_index(target, n, work):
    """ModuleIndex of the vulnerable module as the derivation compiles it."""
    import engine
    os.makedirs(work, exist_ok=True)
    ll = engine.emit_instrumented(target, target.path(target.vulnerable), os.path.join(work, "vul.ll"),
                                  (f"VP_N={n}",))
    return ModuleIndex(ll, target.function)


# ---------------------------------------------------------------- I1: the facts
def _candidates(target):
    names = [c for c in (os.environ.get("VP_G_CANDIDATES") or os.environ.get("VP_CANDIDATES") or "").split(",")
             if c and c != "noop"]
    if names:
        return names
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    return sorted(f[:-len(ext)] for f in os.listdir(target.directory)
                  if f.endswith(ext) and f not in (target.vulnerable, "noop" + ext) and not f.startswith(("harness", "closure")))


def line_map(text):
    """{line of the module text: (file, line)} through its #line directives (vul.c starts `#line 1 "<the
    program's file>"`); a line before any directive is the text's own, (None, line)."""
    out, cur, base = {}, None, 0
    for k, ln in enumerate(text.split("\n"), 1):
        m = re.match(r'\s*#\s*(?:line\s+)?(\d+)\s+"([^"]*)"', ln)
        if m:
            cur, base = os.path.basename(m.group(2)), int(m.group(1)) - k - 1
            continue
        out[k] = (cur, k + base) if cur else (None, k)
    return out


def in_file(lines, text, f_file):
    """(the lines of F's file, ["file:line" of any other file]) for lines of the module text."""
    lm = line_map(text)
    mine, other = [], []
    for k in lines:
        f, l = lm.get(k, (None, k))
        if f is None or f == f_file:
            mine.append(l)
        else:
            other.append(f"{f}:{l}")
    return sorted(set(mine)), other


def changed_lines(vul_text, cand_text):
    """The vulnerable version's lines a candidate's text changes: replaced or removed lines, and the two lines
    around an insertion."""
    a, b = vul_text.splitlines(), cand_text.splitlines()
    out = set()
    for tag, i1, i2, _j1, _j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if i2 > i1:
            out |= set(range(i1 + 1, i2 + 1))
        else:
            out |= {k for k in (i1, i1 + 1) if 1 <= k <= len(a)}
    return sorted(out)


def standin_facts(target, n, index, carve=None):
    """The I1 keys this loop reads, from what this tree already has, where facts.py is absent: the report,
    the PoC, the carve, the recorded calls, the slice (the reported access's line), every patch with the lines
    of the vulnerable version it changes, F, and no ON map (every location then counts as ON)."""
    rep = getattr(target, "report", None) or {}
    fr = rep.get("frame") or []
    line = int(fr[3]) if len(fr) > 3 and fr[3] else None
    vul = _read(target.path(target.vulnerable))
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    patches = []
    for c in _candidates(target):
        text = _read(target.path(c + ext))
        if not text:
            continue
        lines, other = in_file(changed_lines(vul, text), vul, index.f_file)
        diff = "".join(difflib.unified_diff(vul.splitlines(True), text.splitlines(True), "vul" + ext, c + ext, n=3))
        patches.append({"name": c, "diff": diff, "impacted_lines": lines, "other_files": other,
                        "impacted_functions": sorted({f for f in map(index.function_of, lines) if f})})
    poc = target.poc_for(n) if hasattr(target, "poc_for") else None
    calls = []
    if carve is not None:
        for nm, rs in sorted(((carve.d.get("calls") or {}).get("records") or {}).items()):
            calls += [{"callee": nm, "seq": r.get("seq"), "ret": r.get("ret")} for r in rs]
    span = sorted(index.lines.get(target.function) or [])
    return {"report": {"class": rep.get("kind"), "site": {"file": index.f_file, "line": line,
                                                           "function": target.function},
                       "object": rep.get("object"), "access": rep.get("access")},
            "poc": {"input": bytes(poc).hex() if poc else None, "input_locations": []},
            "carve": {"target_region": getattr(carve, "target_region", None)},
            "calls": calls,
            "slice": {"lines": [line] if line else [], "vars": [], "guards": []},
            "patches": patches,
            "f": {"name": target.function, "file": index.f_file, "lines": [span[0], span[-1]] if span else []},
            "objects": [], "on": None, "standin": True}


def standin_md(d, carve_text=""):
    """facts.md for the stand-in facts: the carve as the prompt gives it, the slice, every patch."""
    out = [carve_text] if carve_text else []
    s = d.get("report", {}).get("site") or {}
    out.append(f"THE REPORTED ACCESS: {d['report'].get('class')} {d['report'].get('access') or ''} at "
               f"{s.get('file')}:{s.get('line')} in {s.get('function')}")
    out.append("THE SLICE OF THE ACCESS: lines " + " ".join(str(x) for x in d["slice"]["lines"]))
    for p in d.get("patches") or []:
        out.append(f"PATCH {p['name']}: impacted lines of the vulnerable version {' '.join(map(str, p['impacted_lines']))}"
                   f" (functions {', '.join(p['impacted_functions']) or '-'})"
                   + (f"; in other files {' '.join(p['other_files'])}" if p.get("other_files") else ""))
        out.append("```diff\n" + p["diff"][:6000] + ("\n... (cut)" if len(p["diff"]) > 6000 else "") + "\n```")
    return "\n".join(out)


def task_facts(target, n, root, index, carve=None, carve_text=""):
    """(facts, facts.md, source): facts.build_facts (written to <root>/facts/) where this tree has it,
    else the stand-in; facts.py failing is recorded and the stand-in used."""
    work = os.path.join(root, "facts")
    os.makedirs(work, exist_ok=True)
    why = None
    try:
        import facts as f1
    except ImportError:
        f1 = None
    if f1 is not None:
        try:
            d = f1.build_facts(target, root, n=n)
            return d, _read(os.path.join(work, "facts.md")) or json.dumps(d, indent=1, default=str), "facts.py"
        except Exception as e:
            why = f"facts.py failed: {type(e).__name__}: {str(e)[:300]}"
    d = standin_facts(target, n, index, carve)
    if why:
        d["standin_why"] = why
    md = standin_md(d, carve_text)
    _write(os.path.join(work, "facts.json"), json.dumps(d, indent=1, default=str))
    _write(os.path.join(work, "facts.md"), md)
    return d, md, "stand-in" + (f" ({why})" if why else "")


def _outside(x):
    """Whether I1 marks a line as outside F's call tree (the facts' controldeps blocks carry the mark)."""
    return isinstance(x, dict) and (x.get("in_tree") is False or bool(x.get("outside_tree")))


def _line_no(x):
    """A line as I1 gives it: an int, "file:line", or {"line": n}."""
    if isinstance(x, dict):
        x = x.get("line")
    if isinstance(x, str) and ":" in x:
        x = x.rsplit(":", 1)[1]
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def scope(facts, index):
    """The lines COV asks for, per kind: {"slice": {"in", "out", "no_code"}, "impacted": {patch: {...}}}. "out"
    are lines in functions outside F's call tree (outside the contract's scope, listed and excluded); "no_code"
    lines no instruction carries (a brace, a comment)."""
    if not facts.get("standin"):
        # facts.py's facts: impacted lines are controldeps blocks (code by construction), outside_f lies outside F's
        # call tree; a line is an int of F's file or "file:line"
        imp = {}
        for p in facts.get("patches") or []:
            out = list(p.get("outside_f") or [])
            imp[p["name"]] = {"in": [l for l in p.get("impacted_lines") or [] if l not in out], "out": out,
                              "no_code": []}
        return {"slice": {"in": list((facts.get("slice") or {}).get("lines") or []), "out": [], "no_code": []},
                "impacted": imp, "tree": sorted((facts.get("f") or {}).get("call_tree") or index.call_tree())}
    tree = index.call_tree()

    def split(lines):
        got = {"in": [], "out": [], "no_code": []}
        marked = {_line_no(x) for x in lines or [] if _outside(x)}
        for l in sorted({x for x in map(_line_no, lines or []) if x is not None}):
            f = index.function_of(l)
            got["no_code" if f is None else "out" if l in marked or f not in tree else "in"].append(l)
        return got
    return {"slice": split((facts.get("slice") or {}).get("lines")),
            "impacted": {p["name"]: split(p.get("impacted_lines")) for p in facts.get("patches") or []},
            "tree": sorted(tree)}


def held_functions(facts, index):
    """The functions that hold a slice line or an impacted line (NO-TOUCH)."""
    lines = {l for l in (facts.get("slice") or {}).get("lines") or [] if isinstance(l, int)}
    out = set()
    for p in facts.get("patches") or []:
        lines |= {l for l in p.get("impacted_lines") or [] if isinstance(l, int)}
        out |= {x["name"] if isinstance(x, dict) else x for x in p.get("impacted_functions") or []}
    lines = {l for l in lines if isinstance(l, int)}
    out |= {f for f in map(index.function_of, lines) if f}
    return out


def held_identifiers(facts, vul_text, f_file=""):
    """The identifiers on the slice lines and the impacted lines of the vulnerable source (NO-TOUCH). The
    lines are F's file's; the source reaches them through its #line directives."""
    src = vul_text.split("\n")
    back = {(f or f_file, fl): k for k, (f, fl) in line_map(vul_text).items()}

    def key(x):
        if isinstance(x, str) and ":" in x:
            f, _, ln = x.rpartition(":")
            return (os.path.basename(f), int(ln)) if ln.isdigit() else None
        return (f_file, _line_no(x))
    lines = {key(x) for x in (facts.get("slice") or {}).get("lines") or []}
    for p in facts.get("patches") or []:
        lines |= {key(x) for x in p.get("impacted_lines") or []}
    words = set()
    for l in lines:
        k = back.get(l)
        if k and 1 <= k <= len(src):
            words |= set(re.findall(r"[A-Za-z_]\w*", _strip_comments(src[k - 1])))
    return words - {"if", "else", "for", "while", "return", "switch", "case", "do", "goto", "sizeof", "break",
                    "continue", "int", "long", "char", "unsigned", "signed", "short", "void", "const", "struct",
                    "union", "enum", "static", "default"}


def carved_poc(carve, plan, n):
    """The PoC run's own values at a draft plan's input locations, input byte k at its k-th location, for a
    plan that records none (an object read as the input, say), or None where the locations are not carved
    bytes. The loop takes the PoC run's state, never a searched input."""
    parts = plan.get("parts")
    if parts:
        if any(p_.get("kind") != "region" for p_ in parts):
            return None
        locs = [(p_["region"], int(p_["off"])) for p_ in parts]
    elif plan.get("index"):
        return None                        # an index's bytes are dealt by the plan's own order
    elif plan.get("decide_region") is not None:
        ln = int(plan.get("decide_len") or 0)
        locs = [(plan["decide_region"], int(plan.get("decide_off") or 0) + k) for k in range(min(ln, n) if ln else n)]
    else:
        return None
    try:
        got = bytes(carve.region_bytes(r)[o] for r, o in locs[:n])
    except (IndexError, KeyError, TypeError):
        return None
    return (got + bytes(n))[:n] if got else None


# ---------------------------------------------------------------- I2: the KLEE feedback
def istats_lines(kleeout, f_file):
    """(covered source lines of F's file, {line: query seconds}) from KLEE's run.istats."""
    path = os.path.join(kleeout, "run.istats")
    cov, qt, events, cur = set(), {}, [], ""
    try:
        fh = open(path, errors="replace")
    except OSError:
        return cov, qt
    with fh:
        for ln in fh:
            if ln.startswith("events:"):
                events = ln.split()[1:]
            elif ln.startswith("fl="):
                cur = os.path.basename(ln[3:].strip())
            elif cur == f_file and ln[:1].isdigit():
                p = ln.split()
                if len(p) < 2 + len(events) or not events:
                    continue
                line, vals = int(p[1]), dict(zip(events, p[2:]))
                if int(vals.get("Icov", "0") or 0) > 0:
                    cov.add(line)
                q = int(vals.get("Qtime", "0") or 0)
                if q:
                    qt[line] = qt.get(line, 0) + q / 1e6
    return cov, qt


def _cov_of(lines, covered):
    ls = sorted({x for x in map(_line_no, lines or []) if x is not None})
    return {"covered": [l for l in ls if l in covered], "total": len(ls), "missing": [l for l in ls if l not in covered]}


def standin_feedback(kleeout, facts, kfacts, paths, f_file):
    """The I2 keys this loop reads, where klee_feedback.py is absent: the run, the violating paths (their
    site unknown here: VAL checks it natively), coverage of the slice and impacted lines from run.istats, the
    large symbolic arrays KLEE warned about, and the lines with the most solver time."""
    cov, qt = istats_lines(kleeout, f_file)
    warn = _read(os.path.join(kleeout, "warnings.txt")) + _read(os.path.join(kleeout, "messages.txt"))
    large = [(int(m.group(1)), m.group(2).strip()[:120]) for m in
             re.finditer(r"array of (\d+) bytes to the constraint solver[^\n]*?:\s*([^\n]*)", warn)]
    kf = kfacts or {}
    done = [p for p in paths or [] if getattr(p, "ktest", None)]
    return {"build": {"ok": True, "errors": []},
            "run": {"completed": len(done), "partial": int(kf.get("n_early") or 0),
                    "exhaustive": bool(kf.get("exploration_completed")), "queries": kf.get("queries"),
                    "stopped_by": "; ".join(kf.get("reasons") or [])[:300], "halted": bool(kf.get("halted"))},
            "hot": {"functions": [], "lines": sorted(qt.items(), key=lambda x: -x[1])[:10]},
            "halted_at": [], "large_arrays": sorted(set(large))[:10],
            "violations": [{"ktest": p.ktest, "site": None, "kind": "M", "at_reported_access": None}
                           for p in paths or [] if getattr(p, "viol_v", False) and getattr(p, "ktest", None)],
            "coverage": {"slice": _cov_of((facts.get("slice") or {}).get("lines"), cov),
                         "impacted": {p["name"]: _cov_of(p.get("impacted_lines"), cov)
                                      for p in facts.get("patches") or []}},
            "standin": True}


def standin_render(d):
    r = d.get("run") or {}
    out = []
    if not (d.get("build") or {}).get("ok", True):
        out.append("BUILD FAILED\n" + "\n".join(d["build"].get("errors") or [])[:3000])
        return "\n".join(out)
    out.append(f"RUN: exploration {'exhaustive' if r.get('exhaustive') else 'PARTIAL'}, {r.get('completed')} path(s) "
               f"completed, {r.get('partial')} cut short, {r.get('queries')} solver queries"
               + (f"; stopped: {r.get('stopped_by')}" if r.get("stopped_by") else ""))
    if d.get("hot", {}).get("lines"):
        out.append("SOLVER TIME BY LINE: " + ", ".join(f"{l} {s:.1f}s" for l, s in d["hot"]["lines"]))
    for b, site in d.get("large_arrays") or []:
        out.append(f"LARGE SYMBOLIC ARRAY: {b} bytes ({site})")
    v = d.get("violations") or []
    out.append(f"VIOLATIONS OF M: {len(v)} path(s)" + (": " + ", ".join(x["ktest"] for x in v[:8]) if v else ""))
    c = d.get("coverage") or {}
    s = c.get("slice") or {}
    out.append(f"COVERAGE: slice {len(s.get('covered') or [])}/{s.get('total')}"
               + (f" missing {' '.join(map(str, s.get('missing') or []))}" if s.get("missing") else ""))
    for p, x in sorted((c.get("impacted") or {}).items()):
        out.append(f"  patch {p}: {len(x.get('covered') or [])}/{x.get('total')}"
                   + (f" missing {' '.join(map(str, x['missing']))}" if x.get("missing") else ""))
    return "\n".join(out)


def round_feedback(kleeout, linked, facts, kfacts, paths, f_file, replay=None):
    """(feedback dict, its text): klee_feedback where this tree has it (`replay` locates the violations M
    found inside the redzone: a native replay build, or a callable giving one), else the stand-in."""
    try:
        import klee_feedback as f2
    except ImportError:
        f2 = None
    if f2 is not None and not (facts or {}).get("standin"):
        d = f2.feedback(kleeout, linked, facts, replay=replay)
        return d, f2.render(d, facts)
    d = standin_feedback(kleeout, facts, kfacts, paths, f_file)
    return d, standin_render(d)


def agent_klee(target, harness_path, n, work, max_time, bound_t=None, closure=None):
    """One KLEE run of the agent's own, inside its round (phase1_tools klee): klee_feedback.draft_run where
    this tree has it, else the derivation's build and run with the stand-in report. The facts come from the
    file the loop wrote (VP_L_FACTS), since the instrument runs in a process of its own."""
    fpath = os.environ.get("VP_L_FACTS") or ""
    try:
        with open(fpath) as fh:
            facts = json.load(fh)
    except (OSError, ValueError):
        facts = {}
    try:
        import klee_feedback as f2
    except ImportError:
        f2 = None
    if f2 is not None and hasattr(f2, "draft_run") and not facts.get("standin"):
        d = f2.draft_run(target, harness_path, n, work, max_time, facts=facts or None, closure=closure,
                         bound_t=bound_t)
        return f2.render(d, facts or None)
    import engine
    with at_t(bound_t):
        linked, _nb = engine.build_spec(target, harness_path, n, os.path.join(work, "spec"))
        out = os.path.join(work, "spec", "kleeout")
        kf, paths, _notes = engine.run_klee(linked, out, max_time=max_time, fn=target.function)
    d = standin_feedback(out, facts, kf, paths, (facts.get("f") or {}).get("file") or "")
    return standin_render(d)


# ---------------------------------------------------------------- native enumeration of a small domain
def enumerated_val(target, fb):
    """VAL of a round whose derive enumerated its domain natively (the hook in contract._derive_sink under
    VP_ENUM_NATIVE=1, the one place that enumerates, in the loop's rounds and with the loop off): each violation's
    `confirmed`, M's own check failing on the reported object, at the reported access or at another statement; the
    round has no KLEE test to replay. None for a
    round KLEE explored."""
    if ((fb or {}).get("run") or {}).get("stopped_by") != "enumerated":
        return None
    viol = fb.get("violations") or []
    return {"replayed": len(viol), "confirmed": sum(1 for v in viol if v.get("confirmed")), "capped": False,
            "by": "enumeration (M's own check)", "want": _want(target),
            "inputs": [{"ktest": v.get("ktest"), "ok": bool(v.get("confirmed")),
                        "got": {"M": True, "line": v.get("line"), "site_from": "native enumeration",
                                "asan_agreed": v.get("asan_agreed")}} for v in viol]}


# ---------------------------------------------------------------- VAL: the violating inputs under ASan
def _want(target):
    """The report's function, file and line."""
    rep = getattr(target, "report", None) or {}
    fr = rep.get("frame") or []
    return {"kind": rep.get("kind"), "function": fr[1] if len(fr) > 1 else None,
            "file": os.path.basename(fr[2]) if len(fr) > 2 and fr[2] else None,
            "line": fr[3] if len(fr) > 3 else None}


def native_outcome(rec, line, at, klee_at=None, klee_ptr=False):
    """VAL for one violating input from the native replay with M's own check compiled in (contract's replay
    build): M must fail on it (`declared`, the run with live memory past the bound), at the reported line. The
    line is the guard-page run's fault at the target object (an access past the object, or past a declared
    extent inside the allocation, where the runtime touches the guard page): that fault is M's access. Where
    nothing faulted at the object (the access stays inside a larger block, and the run faults later
    elsewhere or not at all), M's site is KLEE's own stack for the input (`klee_at`). ASan is not asked: it
    misses an access that jumps past its redzones or stays inside a block of the program's own allocator; it
    checks the PoC only (C4). `klee_ptr`: KLEE ended the input's path with an out-of-bound pointer based on the
    target object. Where it did so at the reported access and the guard-page run faults at the object at the
    reported line, that fault is M failing (contract.fault_class), though the declared check passed."""
    got = {"M": bool(rec.declared), "faulted": bool(rec.faulted), "at_object": bool(rec.at_obj), "line": line,
           "first_off": rec.first_off, "excluded": bool(rec.excluded)}
    if (not rec.declared and not rec.excluded and klee_ptr and klee_at and rec.faulted and rec.at_obj
            and at is not None and line == at):
        got.update(site_from="native fault, KLEE's pointer error on the object", at_reported_line=True)
        return got, True
    if not rec.declared or rec.excluded:
        return got, False
    # M is tied to the target object, not to a statement: `declared` is M's
    # own check, which only the target object's accesses reach, so a native failure of M confirms the input at
    # whichever statement it happens. A guard-page fault after it, off the object (the access stays inside a
    # larger block and the run faults later elsewhere), is not M's access and changes nothing. Symbolic
    # reproduction (V: a path violating at the reported access) and C4 are separate criteria.
    got["site_from"] = "native fault" if (rec.faulted and rec.at_obj) else "native M"
    got["at_reported_line"] = (line == at) if (rec.faulted and rec.at_obj and at is not None and line) else klee_at
    return got, True


_KLEE_ERR = re.compile(r"^Error: (?:memory error: )?(.+)$", re.M)
_KLEE_AT = re.compile(r"^File: (.+)\nLine: (\d+)", re.M)
_KLEE_FN = re.compile(r"#0+\d* in (\w+)\(")
_KLEE_READ = re.compile(r"\((?:ReadLSB|ReadMSB|Read) w(\d+) (\d+) (\w+)\)")


def klee_error(kleeout, stem):
    """KLEE's own record of the error that ended a test: what, where, and the input bytes its address reads
    (`Info: address:`), or None where the test has no .err."""
    errs = sorted(f for f in os.listdir(kleeout) if f.startswith(stem + ".") and f.endswith(".err")) \
        if os.path.isdir(kleeout) else []
    if not errs:
        return None
    try:
        text = open(os.path.join(kleeout, errs[0]), errors="replace").read()
    except OSError:
        return None
    e, at, fn = _KLEE_ERR.search(text), _KLEE_AT.search(text), _KLEE_FN.search(text)
    addr = text.split("address:", 1)[1].split("example:", 1)[0] if "address:" in text else ""
    reads = sorted({(arr, int(off), int(off) + int(w) // 8 - 1) for w, off, arr in _KLEE_READ.findall(addr)})
    return {"error": e.group(1).strip() if e else errs[0].split(".")[-2],
            "at": f"{os.path.basename(at.group(1))}:{at.group(2)}" if at else None,
            "function": fn.group(1) if fn else None, "address_reads": reads}


def replay_violations(target, harness_c, n, work, kleeout, stems, klee_at=None, extra_sources=(), klee_ptr=None):
    """VAL: every violating input (its ktest as one replay line, the harness's own symbolic objects included),
    replayed natively through the harness with M's own check, built at the bound in force (the caller's at_t:
    the round's t). One build, one driver run over every input. `klee_at`: {ktest: at_reported_access} from
    the round's feedback; `klee_ptr`: {ktest: ptr_on_object} from the same."""
    import contract as C, ktest
    out = {"replayed": 0, "confirmed": 0, "capped": False, "inputs": [], "want": _want(target), "by": "native M"}
    stems = list(stems)
    if not stems:
        return out
    if len(stems) > val_cap():
        stems, out["capped"] = stems[:val_cap()], True
    binary, _ = C._build_replay_sink(target, harness_c, n, os.path.join(work, "val"), extra_sources)
    lines, kept = [], []
    for stem in stems:
        try:
            lines.append(C._witness_line(ktest.read(os.path.join(kleeout, stem + ".ktest"))))
            kept.append(stem)
        except (OSError, ValueError) as e:
            out["inputs"].append({"ktest": stem, "ok": False, "why": f"unreadable ktest ({e})"})
    recs = (list(C._replay_lines_full(binary, lines, os.path.join(work, "val", "run"), apart=True))
            if lines else [])
    fr = (getattr(target, "report", None) or {}).get("frame") or []
    at = fr[3] if len(fr) > 3 and fr[1] == target.function else None
    src = getattr(target, "source_file", "") or out["want"].get("file") or target.vulnerable
    lns = C._fault_lines(binary, [r.frames if r else [] for r in recs], target.function,
                         os.path.basename(src)) if recs else []
    for stem, r, ln in zip(kept, recs, lns):
        if r is None:
            out["inputs"].append({"ktest": stem, "ok": False, "why": "the native replay could not take the input"})
            continue
        got, ok = native_outcome(r, ln, at, (klee_at or {}).get(stem), bool((klee_ptr or {}).get(stem)))
        out["replayed"] += 1
        out["confirmed"] += int(ok)
        out["inputs"].append({"ktest": stem, "ok": ok, "got": got}
                             | ({"klee": klee_error(kleeout, stem)} if not ok else {}))
    return out


def klee_sides(fb):
    """{ktest: at the reported access}, {ktest: pointer on the object}, KLEE's side of VAL for every violating path
    of the round: the feedback's full record (val_sides) where it has one, else its list, which stops at
    klee_feedback.MAX_VIOLATIONS. A path replayed with no KLEE side would be refused as
    "M holds on it natively" where the guard-page run faults at the object at the reported line."""
    at, ptr = {}, {}
    for v in fb.get("violations") or []:
        if v.get("ktest"):
            at[v["ktest"]], ptr[v["ktest"]] = v.get("at_reported_access"), v.get("ptr_on_object")
    for k, s in (fb.get("val_sides") or {}).items():
        if k not in at and isinstance(s, (list, tuple)) and len(s) == 2:
            at[k], ptr[k] = s[0], s[1]
    return at, ptr


def val_text(v):
    """One line per input that failed VAL (at most three), for the detail and the prompt."""
    bad = [x for x in v.get("inputs") or [] if not x.get("ok")]
    w = v.get("want") or {}
    if not v.get("replayed") and not v.get("error") and not bad:
        return "no violating input of the run has a test case to replay"
    out = []
    for x in bad[:3]:
        g = x.get("got") or {}
        if x.get("why") or g.get("error"):
            what = x.get("why") or g.get("error")
        elif not g.get("M"):
            what = "M holds on it natively" + (" (outside the domain: a klee_assume is false on it)" if g.get("excluded") else "")
            k = x.get("klee") or {}
            if g.get("faulted") and not g.get("at_object") and not g.get("excluded"):
                # KLEE's pointer error on the target object plus an input-sized offset; natively the access
                # jumps past the object's guard page, so M's check never sees it and the run faults elsewhere
                what += f", and the run faults at line {g.get('line')} off the target object"
            if k.get("error"):
                what += (f"; KLEE ended it with \"{k['error']}\""
                         + (f" at {k['at']}" + (f" in {k['function']}" if k.get("function") else "") if k.get("at") else ""))
                ins = [f"{lo}-{hi}" if hi > lo else f"{lo}" for arr, lo, hi in k.get("address_reads") or []
                       if arr == "vp_input"]
                if ins:
                    what += (f", at an address computed from input byte(s) {', '.join(ins)}: nothing bounds that offset "
                             f"to the object")
        elif g.get("site_from") == "native fault":
            what = f"M fails natively, and the guard-page run faults at the target object at line {g.get('line')}"
        else:
            what = ("M fails natively, and KLEE does not place it at the reported access"
                    + (f" (the guard-page run faults later at line {g.get('line')}, off the target object)"
                       if g.get("faulted") and not g.get("at_object") else ""))
        out.append(f"{x['ktest']}: {what} (the report: {w.get('function')} {w.get('file')}:{w.get('line')})")
    return "; ".join(out)


# ---------------------------------------------------------------- the criteria
def coverage_reduction(ref_cov, now_cov, sc, draft_cov, harness_text, ref_round=None):
    """None, or {"lost", "protected", "ref_round", "reason", "blocked"}: the lines of F's file the reference round
    (the best held one) covered and this round does not. Lost lines on the slice, a patch's lines or the PoC's path
    (the first run's covered lines, a superset of it) block; others are allowed only with the harness's stated
    reason (/* VP_COVERAGE_REDUCED: <why> */)."""
    if not ref_cov or not now_cov:
        return None
    lost = sorted(set(ref_cov) - set(now_cov))
    if not lost:
        return None
    prot = set((sc or {}).get("slice", {}).get("in") or []) \
        | {l for x in ((sc or {}).get("impacted") or {}).values() for l in x.get("in") or []} | set(draft_cov or ())
    protected = [l for l in lost if l in prot]
    why = REDUCED_MARK.search(harness_text or "")
    return {"lost": lost, "protected": protected, "ref_round": ref_round,
            "reason": why.group(1).strip() if why else None, "blocked": bool(protected) or not why}


def candidate_branches(target, harness, n, work, max_time=None):
    """{candidate: {"conditions": [{"line", "true", "false"}], "missing": [...]}} for every candidate whose change
    inserts or alters a two-way condition in F: a run of the candidate through this harness (engine.build_diff, the
    differential build), read by branchcov. Line numbers are the candidate's own."""
    import engine, branchcov
    max_time = max_time or _num("VP_L_BRANCH_TIME", 120)
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    vul = _read(target.path(target.vulnerable))
    out = {}
    for c in _candidates(target):
        cc = target.path(c + ext)
        lines = branchcov.changed_lines(vul, _read(cc))
        if not lines:
            continue
        w = os.path.join(work, "branch_" + c)
        try:
            linked, _info = engine.build_diff(target, harness, cc, n, w)
            ko = os.path.join(w, "kleeout")
            engine.run_klee(linked, ko, max_time=max_time, fn=target.function)
            res = branchcov.outcomes(ko, target.function + "_patched", lines)
        except Exception as e:
            out[c] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
            continue
        if res:
            out[c] = {"conditions": res, "missing": [r for r in res if not (r["true"] and r["false"])]}
    return out


def other_access(fb, harness_text=""):
    """The accesses other than the reported one at which M fails this round: [{site, function, paths, inputs, why}].
    `why` is the reason the harness states for that site (/* VP_OTHER_ACCESS: <file:line> <why> */), else None."""
    if fb.get("standin"):
        return []                                          # the stand-in knows no site
    marks = [m.strip() for m in OTHER_MARK.findall(harness_text or "")]
    out = {}
    for v in fb.get("violations") or []:
        site = v.get("site")
        if v.get("at_reported_access") is not False or not site:
            continue
        if site not in out:
            why = next((m.group(1).strip() for m in (re.match(r"\S*%s(?!\d)(.*)$" % re.escape(site), x, re.S)
                                                      for x in marks) if m and m.group(1).strip()), None)
            out[site] = {"site": site, "function": v.get("function"), "paths": 0, "inputs": [], "why": why}
        out[site]["paths"] += 1
        if v.get("input") and len(out[site]["inputs"]) < 4:
            out[site]["inputs"].append(v["input"])
    return list(out.values())


def held_rank(cr):
    """The order of the rounds that met V, VAL and C4, lowest first: none with an unsettled violation at another
    access, then fewer near-null paths (ENV), then more lines covered."""
    return (any(not o.get("why") for o in cr.get("other") or []), cr.get("env", 0), -cr["covered"])


def past_recording(kleeout, harness_text):
    """The specification run's paths past the recording: {"paths", "total", "violating", "callees": {name: paths},
    "unnamed"}. A path carries vp_past once the runtime saw a replayed callee called past its recording; the harness
    marks which callee as c + 2 in a vp_past of its own (materialize.py), so a harness without the marks counts under
    "unnamed"."""
    import glob
    import ktest
    import harness_check as hc
    names = hc.replay_names(harness_text or "")
    rec = {"paths": 0, "total": 0, "violating": 0, "callees": {}, "unnamed": 0}
    for f in sorted(glob.glob(os.path.join(kleeout or "", "*.ktest"))):
        try:
            objs = ktest.read(f)
        except (OSError, ValueError):
            continue
        rec["total"] += 1
        marks = [b[0] for nm, b in objs if nm == "vp_past" and b]
        if not marks:
            continue
        rec["paths"] += 1
        if any(nm == "vp_mfail" for nm, _b in objs):
            rec["violating"] += 1
        seen = {m - 2 for m in marks if m >= 2}
        if not seen:
            rec["unnamed"] += 1
        for c in seen:
            nm = names[c] if 0 <= c < len(names) else f"callee {c}"
            rec["callees"][nm] = rec["callees"].get(nm, 0) + 1
    return rec


def past_requests(target, carve, fn, rec, harness_text, closure_text=""):
    """One CALL SUMMARY request (with this run's counts as its reason) per callee the specification run called
    past its recording; a harness without the marks names every replayed callee, since the run does not say which."""
    import harness_check as hc
    names = list(rec.get("callees") or {})
    if not names and rec.get("unnamed"):
        names = [n for n in hc.replay_names(harness_text or "") if ":" not in n]
    out = []
    for nm in names:
        n = (rec.get("callees") or {}).get(nm)
        where = (f"on {n} of the run's {rec.get('total', 0)} path(s)" if n else
                 f"on {rec.get('paths', 0)} of the run's {rec.get('total', 0)} path(s), which callee the run does not say")
        why = (f"CALL SUMMARY ({nm}): {fn}'s call to {nm} is replayed, and the run called it past its recording {where}"
               + (f", {rec['violating']} of them violating M" if rec.get("violating") else "")
               + f". Past the recording it returns a stub's zero, which no run of the program gives, so summarize "
               f"{nm} for this vulnerability instead of replaying it, or run its own code"
               + hc.environment_note(target, carve, nm, closure_text) + ".")
        out.append(hc.summary_request(target, carve, fn, nm, None, "", why=why))
    return out


def admissible(cr):
    """Whether a round may be held as the best so far: V, VAL, no coverage reduction, and no path past the recording
    (a contract whose own run rests on a stub's zero past the recording is not admitted)."""
    return bool(cr["V"] and cr["VAL"] and cr.get("RED", True) and cr.get("REC", True))


def criteria(fb, sc, val, kfacts, env_text="", reduced=None, branch=None, poc_at_access=False, harness_text="",
             past=None):
    """V, VAL and COV of one round that diagnose admitted (so C4 holds), with the label and the COV detail."""
    viol = fb.get("violations") or []
    standin = bool(fb.get("standin"))
    # the feedback: True at the reported access, False elsewhere, None not located (not confirmed); the
    # stand-in knows no site, and VAL checks it natively
    at = [v for v in viol if (v.get("at_reported_access") is not False if standin else v.get("at_reported_access") is True)]
    # A violation the native replay could not place is not a violation at another access, and the
    # round's detail must not report it as one: the two call for different answers from the next round.
    unlocated = 0 if standin else sum(1 for v in viol if v.get("at_reported_access") is None)
    cov = fb.get("coverage") or {}
    if standin:
        missing = {"slice": [l for l in (cov.get("slice") or {}).get("missing") or [] if _line_no(l) in sc["slice"]["in"]]}
        for p, x in (cov.get("impacted") or {}).items():
            inn = (sc["impacted"].get(p) or {}).get("in") or []
            missing[p] = [l for l in x.get("missing") or [] if _line_no(l) in inn]
    else:                          # klee_feedback's coverage counts lines with code and leaves outside_f out already
        missing = {"slice": list((cov.get("slice") or {}).get("missing") or [])}
        for p, x in (cov.get("impacted") or {}).items():
            missing[p] = list(x.get("missing") or [])
    count = lambda x: x if isinstance(x, int) else len(x or [])
    covered = count((cov.get("slice") or {}).get("covered")) + sum(
        count(x.get("covered")) for x in (cov.get("impacted") or {}).values())
    # The PoC is an input of the domain, and C4 has run it natively through this harness: the
    # sanitizer reports the report's class at the report's line, so the access at the reported line leaves
    # the object, and M fails on that run. That is a path on which f violates M at the vulnerable operation,
    # which is what V asks for. It counts only where the exploration also found violations of M, so the
    # symbolic run still has to reproduce the vulnerability; every path may fail M at an
    # earlier access to the same object before the search reaches the PoC's path.
    n_viol = fb.get("violations_total") or len(viol)
    by_poc = not at and bool(poc_at_access) and n_viol > 0
    return {"V": bool(at) or by_poc, "V_by": "exploration" if at else ("poc" if by_poc else None),
            "violations": n_viol, "unlocated": unlocated,
            "at_access": fb.get("violations_at_access", len(at)),        # an enumeration counts past the list
            "VAL": bool(val.get("replayed")) and val.get("confirmed") == val.get("replayed"),
            "val": {k: val.get(k) for k in ("replayed", "confirmed", "capped")},
            "COV": not any(missing.values()), "missing": {k: v for k, v in missing.items() if v},
            "covered": covered, "label": "exhaustive" if (kfacts or {}).get("exploration_completed") else "partial",
            "ENV": not (kfacts or {}).get("env_null"), "env": len((kfacts or {}).get("env_null") or []),
            "env_text": env_text,
            "REC": not (past or {}).get("paths"), "past": past or {},
            "RED": not (reduced or {}).get("blocked"), "reduced": reduced or {},
            "other": other_access(fb, harness_text),
            "BR": not any((x.get("missing") for x in (branch or {}).values())), "branch": branch or {}}


def criteria_line(cr):
    if cr is None:
        return "V - | VAL - | COV -"
    miss = cr.get("missing") or {}
    return (f"V {'yes' if cr['V'] else 'no'}, {cr['at_access']} of {cr['violations']} violating path(s) at the "
            f"reported access" + (", and the PoC's own path violates it there" if cr.get("V_by") == "poc" else "")
            + f" | VAL {cr['val'].get('confirmed')} of {cr['val'].get('replayed')} confirmed"
            + (" (capped)" if cr["val"].get("capped") else "")
            + " | COV " + ("complete" if cr["COV"] else "missing " + "; ".join(
                f"{k} {' '.join(map(str, v))}" for k, v in sorted(miss.items())))
            + (f" | ENV {cr['env']} null-pointer path(s)" if cr.get("env") else "")
            + (f" | REC {cr['past']['paths']} of {cr['past'].get('total', '?')} path(s) past the recording"
               if (cr.get("past") or {}).get("paths") else "")
            + (f" | coverage reduced by {len(cr['reduced'].get('lost') or [])} line(s)" if cr.get("reduced", {}).get("lost") else "")
            + (" | other access " + "; ".join(f"{o['site']} x{o['paths']}" + (" (stated reachable)" if o.get("why") else "")
                                             for o in cr["other"]) if cr.get("other") else "")
            + (" | BRANCH " + "; ".join(f"{c} " + " ".join(f"{m['line']}:{'no-true' if not m['true'] else 'no-false'}"
                                                         for m in x.get("missing") or [])
                                       for c, x in sorted((cr.get("branch") or {}).items()) if x.get("missing"))
               if not cr.get("BR", True) else "")
            + f" | exploration {cr['label']}")


def signal_of(cr, asked=()):
    """The round's signal from its criteria: None when V, VAL and COV hold. `asked`: the other accesses an earlier
    round already put to the agent; a violation of M there is part of V and is asked about once."""
    if not cr["V"]:
        if not cr["violations"]:
            return SIG_SITE, "M fails on no path"
        u = cr.get("unlocated") or 0
        return SIG_SITE, (f"M fails on {cr['violations']} path(s), none at the reported access"
                          + (f", and the native replay could not place {u} of them" if u else ""))
    if not cr["VAL"]:
        return SIG_VAL, cr.get("val_text") or "a violating input did not reproduce the report natively"
    if not cr.get("RED", True):
        r = cr["reduced"]
        return SIG_RED, (f"this harness covers {len(r.get('lost') or [])} line(s) of F's file fewer than round "
                         f"{r.get('ref_round')}'s: {' '.join(map(str, r.get('lost') or []))}"
                         + (f"; on the slice, a patch's changed lines or the PoC's path: "
                            f"{' '.join(map(str, r.get('protected') or []))}" if r.get("protected") else
                            "; give the reason in the harness as /* VP_COVERAGE_REDUCED: <why> */ or keep them"))
    # M is the bound on the target object at every dereference, so a violation at another access to it is
    # part of V. The agent is asked once per
    # site, to bound the input on cited source where the program never enters F in that state; an unanswered
    # question does not refuse the contract, and the sites go into its record (other_access_line).
    oth = [o for o in cr.get("other") or [] if not o.get("why") and o.get("site") not in asked]
    if oth:
        return SIG_OTHER, "M also fails away from the reported access: " + "; ".join(
            o["site"] + (f" in {o['function']}" if o.get("function") else "") + f" on {o['paths']} path(s)"
            + (f", input(s) {' '.join(o['inputs'])}" if o["inputs"] else "") for o in oth[:6])
    if not cr.get("ENV", True):
        return SIG_ENV, cr.get("env_text") or f"{cr.get('env')} path(s) fault through a null pointer off the target object"
    if not cr.get("REC", True):
        # A replayed callee called past its recording returned a stub's zero on these paths; the contract
        # would rest on a value no run gives, so the round is not admitted and the callee is to be summarized
        p = cr["past"]
        who = ", ".join(f"{k} x{v}" for k, v in sorted(p.get("callees", {}).items(), key=lambda kv: -kv[1])) \
            or "which callee the run does not say"
        return SIG_REC, (f"{p.get('paths')} of {p.get('total')} path(s) called a replayed callee past its recording "
                         f"({who})" + (f", {p['violating']} of them violating M" if p.get("violating") else "")
                         + "; summarize it or run its own code, as the CALL SUMMARY block asks")
    if not cr["COV"]:
        # The lines, never whose patch they belong to: phase 1 is patch-blind. cr["missing"]
        # carries them per candidate, for the record and for that candidate's own result.
        miss = sorted({int(x) for v in (cr.get("missing") or {}).values() for x in (v or [])
                       if str(x).lstrip("-").isdigit()})
        return SIG_COV, "not reached: lines " + " ".join(map(str, miss))
    # BR is measured and recorded, never a blocking signal. Both outcomes of a condition a patch
    # inserts are that candidate's own coverage, carried on its own result and raised there by
    # own_harness.delta_reach over that candidate's own harness.
    return None, ""


# ---------------------------------------------------------------- the checks the loop adds
def no_touch(draft_text, agent_text, draft_closure, agent_closure, held_fns, held_ids, fn):
    """NO-TOUCH: code on the slice and the impacted lines stays the program's. A function that holds such a
    line may not be defined, stood in for, #defined or added to the replay; an identifier on such a line may
    not be #defined or #undefined. Only what the agent changes against the draft counts."""
    import harness_check as hc
    out = []
    for label, d, a in (("harness", draft_text, agent_text), ("closure", draft_closure or "", agent_closure)):
        if a is None:
            continue
        for nm in sorted((hc.defined_functions(a) & held_fns) - {fn}):
            if _norm(hc.function_text(a, nm)) != _norm(hc.function_text(d, nm)):
                out.append(f"NO-TOUCH: the {label} defines {nm}, which holds a slice or impacted line; its code "
                           f"is the program's")
        dmac = {m.group(0).strip() for m in re.finditer(r"^\s*#\s*(?:define|undef)\s+[A-Za-z_]\w*[^\n]*",
                                                        _strip_comments(d), re.M)}
        for m in re.finditer(r"^\s*#\s*(define|undef)\s+([A-Za-z_]\w*)[^\n]*", _strip_comments(a), re.M):
            if (m.group(2) in held_fns or m.group(2) in held_ids) and m.group(0).strip() not in dmac:
                out.append(f"NO-TOUCH: the {label} #{m.group(1)}s {m.group(2)}, which a slice or impacted line uses")
    added = set(hc.replay_names(agent_text)) - set(hc.replay_names(draft_text))
    for nm in sorted(added & held_fns):
        out.append(f"NO-TOUCH: {nm} holds a slice or impacted line and may not be added to the replay")
    return out


def _norm(t):
    return " ".join(_strip_comments(t or "").split())


def locked_text(draft, fn):
    """THE LOCKED TEXT the prompt shows: F's prototype, the bound beside a pointer and its length (vp_pair_bound, when
    the draft has it), vp_harness_call and the target object line. C3 refuses an edit that changes any of it."""
    import harness_check as hc
    lines = draft.split("\n")
    proto = next((l for l in lines if re.match(r"[^#/ ].*\b%s\s*\(.*\)\s*;\s*$" % re.escape(fn), l)), "")
    pair = hc.function_text(draft, "vp_pair_bound")
    helper = ""
    if pair:
        decl = next((l for l in lines if re.match(r"\s*__attribute__\(\(weak\)\) unsigned long vp_object_end\(", l)), "")
        helper = ("/* the bound beside a pointer and its length; keep this definition as it is */\n"
                  + (decl + "\n" if decl else "") + pair)
    return "\n".join(x for x in (proto, helper, hc.function_text(draft, "vp_harness_call") or "",
                                  "    vp_obj = (unsigned char *)vp_sink_object();") if x)


def lock_hint(res):
    """Where C3 refused a change to F's call, prototype or pair bound: how to keep them (the prompt quotes them
    verbatim)."""
    c3 = (res.get("C3") or {}).get("failures") or []
    out = []
    if any("vp_harness_call" in f or "prototype" in f for f in c3):
        out.append("C3: keep THE LOCKED TEXT of the prompt exactly (F's prototype and vp_harness_call); set the "
                   "arguments the call passes and place the input in vp_harness_setup")
    if any("vp_pair_bound" in f for f in c3):
        out.append("C3: keep the draft's vp_pair_bound definition exactly as THE LOCKED TEXT shows it; a no-op in its "
                   "place drops the bound beside the pointer and its length")
    return out


def invented(res):
    """No invented value: an addition the PoC run gives no value for must be symbolic."""
    out = []
    for a in res.get("additions") or []:
        if a.get("symbolic"):
            continue
        where = (f"region {a['region']} offset {a['off']}" if "region" in a else f"argument {a.get('arg')}")
        out.append(f"DOMAIN: {where} ({a.get('kind')}) has no PoC value and is set to a concrete value; keep it "
                   f"symbolic (a frontier pointer may point to a fresh object whose contents are symbolic)")
    return out


def bound_rules(agent_text, harness_path, state, target, n, work):
    """BOUND: for a harness that bounds a size, bounds.py's static check (B0, B1 on the literals of the slice
    and the impacted lines) and its native check (B1 traced, B2) on the PoC and the domain's extremes. The round
    explores at the plan's check value, which is the declared vp_bound_t. Returns (failures, t, record)."""
    names = bounded_sizes(agent_text)
    if not names:
        return [], None, None
    bs, bd = _b()
    if bs is None:
        return ["BOUND: the harness bounds " + ", ".join(names[:4]) + ", and the bound checks are not in "
                "this tree, so a bounded size cannot be checked yet"], None, None
    if declared_t(agent_text) is None:
        return ["BOUND: the harness bounds a size and declares no /* vp_bound_t: <t> */ to explore at"], None, None
    try:
        lits = state.bound_literals(bs, target, work)
        prefix = False
        try:
            import engine
            prefix = engine.input_layout(target, n, harness_path)[0] == engine.PREFIX
        except Exception:
            prefix = False
        r = bs.static_check(agent_text, target, n, lits, input_prefix=prefix)
        fails = list(r.get("items") or [])
        plan = r.get("plan")
        if not fails and plan:
            nr = bs.native_check(target, harness_path, n, plan, bs.trace_inputs(target, n), os.path.join(work, "native"))
            fails += list(nr.get("items") or [])
            r = dict(r, native=nr)
    except Exception as e:                          # a checker fault is a failed check, never a pass
        return [f"BOUND: the bound checks could not run: {type(e).__name__}: {str(e)[:200]}"], None, None
    fails = [f if str(f).startswith("BOUND") else "BOUND: " + str(f) for f in fails]
    t = (r.get("plan") or {}).get("check")
    rec = {"plan": r.get("plan"), "sizes": names, "items": fails[:20]}
    return fails, (t if not fails else None), rec


def bound_after_klee(state, target, harness, n, work, kleeout):
    """bounds.py's native check again with the round's KLEE tests as inputs, after a run at a bound: BOUND items, or []."""
    bs, _bd = _b()
    plan = (state.bound or {}).get("plan")
    if bs is None or not plan:
        return []
    try:
        import contract as C, ktest, glob
        extra = []
        for k in sorted(glob.glob(os.path.join(kleeout, "*.ktest")))[:64]:
            try:
                extra.append(C._input_bytes(ktest.read(k), n))
            except (OSError, ValueError):
                continue
        nr = bs.native_check(target, harness, n, plan, bs.trace_inputs(target, n, extra), os.path.join(work, "bound_native"))
        return [f if str(f).startswith("BOUND") else "BOUND: " + str(f) for f in nr.get("items") or []]
    except Exception as e:
        return [f"BOUND: the bound checks could not run after KLEE: {type(e).__name__}: {str(e)[:200]}"]


def family(target, harness, n, max_time):
    """The family of contracts for an admitted bounded harness: (master, record) from bounds.derive_family, or
    None where this tree lacks bounds.py."""
    bs, bd = _b()
    if bs is None:
        return None
    with bd.at(None):
        return bs.derive_family(target, harness, n, max_time=max_time)


def replay_checked(draft_text, index, own=()):
    """The recorded callees C2 requires to stay replayed: the draft's, less those the module defines, shim.h's
    routines and closure.h's own-code stand-ins `own` (a replay drop lets the code at hand run)."""
    import harness_check as hc
    return [nm for nm in hc.replay_names(draft_text)
            if nm not in index.defined and not nm.startswith("shim_") and nm not in own]


def classify(res, draft_text, agent_text, closure_new, prev_locs=None, t=None):
    """The kinds of one edit, with their locations."""
    import harness_check as hc
    dom = res.get("domain") or {}
    out = []
    if dom.get("widened"):
        out.append({"kind": "widen", "at": dom.get("widened_at") or [], "n": dom["widened"]})
    if prev_locs is not None and dom.get("agent_at") is not None:
        gone = sorted(set(prev_locs) - set(dom["agent_at"]))
        if gone:
            out.append({"kind": "concretize", "at": gone[:64], "n": len(gone)})
    stubs = sorted(hc.defined_functions(agent_text) - hc.defined_functions(draft_text) - {"vp_harness_setup"})
    if stubs:
        out.append({"kind": "stub", "at": stubs})
    drops = sorted(set(hc.replay_names(draft_text)) - set(hc.replay_names(agent_text)))
    if drops:
        out.append({"kind": "replay drop", "at": drops})
    if bounded_sizes(agent_text):
        out.append({"kind": "bound", "at": bounded_sizes(agent_text), "t": t})
    sb = [r for r in (res.get("evidence") or {}).get("range") or [] if (r.get("input_bytes") or r.get("arguments")) and r.get("ok")]
    if sb:
        out.append({"kind": "state bound", "at": [f"{r['name']}: {r['assume']}" for r in sb]})
    if res.get("additions"):
        out.append({"kind": "addition", "at": [{k: v for k, v in a.items() if k != "value"}
                                                 for a in res["additions"]][:40]})
    if closure_new is not None:
        out.append({"kind": "closure"})
    return out


# ---------------------------------------------------------------- a draft over the prompt's limit
# The prompt shows a byte array whose initializer is longer than ELIDE_ARRAY characters by a named marker (A<k>),
# one line. It shows at most DRAFT_LIMIT characters of the draft: a longer draft also has each run of ELIDE_RUN or
# more lines that set pointer words or recorded results or declare recorded arrays shown by one marker (R<k>).
# The agent keeps the marker lines; restore puts the text back byte for byte before any check.
DRAFT_LIMIT = 60000
LAST_LIMIT = 30000
CLOSURE_LIMIT = 20000
DETAIL_LIMIT = 1500
ELIDE_ARRAY = 400
ELIDE_RUN = 8
_ARRAY = re.compile(r"^([ \t]*)((?:static[ \t]+)?(?:const[ \t]+)?(?:unsigned[ \t]+)?char[ \t]+([A-Za-z_]\w*)"
                    r"[ \t]*\[[^\]\n]*\][ \t]*=[ \t]*\{[^}]*\};)[ \t]*$", re.M)
_RELOC = re.compile(r"^[ \t]*(?:\*\(void \*\*\)\(\(char \*\)[\w\[\]]+ \+ \d+\) = [^;\n]+;"
                    r"|(?:else )?if \(t\[\d+\](?: && (?:t\[\d+\]|fin))?\) \{ [^\n]*memcpy\([^\n]*\); \}"
                    r"|t\[\d+\] = (?:t\[\d+\] \? )?\(unsigned char \*\)[^\n]*;"
                    r"|(?:static[ \t]+)?(?:const[ \t]+)?(?:unsigned[ \t]+)?char[ \t]+\w+[ \t]*\[[^\]\n]*\][ \t]*=[ \t]*\{[^}\n]*\};"
                    r"|/\* vp_elided A\d+\b[^\n]*\*/)[ \t]*$")
_MARK_LINE = re.compile(r"^[ \t]*/\* vp_elided ([ARS]\d+)\b[^\n]*?\*/[ \t]*$", re.M)
_MARK = re.compile(r"/\* vp_elided ([ARS]\d+)\b[^\n]*?\*/")
_S1_LINE = re.compile(r"^[ \t]*/\* vp_elided S1\b[^\n]*?\*/[ \t]*$", re.M)
# a line of a replay table: a recorded result (one case or a case range), the arm's end, or its default
_RECORDED_LINE = re.compile(r"^\s*(case\s+\d+(\s*\.\.\.\s*\d+)?\s*:.*|\}\s*break;|default\s*:.*)\s*$")
SHOWN = "S1.shown"      # beside kept["S1"]: the draft's shown lines, for shown_left_out (never a marker)


def shown_left_out(text, kept):
    """(the shown lines the agent left out before its S1 marker, the line they follow), or None. The agent's last
    line before the marker is found in the draft's shown part (uniquely); the shown lines after it are left out.
    Only recorded data counts (replay-table lines): a code line the agent removed stays removed."""
    if not kept or "S1" not in kept or SHOWN not in kept:
        return None
    m = _S1_LINE.search(text or "")
    if not m:
        return None
    last = next((l for l in reversed(text[:m.start()].split("\n")) if l.strip()), None)
    if last is None:
        return None
    shown = kept[SHOWN].split("\n")
    hits = [i for i, l in enumerate(shown) if l == last]
    if len(hits) != 1 or hits[0] >= len(shown) - 1:
        return None
    missing = shown[hits[0] + 1:]
    while missing and not missing[-1].strip():
        missing.pop()
    if not missing or not all(_RECORDED_LINE.match(l) for l in missing if l.strip()):
        return None
    return missing, last


def elide(text, runs=True):
    """(text with its recorded data shown by named markers, {marker: the text it stands for}, {marker: its line});
    without `runs`, the long arrays only."""
    kept, marks = {}, {}

    def arr(m):
        if len(m.group(2)) <= ELIDE_ARRAY:
            return m.group(0)
        k = f"A{len(kept) + 1}"
        kept[k] = m.group(0)
        marks[k] = f"{m.group(1)}/* vp_elided {k}: the recorded array {m.group(3)}, {m.group(2).count(',') + 1} bytes */"
        return marks[k]
    lines, out, i = _ARRAY.sub(arr, text).split("\n"), [], 0
    while i < len(lines):
        j = i
        while runs and j < len(lines) and _RELOC.match(lines[j]):
            j += 1
        if j - i >= ELIDE_RUN:
            k = f"R{len(kept) + 1}"
            kept[k] = "\n".join(lines[i:j])
            indent = lines[i][:len(lines[i]) - len(lines[i].lstrip(" \t"))]
            marks[k] = (f"{indent}/* vp_elided {k}: {j - i} lines that set pointer words and recorded results as the "
                        f"analysis wrote them */")
            out.append(marks[k])
            i = j
        else:
            out.append(lines[i])
            i += 1
    return "\n".join(out), kept, marks


def restore(text, kept):
    """`text` with each marker of `kept` replaced by the text it stands for; a marker on a line of its own gives the
    draft's text byte for byte."""
    if not kept:
        return text
    left = shown_left_out(text, kept)
    if left:
        kept = dict(kept)
        kept["S1"] = "\n".join(left[0] + [kept["S1"]])    # the left-out recorded lines go back before the tail
    for _ in range(4):                                   # the rest may hold runs, a run arrays
        new = _MARK_LINE.sub(lambda m: kept.get(m.group(1), m.group(0)), text)
        new = _MARK.sub(lambda m: kept[m.group(1)].strip() if m.group(1) in kept else m.group(0), new)
        if new == text:
            break
        text = new
    return text


def draft_view(draft):
    """(what the prompt shows of the draft, {marker: text}, {marker: line}, a note): where it fits DRAFT_LIMIT, the
    draft with its long arrays elided; else with its recorded data elided, and where that still does not fit, its
    lines up to DRAFT_LIMIT and one marker (S1) for the rest; the note says what was done."""
    if len(draft) <= DRAFT_LIMIT:
        view, kept, marks = elide(draft, runs=False)
        note = (f"\nEach line /* vp_elided A<k> ... */ of the draft stands for a recorded byte array of more than "
                f"{ELIDE_ARRAY} characters. Keep each such line where it is in your harness, and in a harness you pass "
                f"to the tools; the tool puts the text back, byte for byte, before any check or build. Remove one only "
                f"to remove that data.") if kept else ""
        return view, kept, marks, note
    view, kept, marks = elide(draft)
    note = (f"\nThe draft is {len(draft)} characters, more than the {DRAFT_LIMIT} this prompt shows, so its recorded data "
            f"is elided: each line /* vp_elided A<k> ... */ or /* vp_elided R<k> ... */ stands for a recorded byte array "
            f"or a run of lines that set pointer words and recorded results. Keep each such line where it is in your "
            f"harness, and in a harness you pass to the tools; the tool puts the text back, byte for byte, before any "
            f"check or build. Remove one only to remove that data.")
    if len(view) > DRAFT_LIMIT:
        lines, size, n = view.split("\n"), 0, 0
        while n < len(lines) and size + len(lines[n]) + 1 <= DRAFT_LIMIT - 200:
            size += len(lines[n]) + 1
            n += 1
        kept["S1"] = "\n".join(lines[n:])
        kept[SHOWN] = "\n".join(lines[:n])
        marks["S1"] = f"/* vp_elided S1: the rest of the draft, {len(lines) - n} lines, not shown here */"
        note += (f" After the elision the draft is still {len(view)} characters, so only its first {n} lines are "
                 f"shown; the line /* vp_elided S1 ... */ at the end stands for the rest, which is not shown here. Keep "
                 f"it as the last line of your harness unless you write the rest yourself. Every shown line you do not "
                 f"change must appear in your harness: the tool puts back only the marked text, so a shown line left "
                 f"out is a line removed (a recorded result left out of a replay table ends F early).")
        view = "\n".join(lines[:n] + [marks["S1"]])
    return view, kept, marks, note


def last_view(prev, kept, marks):
    """The agent's last harness as the prompt shows it: the draft's recorded data it still holds unchanged shown by
    the draft's markers, and cut, said so, where that does not fit LAST_LIMIT."""
    full = {k: restore(v, kept) for k, v in kept.items() if k in marks}
    for k in sorted(full, key=lambda k: -len(full[k])):
        if full[k] in prev:
            prev = prev.replace(full[k], marks[k])
    if len(prev) > LAST_LIMIT:
        prev = prev[:LAST_LIMIT] + f"\n/* ... the rest, {len(prev) - LAST_LIMIT} characters, is not shown here */"
    return prev


def cut(text, limit, what):
    """`text` up to `limit` characters, saying so where it is cut."""
    return text if len(text) <= limit else text[:limit] + f"\n... ({what} cut here: {len(text) - limit} more characters)"


# ---------------------------------------------------------------- the prompt
LOOP_PROMPT = """You are writing the environment model E of a contract for a buffer overflow, so that a symbolic execution
engine (KLEE) can judge candidate patches of the vulnerability. The contract is (F, M, D, E): F the function under test,
M the assertion that every access stays inside the target object, D the input domain, E the model of everything else
F's run reads. The tool's analysis fixed F, M, the target object and the input locations of the vulnerable access, and
wrote a draft harness from the crashing (PoC) run. You write E by editing the harness. You are not fixing the bug.

THE FACTS (the PoC run, the slice of the access, every patch and its impacted lines)
{facts}

THE FUNCTION UNDER TEST: {sig}
```c
{source}
```

THE CLOSURE (closure.h, which the module includes)
```c
{closure}
```

THE DRAFT HARNESS (the analysis's; every edit is checked against it){draft_note}
```c
{draft}
```

THE LOCKED TEXT (keep it exactly as it is here; an edit that changes it is refused before KLEE runs)
```c
{locked}
```
Edit the draft; do not write a new harness. vp_harness_call passes the vp_aI globals to {fn}: set what they point to
and their values in vp_harness_setup, and place the input there, never in vp_harness_call.
{last}
THE LAST ROUND'S RESULTS
{feedback}

THE RULES
  E, per object and per effect:
  - a location the PoC run fixed and that does not depend on the input keeps its PoC value (a carved byte, a recorded
    call result);
  - a location whose value depends on the input is symbolic;
  - a location with no PoC value (a frontier word the capture cut, an object the carve lacks, an output of a call the
    PoC run never made) is symbolic; a frontier pointer may point to a fresh object whose contents are symbolic. Never
    invent a concrete value.
  - an object read on the slice or the impacted lines that is too large for the solver may get a bound: write its
    runtime size as vp_bounded("<name>", <real size>), and declare the value this round explores at as
    /* vp_bound_t: <t> */. Only sizes the program computes at runtime get a bound; each bound stays above every
    constant the slice or the impacted lines compare with that size; no size computation may wrap around.
  Edits: widen (make a location symbolic), concretize (a location you made symbolic back to its PoC value, never another value; an input location of the draft stays symbolic, and the values the program never gives it are excluded by a klee_assume with its VP_RANGE_PLAN line, Evidence below; the block that copies vp_in bytes into a vp_aK is locked text, and arithmetic on vp_v inside it is a narrowing the check refuses), stub
  (a call the PoC run never made, or past the recording; plan first: put one /* VP_STUB_PLAN ... */ comment in the
  harness with a line per stubbed callee, `name: influences=<vulnerability|functionality|none>; preserves=<symbolic|
  real|alloc|bypass|summary>; constraint=<none|definition|type|recorded|source>; writes=<what it fills that {fn} reads later>;
  how=<one line>`. A callee whose results reach the path to the reported access, the target object, a branch, a
  changed region or an observable keeps that influence: a symbolic return and symbolic values in what it fills (a
  symbolic object where it pushes or stores one), constrained only by what the callee can produce (its definition's
  returns, its type, its recorded results), never a guessed or forced value. A callee that influences nothing is
  bypassed with its recorded value or a simple default. Real code (the program's own definition, unchanged) and an
  allocator returning a fresh object of the requested size are always accepted. C2 checks the plan against the
  forward influence of each call and refuses a fixed or forced value on an influencing callee. A replayed callee
  whose call reads the domain and whose result decides reaching the reported access is summarized, not replayed:
  its own code, or a summary stub with constraint=definition citing its lines, as the CALL SUMMARY block asks, or
  before it asks: a summary offered unprompted is admitted on the same terms, the callee out of vp_rr_names; on the
  PoC's path it makes nothing symbolic and asserts nothing, since the PoC check runs concretely), bound (above), replay drop (remove a callee the module defines from vp_rr_names so its own code runs;
  the only way to reach slice or impacted lines inside a replayed callee).
  Evidence: a bound you put on a symbolic value cites the program's code, as a reader would check it. A bound on a replayed or stubbed call's result (a length the callee writes back, at most what {fn} passed it): read the callee's code (read_source) and state constraint=source <file:line>, ...; bound=<output> <relation> in its VP_STUB_PLAN entry. The values one of {fn}'s parameters takes: list its callers (callers), and state /* VP_RANGE_PLAN\n * <name> (argument K): values={{...}} or [lo, hi]; callers=<file:line>, ... */ citing every call site, with a klee_assume over vp_aK alone. The block may share the harness's header comment with the VP_STUB_PLAN section; its heading starts it and the next heading or the comment's end closes it. Every integer parameter of {fn} your harness leaves symbolic has such a line, unless the draft's vp_pair_bound names it: follow what each call site passes back to where it is set, through a caller that passes its own parameter on to that caller's callers. A value the code sets from a few literals, or one a switch or if selects before the call, is values={{...}}. Only where a caller takes it from the program's input with nothing bounding it on the way is the line <name> (argument K): values=any; source=<file:line>, ..., citing the lines that set it (the call that passes it does not show where it comes from), with no klee_assume. Where a caller computes one argument from another before the call (a buffer size from a precision), the two are not independent: state the relation that code establishes, one that holds at every call site, as the line <nameA>, <nameB> (arguments I, J): assume=<expression over vp_aI, vp_aJ and constants>; source=<file:line>, ..., citing the computing line and a line in the function around every call site (the relation is true of what each passes), each name on a cited line, and write klee_assume(<the same expression>). A bound on an input location of the state at {fn}'s entry is admitted only where the feedback lists a violation of M that is not at the reported access and the program never enters {fn} in the state its witness input gives: add the line <field> (input bytes K-L): assume=<expression over vp_in[K]..vp_in[L] and constants>; source=<file:line>, ... to the VP_RANGE_PLAN block, citing the program's code that establishes the bound, each cited line naming <field>, and write klee_assume(<the same expression>) after the input is placed. A relation the program's code establishes between two input locations before it enters {fn} (the order of two offsets, a size computed from another value) needs no such violation: add the line <fieldA>, <fieldB> (input bytes K-L, P-Q): assume=<expression over those bytes and constants>; source=<file:line>, ... to the VP_RANGE_PLAN block, citing the code that establishes it, each field named on a cited line, and write klee_assume(<the same expression>) after the input is placed. State each such relation: a state the program never builds is not in the domain. The checks verify each citation; a replayed result is never computed from the input's bytes.\n  Constraints are the vulnerable version's: the input domain is fixed by the vulnerable program, so every constraint you add (a klee_assume, a bounded stub output, a range) must be supported by the vulnerable version: its code (read_source, callee_effects), the PoC run's recorded results (recorded_calls), or what the vulnerable program does (run_callee, run_program). A patch may suggest a constraint; it never justifies one. A klee_assume is admitted only in these forms: inside the stub that produces the value, with its VP_STUB_PLAN entry constraint=<definition|recorded|observed|source> stating the values or bound; a VP_RANGE_PLAN over one of {fn}'s parameters or, after a violation away from the reported access, over an input location; a VP_RANGE_PLAN relation between two input locations or two of {fn}'s parameters; a replayed result's bound citing the callee's code. Anywhere else it is refused. No value is left unconstrained by choice: what the PoC run fixed keeps its PoC value, and a symbolic value carries the constraint its evidence gives. check_harness applies exactly these rules, so use it to validate before you submit.\n  Checked before KLEE runs (a failure comes back to you as HARNESS_CHECK_FAILED):
  C1 at {fn}'s entry every captured byte keeps its carved value on the PoC input (an object {fn} receives as a struct
  closure.h defines and only its stand-ins read is theirs: set its fields as the library left them in the PoC run,
  and {fn} must then make every recorded call of that run; a field the input places takes the PoC input's
  value, so give it in vp_poc); C2 every call that stays replayed
  returns what the PoC run's call returned; C3 {fn}'s prototype, vp_harness_call, the line
  `vp_obj = (unsigned char *)vp_sink_object();` and the runtime's names are locked; DOMAIN no new klee_assume but one
  whose citation holds (Evidence, below), every input location of the draft still follows the input, no invented value; NO-TOUCH no definition, stand-in, macro or
  replay of a function that holds a slice or impacted line, no #define of an identifier on such a line; BOUND as above.
  The contract is admitted when (V) KLEE finds a violation of M at the reported access, (VAL) every violating input it
  finds crashes natively under ASan through your harness at the reported line, and (C4) the PoC input reproduces the
  report natively at the real size. (COV) every slice line and every impacted line in {fn}'s call tree reached is the
  goal: the rounds go on while lines are missing, and at the last round the missing lines are labelled partial.
  Also checked: no path may die on a null pointer off the target object (ENVIRONMENT_INCOMPLETE: model the call that
  fills that location); no path may call a replayed callee past its recording (CALL_PAST_RECORDING: summarize it or run
  its own code, as the CALL SUMMARY block asks); and an edit may not cover fewer of {fn}'s file's lines than the best earlier round
  (COVERAGE_REDUCED) unless the lost lines are off the slice, the patches' lines and the PoC's path and the harness
  states why as /* VP_COVERAGE_REDUCED: <why> */. Do not cut exploration short to meet a check.
  A violation of M at another access to the target object (VIOLATION_AT_OTHER_ACCESS) is settled from the program's
  code: bound the input location if the program never enters {fn} in that state (Evidence), or keep the violation
  and state why the state is reachable as /* VP_OTHER_ACCESS: <file:line> <why> */. It is asked once: left
  unsettled, the violation stays in V (M bounds the object at every dereference) and the contract records the site.
  {klee}
{questions}
{earlier}
Reply with the whole edited harness in one ```c fenced block whose first line is `/* harness.c */`, and closure.h in a
second block whose first line is `/* closure.h */` only if you change it. If you place the input elsewhere than the
draft, or the input places a field of closure.h's stand-in state, declare the input that reproduces the PoC state as
/* vp_poc: <hex> */."""


def _questions_block():
    """What the contract must answer, and the check that answers each (questions.py). Built here so the prompt
    says what the round is for, not only what the checker will refuse."""
    try:
        import questions
        return questions.prompt_block()
    except Exception:
        return ""


def prompt(target, state, draft, prev, prev_outcome, closure_text, signal, detail, hist):
    """The agent's prompt for one loop round (built here so a test reads the real one)."""
    import synthesize as S
    view, kept, marks, note = draft_view(draft)
    state.elided = kept                              # agent_edit restores the reply's markers from it
    last = ""
    if prev:
        r = next((r for r in reversed(state.rounds) if r.get("agent")), None)
        outcome = prev_outcome or (f"round {r['round']}: {r.get('signal') or 'admitted'}" if r else "not run")
        last = ("\nYOUR LAST HARNESS (" + outcome + ")\n```c\n" + last_view(prev, kept, marks) + "\n```\n")
    fb = state.feedback_text()
    if signal:
        fb = (f"  the last round ended on {signal}: {(S.SIGNALS.get(signal) or '')}\n  detail: "
              f"{cut(detail or '', DETAIL_LIMIT, 'the detail')}\n" + fb)
    import harness_check as _hc
    fb += _hc.summary_block(getattr(state, "summary_requests", None))       # a callee to summarize
    earlier = ""
    if hist:
        earlier = "\nEARLIER ROUNDS\n" + "".join(f"  {h}\n" for h in hist[-8:])
    klee = (f"You may run KLEE on a harness yourself with the klee tool: at most {agent_klee_time()} s a call and "
            f"{__import__('synthesize').tool_budget()} s for all your tool calls this round; it prints the "
            f"report you get between rounds. Reason inside the round: use the static facts (slice, call-site "
            f"influence, callee_effects, recorded_calls), the symbolic run (klee), concrete runs of the harness "
            f"(run_harness, run_callee) and of the real program (run_program: the PoC file, and the program on an "
            f"input you write) as you need, and call check_harness on your draft before you submit; it runs the loop's "
            f"own checks and returns its feedback. You have 3 rounds, so submit a harness that passes check_harness.")
    facts = state.facts_md or ""
    # synthesis is patch-blind: the facts' patches section, which holds every candidate's
    # diff, is left out
    import synthesize as _sy
    if not _sy.synth_patches_on():
        import domain_gate as _dg
        facts = _dg.strip_patches(facts)
    return LOOP_PROMPT.format(locked=locked_text(draft, target.function),
        facts=facts[:FACTS_BUDGET] + ("\n... (cut)" if len(facts) > FACTS_BUDGET else ""),
        sig=f"{target.ret} {target.function}({target.decl_params})", source=S.source_text(target),
        closure=cut(closure_text or "", CLOSURE_LIMIT, "closure.h"), draft=view, draft_note=note, last=last,
        feedback=cut(fb, FEEDBACK_BUDGET, "the feedback"), fn=target.function, klee=klee, earlier=earlier,
        questions=_questions_block())


# ---------------------------------------------------------------- the loop's state over one task
class LoopState:
    """One task's loop: the facts, the scope, every round's record, the best round that met V, VAL and C4."""

    def __init__(self, target, n, root):
        self.target, self.n, self.root = target, n, root
        self.dir = os.path.join(root, "loop")
        self.index = self.facts = self.facts_md = self.scope = None
        self.facts_source = self.feedback_source = None
        self.held_fns, self.held_ids = set(), set()
        self.rounds, self.held, self.t, self.prev_locs = [], None, None, None
        self.last_text, self.last_criteria, self.undecided = "", None, None
        self.advice = []                                  # the last check's advice (harness_check)
        self.elided = {}                                  # the markers of the draft the last prompt showed
        self.edits, self.start_error, self.bound = {}, None, None
        self.literals, self.census_done, self.census_error = None, False, None
        self.locs, self.regions = {}, {}           # each checked round's symbolic locations; the carve's regions
        self.summary_requests = []                 # the callees the last check asked a summary for
        self.named_calls, self.carve = {}, None    # callees the run called past their recording; the carve

    def start(self, carve=None, carve_text=""):
        n = self.n or 2
        self.carve = carve
        if carve is not None:
            self.regions = {int(r): int(carve.regions[r].get("size") or 0) for r in carve.regions}
        self.index = module_index(self.target, n, os.path.join(self.dir, "module"))
        self.facts, self.facts_md, self.facts_source = task_facts(self.target, n, self.root, self.index, carve,
                                                                  carve_text)
        self.scope = scope(self.facts, self.index)
        self.held_fns = held_functions(self.facts, self.index)
        self.held_ids = held_identifiers(self.facts, _read(self.target.path(self.target.vulnerable)),
                                         self.index.f_file)
        _write(os.path.join(self.dir, "scope.json"), json.dumps(
            {"scope": self.scope, "held_functions": sorted(self.held_fns), "facts": self.facts_source}, indent=1))

    def bound_literals(self, bs, target, work):
        """bounds.py's literal table of the slice and the impacted lines (B1s), once per task."""
        if self.literals is None:
            sl = (self.facts or {}).get("slice") or {}
            imp = {p["name"]: p.get("impacted_lines") or [] for p in (self.facts or {}).get("patches") or []}
            self.literals = bs.literal_table(target, os.path.join(self.dir, "bound_literals"), _candidates(target),
                                             slice_lines=sl.get("lines"), impacted=imp)
        return self.literals

    def census(self, harness):
        """The facts again once the draft exists: build_facts reads the PoC and the leaves the draft set, and its
        census (the ON map) runs the harness. Once per task; a failure keeps the facts the loop started with."""
        if self.census_done or self.facts_source != "facts.py":
            return
        self.census_done = True
        try:
            import facts as f1
            d = f1.build_facts(self.target, self.root, harness=harness, n=self.n or None)
        except Exception as e:
            self.census_error = f"{type(e).__name__}: {str(e)[:300]}"
            return
        self.facts = d
        self.facts_md = _read(os.path.join(self.root, "facts", "facts.md")) or self.facts_md
        self.scope = scope(self.facts, self.index)
        self.held_fns = held_functions(self.facts, self.index)
        self.held_ids = held_identifiers(self.facts, _read(self.target.path(self.target.vulnerable)), self.index.f_file)

    def feedback_text(self):
        out = self.last_text or "  (no KLEE run yet)"
        if self.last_criteria is not None:
            out += "\nCRITERIA: " + criteria_line(self.last_criteria)
            if self.last_criteria.get("val_text"):
                out += "\nVAL: " + self.last_criteria["val_text"]
        return "".join(a + "\n" for a in self.advice) + out

    def after_round(self, rnd, target, harness, n, work, c, kfacts, paths, err, signal, detail, agent_round,
                    snapshot, notes=None):
        """The round's feedback and criteria. Returns (signal, detail): None only when V, VAL, C4 and COV hold.
        A round meeting V, VAL and C4 is kept (snapshot()) when it covers at least as much as the best so far."""
        rec = {"round": rnd + 1, "agent": bool(agent_round), "t": self.t, "derived": True}
        kleeout = os.path.join(work, "spec", "kleeout")
        self.census(harness)
        fb = None                                   # no feedback unless KLEE ran: a failed build has none
        if err is not None:
            self.last_text = "BUILD FAILED\n" + str(err)[:3000]
        elif kfacts and kfacts.get("queries") is not None and os.path.isdir(kleeout):
            def replay_t():                 # the violations are located on a replay at the round's t, or, with
                import contract as C        # no t, at the real size (at_t(None) is a nullcontext)
                if self.t is None:          # the round's own replay at the real size, where it was built
                    have = next((q for q in (os.path.join(work, "poc", "replay"),
                                             os.path.join(work, "replay", "replay")) if os.path.exists(q)), None)
                    if have:
                        return have
                with at_t(self.t):
                    return C._build_replay_sink(target, harness, n, os.path.join(work, "loop_replay_t"))[0]
            try:
                # replay_t gives a round with no t a replay too, so klee_feedback.locate places the
                # violations M found inside the redzone.
                fb, text = round_feedback(kleeout, os.path.join(work, "spec", "linked.bc"), self.facts, kfacts,
                                          paths, self.index.f_file, replay=replay_t)
            except Exception as e:                  # the feedback's own fault is reported, the round stands
                fb, text = {"violations": [], "coverage": {}}, f"the feedback could not be read: {str(e)[:300]}"
            self.feedback_source = "stand-in" if fb.get("standin") else "klee_feedback.py"
            self.last_text = text
            _write(os.path.join(work, "loop_feedback.json"), json.dumps(fb, indent=1, default=str))
            _write(os.path.join(work, "loop_feedback.txt"), text)
            rec["feedback"] = os.path.relpath(os.path.join(work, "loop_feedback.json"), self.root)
        else:
            fb = None
            self.last_text = "no KLEE run this round: " + (detail or signal or "")[:600]
        self.last_criteria = None
        enum_val = enumerated_val(target, fb)    # derive enumerated the domain: its feedback carries the marker
        if enum_val is not None:
            rec["enumerated"] = fb.get("enumeration")
        if signal is None and fb is not None and self.t is not None:
            # bounds.py's native check again with the round's KLEE tests (B1 traced, B2, B3, B4)
            items = bound_after_klee(self, target, harness, n, work, kleeout)
            if items:
                signal, detail = "HARNESS_CHECK_FAILED", "; ".join(items[:8])
        if signal is not None or fb is None:
            rec.update(signal=signal, detail=(detail or "")[:300], c4=False)
            self.rounds.append(rec)
            return signal, detail
        # diagnose admitted the round: C4 holds (the PoC reproduces natively at the real size, ASan agrees, M fails)
        # every violating input, those at another access included: each must crash at the reported line (the feedback's
        # list stops at 20, so the run's own violating paths are taken too)
        stems = sorted({v["ktest"] for v in fb.get("violations") or [] if v.get("ktest")}
                       | {p.ktest for p in paths or [] if getattr(p, "viol_v", False) and getattr(p, "ktest", None)})
        import blind, engine
        engine.HARNESS_PREEXEC = blind.runtime_confiner(target)
        klee_at, klee_ptr = klee_sides(fb)
        try:
            if enum_val is not None:
                val = enum_val                   # the enumeration ran every violating input natively
            else:
                with at_t(self.t):
                    val = replay_violations(target, harness, n, work, kleeout, stems, klee_at, klee_ptr=klee_ptr)
        except Exception as e:
            val = {"replayed": 0, "confirmed": 0, "inputs": [], "error": str(e)[:300], "want": _want(target)}
        finally:
            engine.HARNESS_PREEXEC = None
        _write(os.path.join(work, "loop_val.json"), json.dumps(val, indent=1, default=str))
        # F's file's covered lines this round; the first run's are the PoC path's superset (the draft keeps the PoC)
        now_cov = istats_lines(kleeout, self.index.f_file)[0] if os.path.isdir(kleeout) else set()
        if getattr(self, "draft_cov", None) is None and now_cov:
            self.draft_cov = set(now_cov)
        ref = (self.held or {}).get("criteria") or {}
        reduced = coverage_reduction(ref.get("cov_lines"), now_cov, self.scope, getattr(self, "draft_cov", None),
                                     _read(harness), (self.held or {}).get("round")) if agent_round else None
        env_text = ""
        if (kfacts or {}).get("env_null"):
            try:
                import envfault
                env_text = envfault.describe(target, kfacts["env_null"], kleeout)
            except Exception as e:
                env_text = f"{len(kfacts['env_null'])} path(s) fault through a null pointer off the target object ({e})"
            self.last_text = (self.last_text or "") + "\n" + env_text
        # The paths of the specification run that called a replayed callee past its recording, by callee
        past = past_recording(kleeout, _read(harness)) if os.path.isdir(kleeout) else {}
        if (notes or {}).get("past_recording") and not past.get("paths"):
            past = {"paths": int(notes["past_recording"]), "total": len(paths or []), "violating": 0, "callees": {},
                    "unnamed": int(notes["past_recording"])}
        _san = ((c or {}).get("bound_validation") or {}).get("sanitizer") or {}
        _poc_at = bool(_san.get("reproduced") and _san.get("assertion_failed") and _san.get("line_matches"))
        cr = criteria(fb, self.scope, val, kfacts, env_text, reduced, poc_at_access=_poc_at,
                      harness_text=_read(harness), past=past)
        cr["cov_lines"] = sorted(now_cov)
        if signal_of(cr, self.other_asked())[0] is None:
            # Recorded where every blocking criterion already holds: both outcomes of every condition a
            # patch inserts or alters, on a run of each candidate through this harness. It is evidence
            # about each candidate, not a condition on C_vul, so it does not send the loop round again
            # and is read off the record by that candidate's own phase.
            try:
                import blind, engine
                engine.HARNESS_PREEXEC = blind.runtime_confiner(target)
                with at_t(self.t):
                    cr["branch"] = candidate_branches(target, harness, n, work)
            except Exception as e:
                cr["branch"] = {"*": {"error": str(e)[:300]}}
            finally:
                import engine
                engine.HARNESS_PREEXEC = None
            cr["BR"] = not any(x.get("missing") for x in cr["branch"].values())
            if cr["branch"]:
                self.last_text = (self.last_text or "") + "\nBRANCH OUTCOMES: " + "; ".join(
                    f"{c}: " + (x["error"] if x.get("error") else
                                " ".join(f"{m['line']}{'' if m['true'] else ' no-true'}{'' if m['false'] else ' no-false'}"
                                         for m in x.get("conditions") or []) or "no condition")
                    for c, x in sorted(cr["branch"].items()))
        cr["val_text"] = val_text(val) or val.get("error", "")
        self.last_criteria = cr
        sig, det = signal_of(cr, self.other_asked())
        if sig == SIG_REC:
            # the request goes to the next prompt and the callee to the no-way-back rule (synthesize hands both on)
            try:
                reqs = past_requests(target, self.carve, target.function, past, _read(harness),
                                     _read(os.path.join(os.path.dirname(harness), "closure.h")))
            except Exception as e:                  # the request's own fault never hides the signal
                reqs = [{"callee": nm, "entry": "", "text": f"CALL SUMMARY ({nm}): summarize it ({str(e)[:120]})"}
                        for nm in (past.get("callees") or {})]
            self.summary_requests = reqs
            for r in reqs:
                self.named_calls.setdefault(r["callee"], {"round": rnd + 1, "by": SIG_REC})
        rec.update(signal=sig, detail=det[:300], c4=True, criteria=criteria_line(cr), past=past,
                   other=[o["site"] for o in cr.get("other") or []])
        self.rounds.append(rec)
        # the best round (held_rank)
        better = self.held is None or held_rank(cr) <= held_rank(self.held["criteria"])
        if admissible(cr) and better:
            self.held = dict(snapshot(), criteria=cr, round=rnd + 1, t=self.t)
            self.save_held()
        return sig, det

    def other_asked(self):
        """The other accesses an earlier round listed (and so put to the agent): asked once."""
        return {s for r in self.rounds for s in r.get("other") or []}

    def other_seen(self):
        """Whether a round of this task listed a violation of M away from the reported access: only then is a
        bound on an input location admitted (evidence.check_state_plan)."""
        return (any(r.get("other") for r in self.rounds)
                or bool(((self.held or {}).get("criteria") or {}).get("other")))

    def save_held(self):
        """The best round so far on disk, so a run resumed after a lost agent still has it."""
        h = dict(self.held, poc=(self.held.get("poc") or b"").hex())
        _write(os.path.join(self.dir, "held.json"), json.dumps(h, indent=1, default=str))

    def load_held(self):
        try:
            with open(os.path.join(self.dir, "held.json")) as fh:
                h = json.load(fh)
        except (OSError, ValueError):
            return
        h["poc"] = bytes.fromhex(h.get("poc") or "") or None
        self.held = h

    def history_lines(self):
        out = []
        for r in self.rounds:
            ed = self.edits.get(r["round"]) or []
            out.append(f"round {r['round']}{' (agent)' if r['agent'] else ' (draft)'}: "
                       + (f"edits {', '.join(e['kind'] for e in ed)}; " if ed else "")
                       + f"{r.get('signal') or 'admitted'}"
                       + (f" -- {r.get('detail')[:160]}" if r.get("detail") else "")
                       + (f"; {r['criteria']}" if r.get("criteria") else "")
                       + (f"; t {r['t']}" if r.get("t") is not None else ""))
        return out

    def cause(self, last_signal=None, stopped=None):
        """Why no round met V, VAL and C4: the furthest derived round's first failed criterion (a refused edit
        was never derived, so it says nothing about C4)."""
        best = None
        for r in self.rounds:
            if r.get("c4"):
                best = r
        if best is None:
            last = next((r for r in reversed(self.rounds) if r.get("derived") and r.get("signal")), None) \
                or next((r for r in reversed(self.rounds) if r.get("signal")), None)
            sig, det = (last or {}).get("signal"), (last or {}).get("detail")
            crit = "C4" if sig in C4_SIGNALS else "V" if sig in V_SIGNALS else "derive"
        else:
            crit = "V" if best["signal"] == SIG_SITE else "VAL"
            sig, det = best["signal"], best.get("detail")
        return {"criterion": stopped or crit, "signal": sig or last_signal, "detail": (det or "")[:400],
                "round": (best or {}).get("round"), "last_signal": last_signal}

    def record(self, admitted=None):
        """The loop's record for the contract (contract["loop"]) or for synthesis.json."""
        cr = (self.held or {}).get("criteria") if admitted is None else admitted
        out = {"facts": self.facts_source, "feedback": self.feedback_source,
               "scope": {"tree": (self.scope or {}).get("tree"),
                         "out_of_scope": {"slice": (self.scope or {}).get("slice", {}).get("out"),
                                          **{p: x.get("out") for p, x in ((self.scope or {}).get("impacted") or {}).items()}},
                         "no_code": {"slice": (self.scope or {}).get("slice", {}).get("no_code"),
                                     **{p: x.get("no_code") for p, x in ((self.scope or {}).get("impacted") or {}).items()}}},
               "rounds": self.rounds, "edits": {str(k): v for k, v in self.edits.items()}}
        # what the contract answers, with the check that settled each and how
        try:
            import questions
            out["questions"] = questions.answers(
                symbolic_1=(cr.get("V") if cr else None),
                symbolic_2=(cr.get("label") if cr else None),
                faithful_5=(cr.get("val") if cr else None))
            out["questions_summary"] = questions.summary(out["questions"])
        except Exception:
            pass
        if cr is not None:
            miss = cr.get("missing") or {}
            out.update(label=cr["label"], criteria={"V": cr["V"], "VAL": cr["val"], "COV": cr["COV"]},
                       coverage={"slice_missing": miss.get("slice") or [],
                                 "impacted_missing": {k: v for k, v in miss.items() if k != "slice"},
                                 # conditions a patch inserts or alters taken one way only: partly exercised
                                 "branch_partial": {c: x.get("missing") for c, x in (cr.get("branch") or {}).items()
                                                    if x.get("missing")},
                                 "env_null": cr.get("env", 0)},
                       t_explore=(self.held or {}).get("t"))
            if cr.get("other"):
                # The other accesses to the target object whose violations the contract counts in V
                out["other_access"] = [{k: o.get(k) for k in ("site", "function", "paths", "inputs", "why")}
                                       for o in cr["other"]]
        if self.undecided:
            out["undecided"] = self.undecided
        return out


def other_access_line(rec):
    """One line for the contract's record of violations at other accesses to the target object, or None."""
    oth = (rec or {}).get("other_access") or []
    if not oth:
        return None
    return ("V includes violations of M at other accesses to the target object: " + "; ".join(
        f"{o.get('site')}" + (f" in {o['function']}" if o.get("function") else "") + f" ({o.get('paths')} path(s)"
        + (", stated reachable" if o.get("why") else ", not settled by the agent") + ")" for o in oth))


def _ranges(offs):
    """[[start, end)] of a set of offsets."""
    out = []
    for o in sorted(offs):
        if out and out[-1][1] == o:
            out[-1][1] = o + 1
        else:
            out.append([o, o + 1])
    return out


def kept_at_poc(regions, symbolic, facts):
    """E's carved bytes kept at their PoC values, per region, and those of them a slice line or an impacted line
    reads (I1's census: objects[].on with its byte ranges; a region it calls unknown counts as ON whole). C1 holds
    every captured byte to its carved value on the PoC input; the symbolic ones are the admitted harness's."""
    sym = {}
    for s in symbolic or []:
        m = re.match(r"\((\d+), (\d+)\)$", str(s))
        if m:
            sym.setdefault(int(m.group(1)), set()).add(int(m.group(2)))
    on = {o.get("region"): o.get("on") for o in (facts or {}).get("objects") or []}
    out = []
    for r, n in sorted(regions.items()):
        s = {o for o in sym.get(r, ()) if o < n}
        o = on.get(r)
        e = {"region": r, "bytes": n, "symbolic": len(s), "kept_at_poc_values": n - len(s)}
        if isinstance(o, dict):
            rng = set()
            for rs in (o.get("ranges") or {}).values():
                for a, b in rs or []:
                    rng |= set(range(max(0, int(a)), min(n, int(b))))
            if not rng and (o.get("slice") or any((o.get("patches") or {}).values())):
                rng = set(range(n))                  # ON with no ranges: an access chain resolves to the region
            e["on"] = {"slice": o.get("slice"), "patches": o.get("patches")}
            e["kept_on"] = _ranges(rng - s)
        elif o is False:
            e["on"], e["kept_on"] = False, []
        else:
            e["on"], e["kept_on"] = "unknown, counted ON", _ranges(set(range(n)) - s)
        out.append(e)
    return out


def provenance_suffix(loop_rec, cand):
    """The loop's part of run.py's PROVENANCE line for one candidate: the label, and partial with the missing
    lines where the slice or this candidate's impacted lines were not all reached (COVERAGE_INCOMPLETE)."""
    if not loop_rec or "label" not in loop_rec:
        return ""
    cov = loop_rec.get("coverage") or {}
    sl, im = cov.get("slice_missing") or [], (cov.get("impacted_missing") or {}).get(cand) or []
    br = (cov.get("branch_partial") or {}).get(cand) or []
    brs = (f" partly exercised ({SIG_BR}: " + " ".join(f"{m['line']}:{'no-true' if not m['true'] else 'no-false'}"
                                                      for m in br) + ")") if br else ""
    if not sl and not im:
        return f" loop={loop_rec['label']} coverage=full" + brs
    return (f" loop={loop_rec['label']} coverage=partial ({SIG_COV}:"
            + (f" impacted {' '.join(map(str, im))}" if im else "") + (f" slice {' '.join(map(str, sl))}" if sl else "")
            + ")" + brs)


if __name__ == "__main__":
    # the runner's gate before a task's agent derivation: the agent the environment selects can be called
    # (agent.claude_cli.agent_ready, the check synthesize makes before every agent call)
    import sys
    sys.path.insert(0, os.path.dirname(HERE))
    from agent import claude_cli
    ok, why = claude_cli.agent_ready(os.environ.get("VP_MODEL") or None)
    print(("AGENT_READY " if ok else "AGENT_UNAVAILABLE ") + why)
    sys.exit(0 if ok else 1)
