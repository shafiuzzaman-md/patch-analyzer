"""deadlines.py -- lines of F no entry state reaches: their block is entered only through a branch whose
condition is a constant inside F (a literal guard), as sparse conditional constant propagation proves.

The function's values and blocks are named (so the two readings agree), its allocas promoted, and SCCP
run over F alone, its parameters, memory and call results unknown (never its callers' constants). A block SCCP leaves
unreachable from F's entry, following only the feasible edge of a constant branch or switch, is dead
for every entry state; its lines that no live block also holds are dead lines. Such a line is not a
coverage requirement of the candidate's change: it is reported as unreachable, never as missed.
"""
from __future__ import annotations
import re
import subprocess

_DILOC = re.compile(r"^(![0-9]+) = !DILocation\(line: (\d+)", re.M)
_DBGREF = re.compile(r"!dbg (![0-9]+)")
_LABEL = re.compile(r"^([\w.$-]+):")
_DEFINE = re.compile(r"^define [^@]*@([\w.$]+)\(.*?\{\n(.*?)^\}", re.M | re.S)


def _opt(ll, passes):
    r = subprocess.run(["opt-14", "-S", f"-passes={passes}"], input=ll, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError((r.stderr or "opt failed").strip()[:200])
    return r.stdout


def _blocks(body):
    """[(label, [instruction lines])] of one function body."""
    out, label, cur = [], None, []
    for ln in body.split("\n"):
        s = ln.strip()
        m = _LABEL.match(s)
        if m and not s.startswith("%"):
            if label is not None or cur:
                out.append((label, cur))
            label, cur = m.group(1), []
            continue
        if s and not s.startswith(";"):
            if cur and cur[-1].startswith("switch ") and "]" not in cur[-1]:
                cur[-1] += " " + s                  # a switch's cases span lines up to its "]"
            else:
                cur.append(s)
    out.append((label, cur))
    return out


def _body(ll, fn):
    for m in _DEFINE.finditer(ll):
        if m.group(1) == fn:
            return m.group(2)
    return None


def _feasible(term):
    """The labels a terminator can go to, a constant condition taking one side only."""
    m = re.match(r"br i1 (true|false), label %([\w.$-]+), label %([\w.$-]+)", term)
    if m:
        return [m.group(2) if m.group(1) == "true" else m.group(3)]
    m = re.match(r"switch \S+ (-?\d+), label %([\w.$-]+) \[(.*)\]", term, re.S)
    if m:
        for v, lab in re.findall(r"\S+ (-?\d+), label %([\w.$-]+)", m.group(3)):
            if int(v) == int(m.group(1)):
                return [lab]
        return [m.group(2)]
    return re.findall(r"label %([\w.$-]+)", term)


def dead_lines(ll, fn):
    """The source lines of `fn` in module `ll` that no entry state reaches (a set; empty where the
    reading fails)."""
    try:
        # blocks are named before promotion, so the -O0 lines (a local's store included) map to them
        named = _opt(ll.replace(" optnone", ""), "function(instnamer)")
        after = _opt(named, "function(mem2reg,sccp)")
    except (RuntimeError, OSError):
        return set()
    dbg = {k: int(v) for k, v in _DILOC.findall(named)}
    b0, b1 = _body(named, fn), _body(after, fn)
    if b0 is None or b1 is None:
        return set()
    pre, post = _blocks(b0), _blocks(b1)
    succ = {lab: _feasible(body[-1]) if body else [] for lab, body in post}
    entry = post[0][0]
    live, todo = set(), [entry]
    while todo:
        x = todo.pop()
        if x in live or x not in succ:
            continue
        live.add(x)
        todo += succ[x]

    def lines_of(body):
        out = set()
        for ln in body:
            if "@llvm.dbg." in ln:
                continue
            m = _DBGREF.search(ln)
            if m and m.group(1) in dbg:
                out.add(dbg[m.group(1)])
        return out
    entry0 = pre[0][0]
    dead, keep = set(), set()
    for lab, body in pre:
        # the entry block is live; a block SCCP deleted outright is dead as well
        if lab == entry0 or lab in live:
            keep |= lines_of(body)
        else:
            dead |= lines_of(body)
    return dead - keep
