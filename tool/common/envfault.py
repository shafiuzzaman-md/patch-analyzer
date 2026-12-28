"""envfault.py -- a path that dies on a null pointer off the target object: E is incomplete.

A path of a version that faults through a null (or unmapped, near-null) pointer in F's frame or a callee inside
the boundary, off the target object, before M failed, says nothing about either version: the environment left a
location null that the program would have filled. The synthesis loop blocks admission on such paths (ENVIRONMENT_INCOMPLETE) and tells the
agent where; so does the candidate-side agent on H_p. Where no agent fixes it within its rounds, the judgment
reports these paths as their own class (environment_incomplete), counted outside V and R, never silently.

    fault(text, objs, fn, sink, cuts) -> record or None (one KLEE.ptr.err)
    describe(target, faults, kleeout) -> text for the agent's feedback
"""
from __future__ import annotations
import os, re

NULL_PAGE = 4096
ENV_SIGNAL = "ENVIRONMENT_INCOMPLETE"
ENV_CELL = "environment_incomplete"
_FILE = re.compile(r"^File: (\S+)", re.M)
_LINE = re.compile(r"^Line: (\d+)", re.M)


def fault(text, objs, fn, sink=None, cuts=None):
    """The record of a KLEE pointer error that is a near-null dereference off the target object, with F on the
    stack and M not failed before it: {"file", "line", "address", "frame", "version"}; else None."""
    import engine, ktest
    if objs is not None and ktest.m_failed(objs):
        return None                                   # a version's violation came first: that is M's
    if cuts is not None and engine.unrecorded(text, cuts, fn, sink):
        return None                                   # past the replay's recording: the replay's boundary
    if engine.based_on_sink(text, sink) is True:
        return None                                   # on the target object: M's, never this check
    m = engine._ADDRESS.search(text or "")
    addr = int(m.group(1) or m.group(2)) if m else None
    if not ("null page" in (text or "") or (addr is not None and addr < NULL_PAGE)):
        return None
    stack = engine._FRAME_FN.findall(text or "")
    if fn and not any(s == fn or s.startswith(fn + "_") for s in stack):
        return None
    ver = "single"
    for s in stack:
        if fn and s == fn + "_patched":
            ver = "f_p"
            break
        if fn and s == fn + "_vul":
            ver = "f"
            break
    f, ln = _FILE.search(text or ""), _LINE.search(text or "")
    return {"file": f.group(1) if f else None, "line": int(ln.group(1)) if ln else None, "address": addr,
            "frame": stack[0] if stack else None, "version": ver}


def _statement(vul_text, file, line):
    """The module's text of the program line (file, line), through its #line map, or None."""
    import loop
    lm = loop.line_map(vul_text)
    rows = vul_text.split("\n")
    base = os.path.basename(file or "")
    for k, (f, l) in lm.items():
        if l == line and (not base or os.path.basename(f or "") == base) and 0 < k <= len(rows):
            return rows[k - 1].strip(), k
    if "#line" not in vul_text and line and 0 < line <= len(rows):
        return rows[line - 1].strip(), line          # a module without #line: its own lines
    return None, None


_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "do", "else", "case"}


def pointer_source(text, module_line, stmt):
    """Where the faulting statement's dereferenced local came from: "<id> = <expr>" of the last assignment to it
    before the statement in the module, or None (the expression is then in the statement itself)."""
    if not stmt or not module_line:
        return None
    ids = re.findall(r"\*\s*\(?\s*([A-Za-z_]\w*)\b|\b([A-Za-z_]\w*)\s*->", stmt)
    rows = text.split("\n")
    for a, b in ids:
        v = a or b
        if v in _KEYWORDS:
            continue
        for k in range(module_line - 1, max(0, module_line - 200), -1):
            m = re.search(r"\b%s\s*=\s*([^;=][^;]*);" % re.escape(v), rows[k - 1])
            if m:
                return f"{v} = {m.group(1).strip()}"
    return None


def outside_calls_before(target, vul_text, module_line):
    """The calls F makes before module_line to functions the module does not define (outside the boundary), in
    the order they appear, the last five."""
    import boundary, harness_check
    d = boundary.definition(vul_text, target.function)
    if not d or module_line is None:
        return []
    start = d[0]
    upto = sum(len(r) + 1 for r in vul_text.split("\n")[:module_line - 1])
    body = boundary._strip(vul_text[start:max(start, upto)])
    text = vul_text
    try:
        with open(target.path("closure.h"), errors="replace") as fh:
            text += "\n" + fh.read()
    except OSError:
        pass
    have = harness_check.defined_functions(text)
    seen = []
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", body):
        n = m.group(1)
        if n in _KEYWORDS or n == target.function or n in have:
            continue
        seen.append(n)
    out = []
    for n in reversed(seen):
        if n not in out:
            out.append(n)
        if len(out) == 5:
            break
    return list(reversed(out))


def witness(kleeout, stem):
    """The input of the path, as hex of its declared input bytes, or ''."""
    import ktest
    try:
        objs = ktest.read(os.path.join(kleeout, stem + ".ktest"))
    except (OSError, ValueError):
        return ""
    for n, b in objs:
        if n == "vp_input":
            return b.hex()
    return ""


def describe(target, faults, kleeout, limit=3, cand_path=None):
    """The feedback: per faulting statement, the statement, the outside calls before it in F, a witness input.
    A fault in the candidate's frame is read in the candidate's text (cand_path), whose lines are its own."""
    def read(p):
        try:
            with open(p, errors="replace") as fh:
                return fh.read()
        except (OSError, TypeError):
            return ""
    vul = read(target.path(target.vulnerable))
    cand = read(cand_path) if cand_path else ""
    by = {}
    for x in faults:
        by.setdefault((x.get("file"), x.get("line")), []).append(x)
    out = [f"{len(faults)} path(s) fault through a null pointer off the target object: the environment leaves "
           f"a location null where the program would fill it; model the call that fills it (a stub or a "
           f"recorded result) so the path continues."]
    for (f, l), xs in sorted(by.items(), key=lambda kv: -len(kv[1]))[:limit]:
        src = cand if xs[0].get("version") == "f_p" and cand else vul
        stmt, k = _statement(src, f, l) if src else (None, None)
        calls = outside_calls_before(target, src, k) if src else []
        whence = pointer_source(src, k, stmt) if src else None
        out.append(f"  {os.path.basename(f or '?')}:{l} ({len(xs)} path(s), address {xs[0].get('address')}, "
                   f"in {xs[0].get('frame')}): {stmt or '?'}"
                   + (f"; the null pointer comes from {whence}" if whence else "")
                   + (f"; calls outside the analyzed code before it in F: {', '.join(calls)}" if calls else "")
                   + (f"; witness input {witness(kleeout, xs[0]['ktest'])}" if xs[0].get("ktest") else ""))
    return "\n".join(out)
