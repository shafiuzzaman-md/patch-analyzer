"""branchcov.py -- what a run covered of a candidate's own change.

  changed_lines(vul_text, cand_text) -> the candidate's own lines its change inserts or replaces, in its own #line
                                        numbering (the numbering KLEE reports for its frame)
  fn_lines(kleeout, fn)              -> (lines of fn holding code, lines of fn covered), from run.istats
  outcomes(kleeout, fn, lines)       -> per two-way branch of fn on those lines: which outcomes the run took, read
                                        from KLEE's assembly.ll and the instruction coverage in run.istats
Line numbers and coverage only; nothing here reads or reports a candidate's source text."""
from __future__ import annotations
import difflib, os, re


def _lmap(rows):
    """{row number: program line} through the text's #line directives (a row before any is its own number)."""
    m, ln = {}, 0
    for k, r in enumerate(rows, 1):
        mm = re.match(r"\s*#\s*line (\d+)", r)
        if mm:
            ln = int(mm.group(1)) - 1
            continue
        ln += 1
        m[k] = ln
    return m


def changed_lines(vul_text, cand_text):
    a, b = vul_text.splitlines(), cand_text.splitlines()
    cm = _lmap(b)
    side = set()
    for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("replace", "insert"):
            side |= set(range(j1 + 1, j2 + 1))
    return sorted({cm[k] for k in side if k in cm})


def _istats(kleeout, fn):
    """(code lines, covered lines, covered assembly lines) of fn."""
    path = os.path.join(kleeout, "run.istats")
    if not os.path.exists(path):
        return None
    code, cov, asm, events, cur = set(), set(), set(), [], ""
    with open(path, errors="replace") as fh:
        for ln in fh:
            if ln.startswith("events:"):
                events = ln.split()[1:]
            elif ln.startswith("fn="):
                cur = ln[3:].strip()
            elif cur == fn and ln[:1].isdigit():
                p = ln.split()
                if len(p) < 2 + len(events) or not events:
                    continue
                vals = dict(zip(events, p[2:]))
                code.add(int(p[1]))
                if int(vals.get("Icov", "0") or 0) > 0:
                    cov.add(int(p[1]))
                    asm.add(int(p[0]))
    return code, cov, asm


def fn_lines(kleeout, fn):
    got = _istats(kleeout, fn)
    return None if got is None else got[:2]


_BR = re.compile(r"\bbr i1 [^,]+, label %([\w.$-]+), label %([\w.$-]+)(?:.*?!dbg !(\d+))?")


def outcomes(kleeout, fn, lines):
    """[{"line", "true", "false"}] for each two-way branch of fn whose debug line is in `lines`: whether the run
    took each outcome (the first instruction of that successor was covered). [] without the run's files."""
    got = _istats(kleeout, fn)
    path = os.path.join(kleeout, "assembly.ll")
    if got is None or not os.path.exists(path):
        return []
    _code, _cov, asm_cov = got
    with open(path, errors="replace") as fh:
        text = fh.read()
    rows = text.split("\n")
    locs = {m.group(1): int(m.group(2)) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
    start = next((i for i, r in enumerate(rows) if re.match(r"^define\b[^\n]*@%s\(" % re.escape(fn), r)), None)
    if start is None:
        return []
    end = next((i for i in range(start + 1, len(rows)) if rows[i].startswith("}")), len(rows))
    first = {}
    for i in range(start + 1, end):
        m = re.match(r"^([\w.$-]+):", rows[i])
        if m:
            j = i + 1
            while j < end and (not rows[j].strip() or rows[j].lstrip().startswith(";")):
                j += 1
            first[m.group(1)] = j + 1                 # assembly.ll line numbers are 1-based
    want, out = set(lines), {}
    for i in range(start + 1, end):
        m = _BR.search(rows[i])
        if not m or not m.group(3) or locs.get(m.group(3)) not in want:
            continue
        line = locs[m.group(3)]
        t, f = first.get(m.group(1)), first.get(m.group(2))
        o = out.setdefault((line, i), {"line": line, "true": False, "false": False})
        o["true"] |= t in asm_cov
        o["false"] |= f in asm_cov
    return [out[k] for k in sorted(out)]
