"""evidence.py -- the program source an agent cites for a bound it puts on a symbolic value (the
agent verifies a bound the way a reader would, from the program's code, and the tool checks the citation).

Two kinds of bound, each stated in the harness as a plan the checks read:
  - a replayed or stubbed call's output, cited at the callee's code that sets it: a VP_STUB_PLAN entry with
    `constraint=source <file:line>,...` and `bound=<output> <relation>`;
  - the values one of F's own parameters takes, cited at every call site of F: a VP_RANGE_PLAN entry
    `<name> (argument K): values={...} | [lo, hi]; callers=<file:line>,...`, or `<name> (argument K): values=any; source=<file:line>,
...` where a caller takes it from the program's input with no bound, cited at the lines that show it; an
    integer parameter the harness leaves symbolic has one of the two;
  - a relation between two input locations, cited at the code that establishes it: a VP_RANGE_PLAN line
    `<fieldA>, <fieldB> (input bytes K-L, P-Q): assume=<expression>; source=<file:line>,...`.
The tool checks what it can decide: each cited line exists in the program's tree and names what is bounded, the
cited call sites are all of F's callers, and an argument that is a literal, a local set only to literals or a
parameter passed on from literal arguments (passed) lies in the stated values. What it cannot decide
(a variable argument, a clamp behind a function pointer) is recorded as cited, and the result says so."""
from __future__ import annotations
import os, re

SKIP_DIRS = {"tests", "test", "fuzz", "fuzzing", "oss-fuzz"}
_CITE = re.compile(r"([\w./+-]+\.[ch](?:pp)?)\s*:\s*(\d+)")


def tree_files(target, exts=(".c", ".cc", ".cpp")):
    """Every source file of the program's tree, its test and fuzzing directories aside."""
    try:
        tree = target.source_tree()
    except Exception:
        tree = None
    if not tree or not os.path.isdir(tree):
        return []
    out = []
    for base, dirs, files in os.walk(tree, followlinks=False):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in SKIP_DIRS]
        out += [os.path.join(base, f) for f in files if f.endswith(exts)]
    return sorted(out)


def _read(p):
    try:
        return open(p, errors="replace").read()
    except OSError:
        return ""


def _blank_comments(text):
    """The text with comments and string literals blanked, line numbers kept."""
    def keep_lines(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    return re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"', keep_lines, text, flags=re.S)


def resolve(target, cite, files=None):
    """(path, line, text) of a `file:line` citation in the program's tree, or (None, why)."""
    m = _CITE.search(cite or "")
    if not m:
        return None, f"{cite!r} is not file:line"
    name, line = m.group(1).lstrip("./"), int(m.group(2))
    files = files if files is not None else tree_files(target, (".c", ".cc", ".cpp", ".h"))
    hits = [p for p in files if p.endswith("/" + name) or os.path.basename(p) == name]
    if not hits:
        return None, f"no file {name} in the program's tree"
    if len(hits) > 1:
        exact = [p for p in hits if p.endswith("/" + name)] if "/" in name else []
        if len(exact) != 1:
            return None, f"{name} names {len(hits)} files; give its path from the tree's root"
        hits = exact
    lines = _read(hits[0]).split("\n")
    if not 1 <= line <= len(lines):
        return None, f"{name} has {len(lines)} lines, not {line}"
    return (hits[0], line, lines[line - 1].strip()), ""


def _args(text, i):
    """The top-level arguments of the call whose '(' is at text[i], or None if unbalanced."""
    depth, cur, out, j = 0, "", [], i
    while j < len(text):
        c = text[j]
        if c == "(":
            depth += 1
            if depth == 1:
                j += 1
                continue
        elif c == ")":
            depth -= 1
            if depth == 0:
                out.append(cur.strip())
                return [a for a in out if a] if out != [""] else [], j
        elif c == "," and depth == 1:
            out.append(cur.strip()); cur = ""; j += 1
            continue
        cur += c
        j += 1
    return None, j


def call_sites(target, fn, files=None):
    """[{file, line, args, text}] for every call of `fn` in the program's tree (definitions and declarations
    aside). An argument list the scan cannot close is None."""
    pat = re.compile(r"(?<![\w.>$])%s\s*\(" % re.escape(fn))
    out = []
    for p in files if files is not None else tree_files(target):
        raw = _read(p)
        if fn not in raw:
            continue
        text = _blank_comments(raw)
        for m in pat.finditer(text):
            args, end = _args(text, m.end() - 1)
            after = text[end + 1:end + 200].lstrip() if args is not None else ""
            ls = text.rfind("\n", 0, m.start()) + 1
            before = text[ls:m.start()]
            if after.startswith("{") or (after.startswith(";") and re.fullmatch(
                    r"\s*(?:extern\s+|static\s+|inline\s+|const\s+|unsigned\s+|signed\s+|struct\s+\w+\s*)*[\w\s\*]*",
                    before) and before.strip() and not re.search(r"\breturn\b|=", before)):
                continue                           # its definition, or a prototype
            if re.match(r"\s*#\s*define\b", before):
                continue
            out.append({"file": os.path.relpath(p, target.source_tree()), "path": p,
                        "line": text.count("\n", 0, m.start()) + 1, "args": args,
                        "text": raw.split("\n")[text.count("\n", 0, m.start())].strip()[:160]})
    return out


def literal(arg):
    """The integer a literal argument is (a character or integer literal, under casts and | & + - ^ of
    literals), or None for anything that is not a constant."""
    if arg is None:
        return None
    e = re.sub(r"\(\s*(?:unsigned\s+|signed\s+|const\s+)*(?:char|int|short|long|size_t|uint\d+_t|int\d+_t)\s*\)",
               "", arg).strip()
    esc = {"n": 10, "t": 9, "r": 13, "0": 0, "\\": 92, "'": 39, '"': 34, "a": 7, "b": 8, "f": 12, "v": 11}

    def ch(m):
        s = m.group(1)
        if len(s) == 1:
            return str(ord(s))
        if s[0] == "\\" and s[1] == "x":
            return str(int(s[2:], 16))
        if s[0] == "\\" and s[1:].isdigit():
            return str(int(s[1:], 8))
        if s[0] == "\\" and s[1] in esc:
            return str(esc[s[1]])
        return "x"
    e = re.sub(r"'(\\x[0-9a-fA-F]+|\\[0-7]{1,3}|\\.|[^'\\])'", ch, e)
    e = re.sub(r"(?<=[0-9a-fA-FxX])[uUlL]+\b", "", e)
    if not re.fullmatch(r"[\s0-9a-fA-FxX|&^+\-()]+", e) or not re.search(r"\d", e):
        return None
    try:
        return int(eval(e, {"__builtins__": {}}, {}))      # only digits, hex and | & ^ + - ( ) reach here
    except Exception:
        return None


_TYPE_WORDS = {"sizeof", "unsigned", "signed", "char", "short", "int", "long", "size_t", "const", "struct", "void",
               "float", "double"}
_CAST = r"\(\s*(?:unsigned\s+|signed\s+|const\s+)*(?:char|int|short|long|size_t|uint\d+_t|int\d+_t)\s*\)"


def _idents(expr):
    """The identifiers of a C expression, type words aside."""
    words = re.findall(r"(?<![\w.'])[A-Za-z_]\w*", re.sub(r"'(?:\\.|[^'\\])'", " ", expr or ""))
    return [w for w in dict.fromkeys(words) if w not in _TYPE_WORDS and not re.fullmatch(r"u?int\d+_t", w)]


def _around(site):
    """(name, [parameter], body, the body's first line) of the function definition around a call site, comments
    blanked; None where the definition is not one the parser reads."""
    try:
        import from_task
        raw = _read(site["path"])
        start, end, header = from_task.enclosing_function(raw.split("\n"), site["line"])
        _, name, params = from_task.parse_signature(header)
    except (SystemExit, Exception):
        return None
    body = "\n".join(_blank_comments(raw).split("\n")[start - 1:end])
    cut = body.find("{") + 1
    return name, [p for _, p in params], body[cut:] if cut else "", start + body[:cut].count("\n")


def _mentions(body, x, fn):
    """(literals, declared, others) for the mentions of `x` in a function body: the literals assigned to it, whether
    the body declares it, and how many mentions are neither such an assignment nor an argument of a call of `fn`."""
    spans = []
    for m in re.finditer(r"(?<![\w.>$])%s\s*\(" % re.escape(fn), body):
        args, end = _args(body, m.end() - 1)
        if args is not None:
            spans.append((m.end(), end))
    lits, declared, others = set(), False, 0
    for m in re.finditer(r"(?<![\w.>])%s\b" % re.escape(x), body):
        if any(a <= m.start() < b for a, b in spans):
            continue
        typed = re.search(r"([A-Za-z_]\w*)[\s*]+$", body[:m.start()])
        typed = bool(typed) and typed.group(1) not in ("return", "else", "goto", "case", "do")
        a = re.match(r"\s*=(?!=)\s*([^;]*?)\s*;", body[m.end():])
        v = literal(a.group(1)) if a else None
        if v is not None:
            lits.add(v)
        elif not (typed and re.match(r"\s*;", body[m.end():])):
            others += 1
            continue
        declared = declared or typed
    return lits, declared, others


def passed(target, site, k, fn, files=None, hop=True, seen=None):
    """What a call site of `fn` passes as argument k, read in the function around the call:
    {"expr", "consts": the values it can be, None where the tool cannot decide, "names": the identifiers a citation
    may name, "via": the function whose parameter is passed on, "up": [(its call site, what that passes)]}.
    A local whose every mention is the assignment of a literal or this call's argument holds those literals. A
    parameter passed on untouched takes what the function's callers pass, followed one hop."""
    arg = site["args"][k] if site.get("args") and k < len(site["args"]) else None
    out = {"expr": arg, "consts": None, "names": _idents(arg), "via": None, "up": []}
    v = literal(arg)
    if v is not None:
        out["consts"] = {v}
        return out
    x = re.sub(_CAST, "", arg or "").strip()
    got = _around(site) if re.fullmatch(r"[A-Za-z_]\w*", x) else None
    if not got:
        return out
    name, params, body, _ = got
    lits, declared, others = _mentions(body, x, fn)
    if x not in params:
        if declared and lits and not others:
            out["consts"] = lits
        return out
    out["via"] = name
    if not hop or name == fn:
        return out
    seen = seen if seen is not None else {}
    if name not in seen:
        seen[name] = call_sites(target, name, files)
    j = params.index(x)
    out["up"] = [(u, passed(target, u, j, name, files, hop=False)) for u in seen[name]]
    out["names"] += [n for _, p in out["up"] for n in p["names"] if n not in out["names"]]
    cs = [p["consts"] for _, p in out["up"]]
    if cs and None not in cs and not lits and not others:
        out["consts"] = set().union(*cs)
    return out


def _plain(expr):
    """The variable an argument is, casts aside; None for any other expression."""
    x = re.sub(_CAST, "", expr or "").strip()
    return x if re.fullmatch(r"[A-Za-z_]\w*", x) else None


def _path(expr):
    """The variable or field path (s->len) an argument is, casts aside, as a pattern; None for another expression."""
    x = re.sub(_CAST, "", expr or "").strip()
    if not re.fullmatch(r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*\w+)*", x):
        return None
    return r"(?<![\w.])(?<!->)" + r"\s*(?:->|\.)\s*".join(re.split(r"\s*(?:->|\.)\s*", x)) + r"(?!\w)"


def _sets_from(site, ei, ej):
    """[(line, text)] where the function around a call site computes what it passes as `ei` from what it passes as
    `ej`, a variable or field path: the call itself where `ei` reads it, else each assignment to the variable `ei`
    whose right side reads it."""
    pj = _path(ej)
    if not pj or literal(ej) is not None or re.sub(r"\s+", "", ei or "") == re.sub(r"\s+", "", ej):
        return []
    if re.search(pj, ei or ""):
        return [(site["line"], site["text"])]
    x = _plain(ei)
    got = _around(site) if x else None
    if not got:
        return []
    body, line0, out = got[2], got[3], []
    for m in re.finditer(r"(?<![\w.>])%s\s*(?:[-+*/|&^]|<<|>>)?=(?!=)\s*([^;]*);" % re.escape(x), body):
        if re.search(pj, m.group(1)):
            out.append((line0 + body[:m.start()].count("\n"), " ".join(m.group(0).split())))
    return out


def computed_from(target, site, i, j, files=None, seen=None):
    """[{"cite", "text"}]: where a caller computes the argument i it passes at a call site from argument j. Read
    in the function around the call and, where both arguments are its own parameters, at its call sites."""
    a = site.get("args") or []
    if max(i, j) >= len(a):
        return []
    rows = [(site, ln, tx) for ln, tx in _sets_from(site, a[i], a[j])]
    got = _around(site)
    xi, xj = _plain(a[i]), _plain(a[j])
    if got and xi in got[1] and xj in got[1]:
        seen = seen if seen is not None else {}
        if got[0] not in seen:
            seen[got[0]] = call_sites(target, got[0], files)
        pi, pj = got[1].index(xi), got[1].index(xj)
        for u in seen[got[0]]:
            ua = u.get("args") or []
            if max(pi, pj) < len(ua):
                rows += [(u, ln, tx) for ln, tx in _sets_from(u, ua[pi], ua[pj])]
    return [{"cite": f"{s['file']}:{ln}", "text": tx[:160]} for s, ln, tx in rows]


def caller_rows(target, fn, i, j, files=None, seen=None):
    """[{"fn", "file", "path", "line", "first", "last", "passes"}]: the functions a relation between F's arguments
    i and j covers: the one around each call site of F or, where that one passes both on from its own parameters,
    the ones around its call sites. A function the parser does not read is left out."""
    files = files if files is not None else tree_files(target)
    seen = seen if seen is not None else {}
    rows = []
    for s in call_sites(target, fn, files):
        a = s.get("args") or []
        if max(i, j) >= len(a):
            continue
        got = _around(s)
        xi, xj = _plain(a[i]), _plain(a[j])
        ups = []
        if got and got[0] != fn and xi in got[1] and xj in got[1]:
            if got[0] not in seen:
                seen[got[0]] = call_sites(target, got[0], files)
            pi, pj = got[1].index(xi), got[1].index(xj)
            ups = [(u, u["args"][pi], u["args"][pj]) for u in seen[got[0]] if max(pi, pj) < len(u.get("args") or [])]
        for u, ei, ej in ups or [(s, a[i], a[j])]:
            g = _around(u)
            if g and g[0] != fn:
                rows.append({"fn": g[0], "file": u["file"], "path": os.path.realpath(u["path"]), "line": u["line"],
                             "first": g[3], "last": g[3] + g[2].count("\n"), "passes": (ei.strip(), ej.strip())})
    return rows


def check_argument_relations(target, fn, args, recs, text):
    """Failures for the pairs of `args` (F's integer parameters the harness leaves symbolic) where a caller
    computes one from the other: such a pair has an accepted relation line citing a computing line, and the
    harness holds its klee_assume."""
    files = tree_files(target)
    sites, seen, fails = call_sites(target, fn, files), {}, []
    bare = lambda s: re.sub(r"\s+", "", s)
    code = bare(_blank_comments(text or ""))
    args = sorted(set(args))
    for n_, i in enumerate(args):
        for j in args[n_ + 1:]:
            deps = [d for s in sites for a, b in ((i, j), (j, i)) for d in computed_from(target, s, a, b, files, seen)]
            if not deps:
                continue
            want = {d["cite"] for d in deps}
            got = [r for r in recs if r.get("ok") and set(r.get("arguments") or []) == {i, j}
                   and want & set(r.get("cited_only") or [])]
            if any(bare(f"klee_assume({r['assume']})") in code for r in got):
                continue
            d = deps[0]
            more = sorted(want - {d["cite"]})
            where = "; ".join(f"{r['fn']} at {r['file']}:{r['line']} passes `{r['passes'][0]}` and "
                              f"`{r['passes'][1]}`" for r in caller_rows(target, fn, i, j, files, seen)[:4])
            refused = any(not r.get("ok") and set(r.get("arguments") or []) == {i, j} for r in recs)
            fails.append(
                f"EVIDENCE: {fn}'s arguments {i} and {j} are not independent: {d['cite']} computes one from the "
                f"other (`{d['text']}`)" + (f", as does {', '.join(more[:3])}" if more else "") + ". "
                + (f"The relation line cites it, and the harness needs its klee_assume(<the same expression>)"
                   if got else
                   f"The relation line stated for them is refused (EVIDENCE); correct it, keeping source={d['cite']}"
                   if refused else
                   f"Read that code (read_source) and state the relation it establishes, one that holds at every "
                   f"call site of {fn}" + (f" ({where})" if where else "") + f": add `<nameA>, <nameB> "
                   f"(arguments {i}, {j}): assume=<expression over vp_a{i}, vp_a{j} and constants>; "
                   f"source={d['cite']}, ...` to the VP_RANGE_PLAN block, citing a line in the function around "
                   f"every call site, each name on a cited line, and write klee_assume(<the same expression>)"))
    return fails


def _said(site, o):
    """One call site and what it passes, as the agent is told."""
    s = f"{site['file']}:{site['line']} passes `{o['expr']}`"
    if o["via"]:
        ups = "; ".join(f"{u['file']}:{u['line']} passes it `{p['expr']}`" for u, p in o["up"][:4])
        s += f", a parameter of {o['via']}" + (f" ({ups})" if ups else "")
    elif o["consts"] is not None and literal(o["expr"]) is None:
        s += f", a local set only to {', '.join(map(str, sorted(o['consts'])))}"
    return s


def _values(text):
    """('set', {ints}) or ('range', (lo, hi)) from `values={...}` or `values=[lo, hi]` (character literals allowed);
    ('any', None) from `values=any`, the statement that the callers bound the parameter by nothing."""
    if re.fullmatch(r"\s*any\s*", text or ""):
        return ("any", None)
    if re.fullmatch(r"\s*extent\s*", text or ""):
        return ("extent", None)                # bounded by the tool at the object's extent
    m = re.search(r"\{([^}]*)\}", text or "")
    if m:
        vals = {literal(x.strip()) for x in m.group(1).split(",") if x.strip()}
        return ("set", {v for v in vals if v is not None}) if None not in vals else (None, None)
    m = re.search(r"\[\s*([^,\]]+)\s*,\s*([^\]]+)\]", text or "")
    if m and literal(m.group(1)) is not None and literal(m.group(2)) is not None:
        return ("range", (literal(m.group(1)), literal(m.group(2))))
    return (None, None)


def _in(kind, val, v):
    return v in val if kind == "set" else val[0] <= v <= val[1]


_RPLAN = re.compile(r"/\*[\s*]*VP_RANGE_PLAN\b(.*?)\*/", re.S)
# a plan heading inside a comment: the range-plan block runs from its heading to the next heading or the comment's
# end, wherever the heading sits in the comment
_HEADING = re.compile(r"\bVP_(?:STUB|RANGE|INPUT|LAYOUT|REACH|PATCH_VAR|STATE)_PLAN\b|\bVP_OTHER_ACCESS\b")
_COMMENT = re.compile(r"/\*(.*?)\*/", re.S)


def range_blocks(text):
    """The VP_RANGE_PLAN blocks of a harness: the text after each heading up to the next plan heading or the end of
    the comment that holds it. A heading that opens its own comment is read the same way."""
    out = []
    for c in _COMMENT.finditer(text or ""):
        body = c.group(1)
        for m in re.finditer(r"\bVP_RANGE_PLAN\b", body):
            nxt = _HEADING.search(body, m.end())
            out.append(body[m.end():nxt.start() if nxt else len(body)])
    return out


_LINE_FORMS = (
    r"\s*\*?\s*[A-Za-z_]\w*\s*\(\s*argument\s+\d+\s*\)\s*:",
    r"\s*\*?\s*[A-Za-z_][\w.>\[\]-]*\s*,\s*[A-Za-z_][\w.>\[\]-]*\s*\(\s*(?:arguments\s+\d+\s*,\s*\d+|input\s+bytes?\s+[\d\s,-]+)\s*\)\s*:",
    r"\s*\*?\s*[A-Za-z_][\w.>\[\]-]*\s*\(\s*input\s+bytes?\s+\d+(?:\s*-\s*\d+)?\s*\)\s*:",
)


def unparsed_range_lines(text):
    """The non-empty lines of the VP_RANGE_PLAN blocks that start no entry of the three grammars (a continuation
    line of the entry before is not one): what the agent wrote that the checks do not read."""
    out = []
    for block in range_blocks(text):
        for line in block.splitlines():
            if not line.strip(" *\t") or any(re.match(f, line) for f in _LINE_FORMS):
                continue
            # an entry attempt names an argument, input bytes or a field; any other line continues the entry before
            if re.search(r"\(\s*(?:arguments?|input\s+bytes?)\b|\b(?:values|assume|callers|source)\s*=", line):
                out.append(line.strip(" *\t"))
    return out


def range_plan(text):
    """{K: {"name", "values": (kind, val), "callers": [cite]}} from the harness's VP_RANGE_PLAN block."""
    out = {}
    for block in range_blocks(text):
        for line in block.splitlines():
            m = re.match(r"\s*\*?\s*([A-Za-z_]\w*)\s*\(\s*argument\s+(\d+)\s*\)\s*:\s*(.*)$", line)
            if not m:
                continue
            f = {}
            for kv in m.group(3).split(";"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    f[k.strip().lower()] = v.strip()
            out[int(m.group(2))] = {"name": m.group(1), "values": _values(f.get("values", "")),
                                    "callers": _CITE.findall(f.get("callers", "")),
                                    "source": _CITE.findall(f.get("source", ""))}
    return out


def check_range_plan(target, fn, text, tool_args=None):
    """(failures, records, {K: (kind, val)} the checks then let an assume of argument K state): every call site
    of F cited, every cited site a call of F, every argument the tool can decide (passed) in the stated values.
    values=any cites the lines where a caller takes the value from the input, and is refused where the tool
    decides every call site. `tool_args` {K: rule}: the arguments the tool bounds itself as offsets into a carved
    object (materialize.arg_offset_rules); values=any, values=extent or no values for one of them is the tool's bound,
    0 to the rule's max, with no source asked."""
    fails, recs, allowed = [], [], {}
    plan = range_plan(text)
    for k in sorted(k for k in plan if k in (tool_args or {})):
        e, r = plan[k], tool_args[k]
        if e["values"][0] in ("any", "extent", None):
            del plan[k]
            recs.append({"argument": k, "name": e["name"], "values": ["range", [0, int(r["max"])]], "sites": [],
                         "ok": True, "cited_only": [], "tool_rule": "cursor", "region": int(r["region"])})
            allowed[k] = ("range", (0, int(r["max"])))
    if not plan:
        return fails, recs, allowed
    files = tree_files(target)
    sites = call_sites(target, fn, files)
    ups = {}                                   # call sites of the functions that pass a parameter on
    if not files:
        return ([f"EVIDENCE: the program's tree is not available, so the callers of {fn} cannot be checked"],
                recs, allowed)
    for k, e in sorted(plan.items()):
        kind, val = e["values"]
        if kind == "extent":                   # the tool's bound, claimed for an argument the tool sees no address from
            bad = [f"EVIDENCE: values=extent for {e['name']} (argument {k}): the tool forms no address of a carved object "
                   f"from argument {k}, so no object's extent bounds it; state values={{...}} or [lo, hi] with the "
                   f"callers, or values=any with the lines where a caller takes it from the input"]
            recs.append({"argument": k, "name": e["name"], "values": ["extent", None], "sites": [], "ok": False,
                         "cited_only": []})
            fails += bad
            continue
        if kind == "any":                      # no bound: cited where a caller takes it from the input
            org = [(s, passed(target, s, k, fn, files, seen=ups)) for s in sites]
            lit = [o["consts"] for _, o in org]
            said = "; ".join(_said(s, o) for s, o in org[:6])
            names = sorted({n for _, o in org if o["consts"] is None for n in o["names"]})
            bad, cites, hit = [], [], False
            calls = {(os.path.realpath(c["path"]), c["line"])
                     for s, o in org for c in [s] + [u for u, _ in o["up"]]}
            if lit and None not in lit:
                bad.append(f"EVIDENCE: the range plan states values=any for {e['name']} (argument {k}), but every "
                           f"call site of {fn} passes it a constant "
                           f"({', '.join(map(str, sorted(set().union(*lit))))[:120]}): {said}; "
                           f"state values={{...}} and cite the callers")
            elif sites:
                for f_, ln in e["source"]:
                    got, why = resolve(target, f"{f_}:{ln}")
                    if got is None:
                        bad.append(f"EVIDENCE: values=any for {e['name']} (argument {k}): {f_}:{ln} does not "
                                   f"resolve ({why})")
                        continue
                    hit = hit or ((os.path.realpath(got[0]), got[1]) not in calls
                                  and any(re.search(r"\b%s\b" % re.escape(n), got[2]) for n in names))
                    cites.append({"cite": f"{os.path.relpath(got[0], target.source_tree())}:{got[1]}",
                                  "text": got[2][:160]})
                if not e["source"]:
                    bad.append(f"EVIDENCE: the range plan states values=any for {e['name']} (argument {k}) and cites "
                               f"no source. {said}. values=any holds only where one of these takes its value from "
                               f"the program's input with nothing bounding it on the way: read where it is set "
                               f"(read_source) and write `values=any; source=<file:line>, ...` citing those lines. "
                               f"Where the code sets it from a few values or a switch selects the call, state "
                               f"values={{...}} with the callers. Where a caller computes another argument from it, "
                               f"state that relation line too. Where the argument is an offset into the target "
                               f"object the tool bounds it at the object's size itself and asks no source; it forms "
                               f"no such address from this one")
                elif not bad and names and not hit:
                    bad.append(f"EVIDENCE: values=any for {e['name']} (argument {k}): no cited line shows where "
                               f"what a caller passes ({', '.join(names[:6])}) is set; the call that passes it "
                               f"does not. {said}. Where the argument is an offset into the target object the tool "
                               f"bounds it at the object's size itself and asks no source; it forms no such address "
                               f"from this one")
            recs.append({"argument": k, "name": e["name"], "values": ["any", None], "sites": cites, "ok": not bad,
                         "cited_only": [] if bad else [c["cite"] for c in cites]})
            fails += bad
            continue
        rec = {"argument": k, "name": e["name"], "values": [kind, sorted(val) if kind == "set" else list(val)]
               if kind else None, "sites": []}
        bad = []
        if kind is None:
            bad.append(f"EVIDENCE: the range plan for {e['name']} (argument {k}) states no values; write "
                       f"values={{a, b}} or values=[lo, hi]")
        cited = set()
        for f_, ln in e["callers"]:
            got, why = resolve(target, f"{f_}:{ln}")
            if got is None:
                bad.append(f"EVIDENCE: the cited caller {f_}:{ln} does not resolve ({why})")
                continue
            cited.add((got[0], got[1]))
        site_keys = {(s["path"], s["line"]) for s in sites}
        for p, ln in sorted(cited - site_keys):
            bad.append(f"EVIDENCE: {os.path.relpath(p, target.source_tree())}:{ln} is cited as a caller of {fn}, "
                       f"but no call of {fn} is on that line")
        missing = [s for s in sites if (s["path"], s["line"]) not in cited]
        if missing:
            bad.append(f"EVIDENCE: the range plan for {e['name']} leaves out {len(missing)} call site(s) of {fn}: "
                       + ", ".join(f"{s['file']}:{s['line']}" for s in missing[:6])
                       + "; cite every caller (see the callers tool)")
        for s in sites:
            if (s["path"], s["line"]) not in cited:
                continue
            a = (s["args"] or [None] * (k + 1))[k] if s["args"] is None or k < len(s["args"]) else None
            v = literal(a)
            cs = {v} if v is not None else passed(target, s, k, fn, files, seen=ups)["consts"]
            r = {"site": f"{s['file']}:{s['line']}", "argument": a, "literal": v,
                 "in": None if cs is None or kind is None else all(_in(kind, val, c) for c in cs)}
            if v is None and cs is not None:
                r["consts"] = sorted(cs)
            rec["sites"].append(r)
            if r["in"] is False:
                bad.append(f"EVIDENCE: {s['file']}:{s['line']} passes {a} ({', '.join(map(str, sorted(cs)))}) as "
                           f"{e['name']}, outside the stated values")
        rec["ok"] = not bad
        rec["cited_only"] = [r["site"] for r in rec["sites"] if r["literal"] is None and "consts" not in r]
        recs.append(rec)
        fails += bad
        if not bad:
            allowed[k] = (kind, val)
    return fails, recs, allowed


_STATE_WORDS = re.compile(r"vp_in|unsigned|signed|char|short|int|long|size_t|u?int(?:8|16|32|64)_t")


def state_plan(text):
    """[{"name", "bytes": (K, L), "assume", "source": [cite]}] from the VP_RANGE_PLAN lines
    `<field> (input bytes K-L): assume=<expression>; source=<file:line>, ...`."""
    out = []
    for block in range_blocks(text):
        for line in block.splitlines():
            m = re.match(r"\s*\*?\s*([A-Za-z_][\w.>\[\]-]*)\s*\(\s*input\s+bytes?\s+(\d+)(?:\s*-\s*(\d+))?\s*\)\s*:\s*(.*)$",
                         line)
            if not m:
                continue
            f = {}
            for kv in m.group(4).split(";"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    f[k.strip().lower()] = v.strip()
            out.append({"name": m.group(1), "bytes": (int(m.group(2)), int(m.group(3) or m.group(2))),
                        "assume": f.get("assume", ""), "source": _CITE.findall(f.get("source", ""))})
    return out


def check_state_plan(target, text, n, admitted=True):
    """(failures, records, [expression] an added klee_assume may state) for the bounds on input locations: the
    expression reads only the stated input bytes and constants, and every cited line resolves and names the field.
    `admitted`: a round of the task listed a violation of M away from the reported access."""
    fails, recs, allowed = [], [], []
    for e in state_plan(text):
        k, l = e["bytes"]
        what = f"the bound on {e['name']} (input bytes {k}-{l})"
        expr, bad = e["assume"], []
        idx = [int(x) for x in re.findall(r"\bvp_in\s*\[\s*(\d+)\s*\]", expr)]
        rest = re.sub(r"\bvp_in\s*\[\s*\d+\s*\]|'(?:\\.|[^'\\])'|\b0[xX][0-9a-fA-F]+[uUlL]*|\b\d+[uUlL]*", " ", expr)
        other = sorted({w for w in re.findall(r"[A-Za-z_]\w*", rest) if not _STATE_WORDS.fullmatch(w)})
        if not admitted:
            bad.append(f"EVIDENCE: {what} is admitted only where the feedback lists a violation of M that is not "
                       f"at the reported access")
        if not idx:
            bad.append(f"EVIDENCE: {what} states no assume=<expression over vp_in[K]>")
        elif not all(k <= i <= l and i < n for i in idx):
            bad.append(f"EVIDENCE: {what} reads vp_in[{max(idx)}], outside the stated bytes of the {n}-byte input")
        if other:
            bad.append(f"EVIDENCE: {what} reads {', '.join(other[:4])}; only the stated input bytes and constants "
                       f"may appear")
        ok, why, cites = check_source_cites(target, e["source"], e["name"])
        if not ok:
            bad.append(f"EVIDENCE: {what}: {why}")
        recs.append({"name": e["name"], "input_bytes": [k, l], "assume": expr, "ok": not bad, "sites": cites,
                     "cited_only": [c["cite"] for c in cites]})
        fails += bad
        if not bad:
            allowed.append(expr)
    return fails, recs, allowed


def relation_plan(text):
    """[{"names": (A, B), "bytes": ((K, L), (P, Q)), "assume", "source": [cite]}] from the VP_RANGE_PLAN lines
    `<fieldA>, <fieldB> (input bytes K-L, P-Q): assume=<expression>; source=<file:line>, ...`. Between two of
    F's parameters the line is `<nameA>, <nameB> (arguments I, J): ...` and the entry has "args": (I, J)."""
    out = []
    nm, rg = r"([A-Za-z_][\w.>\[\]-]*)", r"(\d+)(?:\s*-\s*(\d+))?"
    for block in range_blocks(text):
        for line in block.splitlines():
            m = re.match(r"\s*\*?\s*%s\s*,\s*%s\s*\(\s*input\s+bytes?\s+%s\s*,\s*%s\s*\)\s*:\s*(.*)$"
                         % (nm, nm, rg, rg), line)
            ma = re.match(r"\s*\*?\s*%s\s*,\s*%s\s*\(\s*arguments\s+(\d+)\s*,\s*(\d+)\s*\)\s*:\s*(.*)$"
                          % (nm, nm), line)
            if ma:
                f = {}
                for kv in ma.group(5).split(";"):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        f[k.strip().lower()] = v.strip()
                out.append({"names": (ma.group(1), ma.group(2)), "args": (int(ma.group(3)), int(ma.group(4))),
                            "bytes": None, "assume": f.get("assume", ""),
                            "source": _CITE.findall(f.get("source", ""))})
            if not m:
                continue
            f = {}
            for kv in m.group(7).split(";"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    f[k.strip().lower()] = v.strip()
            out.append({"names": (m.group(1), m.group(2)),
                        "bytes": ((int(m.group(3)), int(m.group(4) or m.group(3))),
                                  (int(m.group(5)), int(m.group(6) or m.group(5)))),
                        "assume": f.get("assume", ""), "source": _CITE.findall(f.get("source", ""))})
    return out


def check_relation_plan(target, text, n, fn=None):
    """(failures, records, [expression] an added klee_assume may state) for the relations between two input
    locations, or two of F's parameters: the expression reads both and otherwise only constants, every cited
    line resolves and names one of the two, and each is named on a cited line. Given `fn`, a relation between
    two parameters also cites a line in the function around every call site."""
    fails, recs, allowed = [], [], []
    leaf = lambda s: re.split(r"->|\.", s)[-1].strip()
    for e in relation_plan(text):
        a, b = e["names"]
        rows = []
        if e.get("args"):                      # between two of F's parameters
            i, j = e["args"]
            rows = caller_rows(target, fn, i, j) if fn and i != j else []
            what = f"the relation between {a} (argument {i}) and {b} (argument {j})"
            expr, bad = e["assume"], []
            refs = {int(x) for x in re.findall(r"\bvp_a(\d+)\b", expr)}
            rest = re.sub(r"\bvp_a\d+\b|'(?:\\.|[^'\\])'|\b0[xX][0-9a-fA-F]+[uUlL]*|\b\d+[uUlL]*", " ", expr)
            other = sorted({w for w in re.findall(r"[A-Za-z_]\w*", rest)
                            if not _STATE_WORDS.fullmatch(w) and w not in ("uintptr_t", "intptr_t")})
            if i == j:
                bad.append(f"EVIDENCE: {what} does not state two parameters")
            elif refs != {i, j}:
                bad.append(f"EVIDENCE: {what} states no assume=<expression> that reads vp_a{i} and vp_a{j} and no "
                           f"other parameter")
            other += ["vp_in"] if "vp_in" in rest else []
            if other:
                bad.append(f"EVIDENCE: {what} reads {', '.join(other[:4])}; only vp_a{i}, vp_a{j} and constants "
                           f"may appear")
        else:
            (k, l), (p, q) = e["bytes"]
            what = f"the relation between {a} (input bytes {k}-{l}) and {b} (input bytes {p}-{q})"
            expr, bad = e["assume"], []
            idx = [int(x) for x in re.findall(r"\bvp_in\s*\[\s*(\d+)\s*\]", expr)]
            rest = re.sub(r"\bvp_in\s*\[\s*\d+\s*\]|'(?:\\.|[^'\\])'|\b0[xX][0-9a-fA-F]+[uUlL]*|\b\d+[uUlL]*", " ", expr)
            other = sorted({w for w in re.findall(r"[A-Za-z_]\w*", rest) if not _STATE_WORDS.fullmatch(w)})
            out = [i for i in idx if not (k <= i <= l or p <= i <= q) or i >= n]
            if l < k or q < p or not (l < p or q < k):
                bad.append(f"EVIDENCE: {what} does not state two separate byte ranges")
            elif out:
                bad.append(f"EVIDENCE: {what} reads vp_in[{max(out)}], outside the stated bytes of the {n}-byte input")
            elif not any(k <= i <= l for i in idx) or not any(p <= i <= q for i in idx):
                bad.append(f"EVIDENCE: {what} states no assume=<expression> that reads bytes of both")
            if other:
                bad.append(f"EVIDENCE: {what} reads {', '.join(other[:4])}; only the stated input bytes and constants "
                           f"may appear")
        cites, named = [], set()
        if not e["source"]:
            bad.append(f"EVIDENCE: {what}: no file:line is cited")
        for f_, ln in e["source"]:
            got, why = resolve(target, f"{f_}:{ln}")
            if got is None:
                bad.append(f"EVIDENCE: {what}: {f_}:{ln} does not resolve ({why})")
                continue
            hit = {x for x in (a, b) if re.search(r"\b%s\b" % re.escape(leaf(x)), got[2])}
            at = (os.path.realpath(got[0]), got[1])
            for r in rows:                     # a line in a caller; one that names what a call passes, or is it
                r["cited"] = r.get("cited") or (r["path"] == at[0] and r["first"] <= at[1] <= r["last"])
            site = any((r["path"], r["line"]) == at or any(re.search(r"\b%s\b" % re.escape(w), got[2])
                                                         for p in r["passes"] for w in _idents(p)) for r in rows)
            if not hit and not site:
                bad.append(f"EVIDENCE: {what}: {f_}:{ln} ({got[2][:80]!r}) names neither {leaf(a)} nor {leaf(b)}")
            named |= hit
            cites.append({"cite": f"{os.path.relpath(got[0], target.source_tree())}:{got[1]}", "text": got[2][:160]})
        if cites and len(cites) == len(e["source"]):
            bad += [f"EVIDENCE: {what}: no cited line names {leaf(x)}" for x in (a, b) if x not in named]
        told = set()
        for r in rows:
            if r.get("cited") or (r["path"], r["first"]) in told:
                continue
            told.add((r["path"], r["first"]))
            bad.append(f"EVIDENCE: {what} cites no line in {r['fn']}, which reaches {fn} at {r['file']}:{r['line']} "
                       f"passing `{r['passes'][0]}` and `{r['passes'][1]}` for the two. A relation holds at every "
                       f"call site: read {r['fn']} (read_source), cite the line(s) there that set what it passes, "
                       f"and state an expression that is true there too")
        recs.append({"name": f"{a}, {b}",
                     **({"arguments": list(e["args"])} if e.get("args") else {"input_bytes": [[k, l], [p, q]]}),
                     "assume": expr, "ok": not bad,
                     **({"callers": [{"function": r["fn"], "site": f"{r['file']}:{r['line']}",
                                      "passes": list(r["passes"]), "cited": bool(r.get("cited"))} for r in rows]}
                        if rows else {}),
                     "sites": cites, "cited_only": [c["cite"] for c in cites]})
        fails += bad
        if not bad:
            allowed.append(expr)
    return fails, recs, allowed


def _return_value(line):
    """The integer a `return <literal>;` line returns (true and false as 1 and 0), or None."""
    m = re.search(r"\breturn\b\s*(.*?)\s*;", line)
    if not m:
        return None
    e = m.group(1).strip()
    while e.startswith("(") and e.endswith(")"):
        e = e[1:-1].strip()
    return {"true": 1, "false": 0, "TRUE": 1, "FALSE": 0}.get(e, literal(e))


def _holds(bound, v):
    """Whether v meets `bound` (`name <rel> <literal>`, joined by &&), or None where the bound is not of that form."""
    ok = True
    for part in bound.split("&&"):
        m = re.fullmatch(r"\s*\(?\s*[A-Za-z_][\w.\->\[\]]*\s*(<=|<|>=|>|==|!=)\s*(.+?)\s*\)?\s*", part)
        k = literal(m.group(2)) if m else None
        if k is None:
            return None
        ok = ok and {"<=": v <= k, "<": v < k, ">=": v >= k, ">": v > k, "==": v == k, "!=": v != k}[m.group(1)]
    return ok


def check_return_cites(target, cites, callee, bound):
    """(ok, why, records) for a bound on a callee's result cited at its return statements: every cited line is a
    return in the callee's definition in the program's tree, every return there is cited, and where each returns
    a literal every value meets the bound. A return of anything else is recorded as cited."""
    import from_task
    if not cites:
        return False, "no file:line is cited", []
    recs, path, rng = [], None, None
    for f_, ln in cites:
        got, why = resolve(target, f"{f_}:{ln}")
        if got is None:
            return False, f"{f_}:{ln} does not resolve ({why})", recs
        if path is None:
            path = got[0]
            try:
                rng = from_task.function_by_name(_read(path).split("\n"), callee)
            except SystemExit:
                rng = None
            if not rng:
                return False, f"{os.path.basename(path)} holds no definition of {callee}", recs
        elif got[0] != path:
            return False, f"{f_}:{ln} is in another file than the definition of {callee}", recs
        recs.append({"cite": f"{os.path.relpath(got[0], target.source_tree())}:{got[1]}", "text": got[2][:160]})
    code = _blank_comments(_read(path)).split("\n")
    returns = [i + 1 for i in range(rng[0] - 1, min(rng[1], len(code))) if re.search(r"\breturn\b", code[i])]
    cited = sorted({int(ln) for _, ln in cites})
    name = os.path.basename(path)
    other = [n for n in cited if n not in returns]
    if other:
        return False, f"{name}:{other[0]} is not a return of {callee}", recs
    missing = [n for n in returns if n not in cited]
    if missing:
        return False, f"{callee} also returns at {name}:{missing[0]}, which is not cited", recs
    vals = [_return_value(code[n - 1]) for n in returns]
    if all(v is not None for v in vals):
        held = [_holds(bound, v) for v in vals]
        bad = [(n, v) for n, v, h in zip(returns, vals, held) if h is False]
        if bad:
            return False, f"{callee} returns {bad[0][1]} at {name}:{bad[0][0]}, which {bound} excludes", recs
        if all(held):
            return True, (f"cited: every return of {callee} ({', '.join(r['cite'] for r in recs)}), each a literal "
                          f"within {bound}"), recs
    return True, f"cited: every return of {callee} ({', '.join(r['cite'] for r in recs)})", recs


def check_source_cites(target, cites, name):
    """(ok, why, records): every cited file:line resolves in the program's tree and names `name`."""
    if not cites:
        return False, "no file:line is cited", []
    recs = []
    leaf = re.split(r"->|\.", name)[-1].strip() if name else ""
    for f_, ln in cites:
        got, why = resolve(target, f"{f_}:{ln}")
        if got is None:
            return False, f"{f_}:{ln} does not resolve ({why})", recs
        if leaf and not re.search(r"\b%s\b" % re.escape(leaf), got[2]):
            return False, f"{f_}:{ln} ({got[2][:80]!r}) does not name {leaf}", recs
        recs.append({"cite": f"{os.path.relpath(got[0], target.source_tree())}:{got[1]}", "text": got[2][:160]})
    return True, "cited: " + ", ".join(r["cite"] for r in recs), recs
