#!/usr/bin/env python3
"""local_rewrite.py -- make a local of the function under test the engine's object.

    local_rewrite.py TARGET_DIR FUNCTION NAME [--check]

Rewrites the declaration `T NAME[D];` (or `T NAME;`) in every version file of the target (vul.c,
patched.c, noop.c and every candidate beside them, never a harness) to take the
engine's object from vp_sink_local(), on the same line, and each bare use of NAME in
the function to `(*ext_local_NAME)`, so no line moves. Declared among other declarators
(`T a, NAME[D], b;`), the declarator alone is rewritten (_among). A version whose function does
not declare NAME is left as it is, and one rewritten before is read back as it stands.
A parameter whose stack slot is the object (the sanitizer's 'NAME.addr') is renamed
ext_arg_NAME in the header, and the body opens by copying it into the engine's object:
`T *const ext_local_NAME = (T *)vp_sink_local(); *ext_local_NAME = ext_arg_NAME;`, each use of
NAME in the body becoming `(*ext_local_NAME)`, again with no line moved (_param_rewrite).
Anything the rewrite cannot keep exact is refused and nothing is written: see Refused.
Contract synthesis rewrites the vulnerable module itself (synthesize.take_local), and
differential analysis each candidate before it is judged (run.py).
A function that calls itself has one such local for each activation: the declaration takes
vp_sink_local_push(), and a pointer declared beside it carries `__attribute__((unused, cleanup(vp_sink_local_pop)))`,
which ends the activation's object on every way out of the block. Where the function declares NAME in several
blocks, the one at the report's line is taken, and only its block is rewritten.

    local_rewrite.py TARGET_DIR FUNCTION NAME --global [--check]

An array the module declares at file scope, `[static] T NAME[D];`, is taken alike from
vp_sink_global(): the declaration becomes `void *vp_sink_global(void); typedef T
ext_static_NAME[D];` (ext_global_NAME where it is not static) on the same line, and each
use of NAME in the module becomes `(*(ext_static_NAME *)vp_sink_global())`
(rewrite_global; synthesize.take_global).
"""
from __future__ import annotations
import argparse, glob, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402,F401
sys.path.insert(0, HERE)
import from_task                                                                           # noqa: E402

BASE = r"(?:(?:const|volatile|unsigned|signed|struct|union|enum)\s+)*[A-Za-z_]\w*(?:\s+(?:int|char|long))*"
TYPE = BASE + r"(?:\s*\*+)?"
STORAGE = r"\b(?:static|extern|register|thread_local|_Thread_local)\b"
_DECLARATOR = re.compile(r"\s*\**\s*([A-Za-z_]\w*)\s*(?:\[[^\[\]]*\])*\s*(?:=.*)?", re.S)
# words that may precede a use of the name without declaring it
NOT_TYPES = frozenset({"return", "sizeof", "case", "else", "do", "goto", "_Alignof", "alignof"})
# the form of a function that calls itself: one object for each activation, ended by the cleanup
PUSH_PROTO = "void *vp_sink_local_push(void); void vp_sink_local_pop(const void *); "
PUSH_ATTR = " __attribute__((unused, cleanup(vp_sink_local_pop)))"
_PROTO = r"void \*vp_sink_local(?:_push)?\(void\); (?:void vp_sink_local_pop\(const void \*\); )?"
_CALL = r"vp_sink_local(?:_push)?\(\)"
# the pointer whose cleanup ends the activation, declared alone and among other declarators
_ACT = r"(?: const void \*const ext_local_\w+_act __attribute__\(\(unused, cleanup\(vp_sink_local_pop\)\)\) = ext_local_\w+;)?"
_ACT_AMONG = (r"(?:, \*const ext_local_\w+_act __attribute__\(\(unused, cleanup\(vp_sink_local_pop\)\)\) = "
              r"\([^;()]+? \*\)ext_local_\w+)?")


class Refused(Exception):
    """The rewrite would not keep the program the same; the text says why."""


def _taken(name=r"\w+"):
    """The declaration line rewrite() writes, read back: type, name and dimensions."""
    return re.compile(r"^\s*" + _PROTO + r"(.+?) \(\*const ext_local_(" + name + r")\)"
                      r"((?:\[[^\[\];=]+\])*) = \(\1 \(\*\)\3\)" + _CALL + r";" + _ACT + r"\s*$")


def _taken_among(name=r"\w+"):
    """The declarator rewrite() writes where NAME is declared among others, read back: name, dimensions, type."""
    return re.compile(r"\(\*const ext_local_(" + name + r")\)((?:\[[^\[\];=]+\])+) = "
                      r"\(([^;()]+?) \(\*\)\2\)" + _CALL + _ACT_AMONG + r"(?=\s*[,;])")


def _element(declaration):
    """`T NAME` of a record's `T NAME[D];`: what the versions share, whatever their dimensions."""
    return re.sub(r"\s*(?:\[[^\[\]]*\])+;$", "", declaration)


def _code(line, in_comment):
    """[(text, is_code)] of one line, and whether a block comment is still open after it."""
    out, i, start = [], 0, 0
    while i < len(line):
        if in_comment:
            j = line.find("*/", i)
            if j < 0:
                out.append((line[start:], False))
                return out, True
            i = j + 2
            out.append((line[start:i], False)); start = i; in_comment = False
            continue
        two = line[i:i + 2]
        if two == "/*" or two == "//" or line[i] in "\"'":
            out.append((line[start:i], True)); start = i
            if two == "//":
                out.append((line[i:], False))
                return out, False
            if two == "/*":
                in_comment = True; i += 2
                continue
            q, i = line[i], i + 1
            while i < len(line) and line[i] != q:
                i += 2 if line[i] == "\\" else 1
            i += 1
            out.append((line[start:i], False)); start = i
            continue
        i += 1
    out.append((line[start:], True))
    return out, in_comment


def _among(lines, start, end, name):
    """Where fn declares NAME among other declarators:
    (line, column, end column of `NAME[D]`, T, D, line and column of T), 0-based; else None. Refused
    where NAME's declarator there is not `NAME[D]` on one line, or T names a storage class."""
    codes, in_c = [], False
    for i in range(start - 1, end):
        parts, in_c = _code(lines[i], in_c)
        codes.append("".join(t if c else " " * len(t) for t, c in parts))
    body = "\n".join(codes)

    def at(pos):
        return start - 1 + body.count("\n", 0, pos), pos - (body.rfind("\n", 0, pos) + 1)
    for m in re.finditer(r"(?<![\w.$])(?<!->)" + re.escape(name) + r"\b", body):
        a, b = max(body.rfind(c, 0, m.start()) for c in ";{}") + 1, body.find(";", m.start())
        s = body[a:b] if b >= 0 else ""
        head = re.match(r"\s*(" + BASE + r")\s+(?=[*A-Za-z_])", s)
        if not head or set(head.group(1).split()) & NOT_TYPES:
            continue
        spans, depth, k0 = [], 0, head.end()
        for k in range(head.end(), len(s) + 1):
            ch = s[k] if k < len(s) else ","
            depth += (ch in "([{") - (ch in ")]}")
            if ch == "," and depth == 0:
                spans.append((k0, k)); k0 = k + 1
        got = [_DECLARATOR.fullmatch(s[x:y]) for x, y in spans]
        if len(spans) < 2 or not all(got):
            continue
        x, y = next(sp for sp in spans if sp[0] <= m.start() - a < sp[1])
        if got[spans.index((x, y))].group(1) != name:
            continue                    # a use in another declarator's initializer
        (i, c0), line = at(m.start()), at(m.start())[0] + 1
        own = re.fullmatch(r"(\s*)" + re.escape(name) + r"\s*((?:\[[^\[\];=]+\])+)(\s*)", s[x:y])
        if not own or lines[i][c0:c0 + len(s[x:y].strip())] != s[x:y].strip():
            raise Refused(f"line {line}: {name} is declared as {' '.join(s[x:y].split())[:80]!r} among other "
                          f"declarators, and the rewrite takes only an array with no initializer, `{name}[N]`")
        if re.search(STORAGE, head.group(1)):
            raise Refused(f"line {line}: {name} is not an automatic local")
        ti, tc = at(a + head.start(1))
        return i, c0, c0 + len(s[x:y].strip()), " ".join(head.group(1).split()), own.group(2), ti, tc
    return None


def _blank(lines, start, end):
    """fn's lines with comments, literals and preprocessor lines blanked, column for column."""
    codes, in_c, cont = [], False, False
    for i in range(start - 1, end):
        parts, in_c = _code(lines[i], in_c)
        code = "".join(t if c else " " * len(t) for t, c in parts)
        pre = cont or code.lstrip().startswith("#")
        cont = pre and lines[i].rstrip().endswith("\\")
        codes.append(" " * len(code) if pre else code)
    return codes


def _logical(lines):
    """{line of the module, 0-based: the program's line}, through the module's #line directives."""
    out, n = {}, 1
    for i, l in enumerate(lines):
        m = re.match(r"\s*#\s*(?:line\s+)?(\d+)\b", l)
        if m:
            n = int(m.group(1))
            continue
        out[i] = n
        n += 1
    return out


def _declarations(lines, start, end, name):
    """Each declaration of NAME in fn, in order: [(line of NAME, (line, column) its statement starts at)],
    0-based. One rewrite() wrote counts as the declaration it replaced."""
    body = "\n".join(_blank(lines, start, end))

    def at(pos):
        return start - 1 + body.count("\n", 0, pos), pos - (body.rfind("\n", 0, pos) + 1)
    out = []
    for m in re.finditer(r"(?<![\w.$])(?<!->)(?:\(\*const ext_local_)?" + re.escape(name) + r"\b", body):
        a = max(body.rfind(c, 0, m.start()) for c in ";{}") + 1
        s = body[a:m.start()] + "@"
        head = re.match(r"\s*((?:" + STORAGE[2:-2] + r"\s+)*" + BASE + r")(?:\s*(?=[*@])|\s+(?=[A-Za-z_]))", s)
        if not head or set(head.group(1).split()) & NOT_TYPES:
            continue
        depth, last = 0, head.end()
        for k in range(head.end(), len(s) - 1):
            depth += (s[k] in "([{") - (s[k] in ")]}")
            if s[k] == "," and depth == 0:
                last = k + 1
        if depth or not re.fullmatch(r"(?:\s|\*|\b(?:const|volatile|restrict)\b)*", s[last:-1]):
            continue                    # a use: an argument, an initializer, an expression
        out.append((at(m.start())[0], at(a + head.start(1))))
    return out


def _block_end(lines, start, end, li, col):
    """(line, column) of the brace that closes the block holding (li, col), 0-based; None where fn ends first."""
    depth = 0
    for i, code in enumerate(_blank(lines, start, end), start - 1):
        for c in range(col if i == li else 0, len(code) if i >= li else 0):
            if code[c] == "}":
                if not depth:
                    return i, c
                depth -= 1
            depth += code[c] == "{"
    return None


def _bypassed(lines, start, end, name, lo, hi):
    """Refused where a jump would enter NAME's scope, from its declaration at LO to its block's end at HI,
    past the declaration: the object's cleanup would run with no object taken, and the compiler refuses it."""
    codes = _blank(lines, start, end)
    body = "\n".join(codes)

    def off(p):
        return sum(len(c) + 1 for c in codes[:p[0] - (start - 1)]) + p[1]

    def line(pos):
        return start + body.count("\n", 0, pos)
    a, b = off(lo), off(hi)
    depth, opened, pending = 0, [], False
    for m in re.finditer(r"\bswitch\b|\b(?:case|default)\b|[{}]", body[a:b]):
        w = m.group(0)
        if w == "switch":
            pending = True
        elif w == "{":
            depth += 1
            if pending:
                opened.append(depth)
                pending = False
        elif w == "}":
            if opened and opened[-1] == depth:
                opened.pop()
            depth -= 1
        elif not opened and not pending:
            raise Refused(f"line {line(a + m.start())}: a case label follows {name}'s declaration in its "
                          f"block, and a jump to it would pass the declaration")
    labels = set(re.findall(r"[;{}]\s*([A-Za-z_]\w*)\s*:(?!:)", body[a:b])) - {"default"}
    for seg, base in ((body[:a], 0), (body[b:], b)):
        for m in re.finditer(r"\bgoto\s+([A-Za-z_]\w*)", seg):
            if m.group(1) in labels:
                raise Refused(f"line {line(base + m.start())}: a goto enters the block that declares {name} "
                              f"past its declaration")


def rewrite(text, fn, name, recursive=False, line=None, like=None):
    """(text with NAME taken from vp_sink_local(), uses rewritten), or (text, None) where
    fn does not declare NAME. Raises Refused where the rewrite would not be exact. A
    function that calls itself takes one object for each activation (vp_sink_local_push(),
    ended on every way out of the block by the cleanup of a pointer declared beside it), unless `recursive`
    says the harness keeps it from recursing. Where fn declares NAME in several blocks, the
    one at the program's `line` is taken and only its block is rewritten. `like` is the
    vulnerable module's record, whose block and form another version follows. A version
    rewritten before stands as whoever rewrote it left it."""
    lines = text.split("\n")
    if not from_task.defines_function(lines, fn):
        raise Refused(f"no definition of {fn}")
    start, end, _ = from_task.function_by_name(lines, fn)
    decls = _declarations(lines, start, end, name)

    def read(i, rec):
        at = [j for j, (nl, _) in enumerate(decls) if nl == i]
        if len(decls) > 1 and at:
            rec.update(ordinal=at[0] + 1, of=len(decls))
        if "vp_sink_local_push()" in lines[i]:
            rec["push"] = True
        return text, rec
    back = _taken(re.escape(name))
    for i in range(start - 1, end):
        tk = back.match(lines[i])
        if tk:
            return read(i, {"line": i + 1, "declaration": f"{tk.group(1)} {name}{tk.group(3)};", "uses": 0})
    for i in range(start - 1, end):
        ta = _taken_among(re.escape(name)).search(lines[i])
        if ta:
            return read(i, {"line": i + 1, "declaration": f"{ta.group(3)} {name}{ta.group(2)};", "uses": 0})
    for i in range(start - 1, end):
        tp = _taken_param(re.escape(name)).search(lines[i])
        if tp:
            return text, {"line": i + 1, "declaration": f"{_norm_type(tp.group(1))} {name}", "uses": 0,
                          "param": True}
    got = _param_rewrite(lines, fn, name, start, end)
    if got is not None:
        return got
    use = re.compile(r"(?<![\w.$])(?<!->)" + re.escape(name) + r"\b")
    decl = re.compile(r"^(\s*)(" + TYPE + r")\s+" + re.escape(name)
                      + r"\s*((?:\[[^\[\];=]+\])*)\s*;\s*(?://.*|/\*.*\*/)?\s*$")
    for i, body in _macro_bodies(lines, name):
        if use.search(body):
            raise Refused(f"line {i + 1}: a macro names {name}, and its expansion would not be rewritten")
    selfcall = sum(1 for c in _blank(lines, start, end) if re.search(r"\b" + re.escape(fn) + r"\s*\(", c)) > 1
    push = bool(like.get("push")) if like is not None else selfcall and not recursive
    # the block rewritten: the one the vulnerable module's record names, the one at the report's line,
    # or the only one where each activation takes its own object; else the whole function
    n, k = len(decls), None
    if like is not None and like.get("of") and n:
        if n != like["of"]:
            raise Refused(f"{fn} declares {name} in {n} blocks, the vulnerable module in {like['of']}")
        k = like["ordinal"] - 1
    elif like is None and n > 1 and line is not None:
        logical = _logical(lines)
        k = next((j for j, (nl, _) in enumerate(decls) if logical.get(nl) == line), None)
        if k is None:
            raise Refused(f"{fn} declares {name} in {n} blocks, none of them at the report's line {line}")
    elif push and n == 1:
        k = 0
    hole = "\0" * len(name)
    if k is not None:
        nl, lo = decls[k]
        hi = _block_end(lines, start, end, *lo)
        if hi is None or hi[0] <= nl:
            raise Refused(f"line {nl + 1}: the block that declares {name} closes on the declaration's line")
        if push:
            _bypassed(lines, start, end, name, lo, hi)
        # NAME outside the block is another object's name: out of the rewrite's sight, put back below
        for i in range(start - 1, end):
            a, b = (lo[1] if i == lo[0] else 0), (hi[1] if i == hi[0] else len(lines[i]))
            if i < lo[0] or i > hi[0]:
                a = b = len(lines[i])
            lines[i] = use.sub(hole, lines[i][:a]) + lines[i][a:b] + use.sub(hole, lines[i][b:])
    proto = PUSH_PROTO if push else "void *vp_sink_local(void); "
    call = "vp_sink_local_push()" if push else "vp_sink_local()"
    among = _among(lines, start, end, name)
    if among:
        i, c0, c1, t, dims, ti, tc = among
        act = f", *const ext_local_{name}_act{PUSH_ATTR} = ({t} *)ext_local_{name}" if push else ""
        lines[i] = lines[i][:c0] + f"(*const ext_local_{name}){dims} = ({t} (*){dims}){call}{act}" + lines[i][c1:]
        lines[ti] = lines[ti][:tc] + proto + lines[ti][tc:]
    found, uses, in_c, named = None, [], False, False
    for i in range(start - 1, end):
        parts, in_c = _code(lines[i], in_c)
        if among and i == among[0]:
            if found is not None:
                raise Refused(f"lines {found + 1} and {i + 1} both declare {name}")
            found = i
        code = "".join(t if c else " " * len(t) for t, c in parts)
        if re.search(r"\b" + re.escape(fn) + r"\s*\(", code):
            if named and not recursive and not push:
                raise Refused(f"line {i + 1}: {fn} calls itself, and a run has one object")
            named = True
        if code.lstrip().startswith("#") and use.search(code):
            raise Refused(f"line {i + 1}: a preprocessor line names {name}")
        m = decl.match(lines[i])
        if m and use.search(code) and m.group(2).split()[0] not in NOT_TYPES:
            if found is not None:
                raise Refused(f"lines {found + 1} and {i + 1} both declare {name}")
            if re.search(STORAGE, m.group(2)):
                raise Refused(f"line {i + 1}: {name} is not an automatic local")
            found, parts_decl = i, m
            continue
        for mm in use.finditer(code):
            before = code[:mm.start()].rstrip()
            prev = re.search(r"([A-Za-z_]\w*|\S)\s*$", before)
            prev = prev.group(1) if prev else ""
            star = re.search(r"([A-Za-z_]\w*)\s*\*+\s*$", before)
            if (re.fullmatch(r"[A-Za-z_]\w*", prev) and prev not in NOT_TYPES) or (
                    prev == "*" and star and star.group(1) not in NOT_TYPES):
                if found is not None:
                    raise Refused(f"line {i + 1}: {name} is declared or shadowed here")
                raise Refused(f"line {i + 1}: {name} is declared as {' '.join(lines[i].split())[:80]!r}, "
                              f"and the rewrite takes only an array or an object declared alone with no "
                              f"initializer, `T {name}[N];` or `T {name};`")
        if use.search(code):
            if found is None:
                raise Refused(f"line {i + 1}: {name} is used before its declaration")
            uses.append((i, parts))
    if found is None:
        return text, None
    ptr = f"ext_local_{name}"
    if among:
        t, dims = among[3], among[4]
    else:
        indent, t, dims = parts_decl.group(1), " ".join(parts_decl.group(2).split()), parts_decl.group(3)
        act = f" const void *const {ptr}_act{PUSH_ATTR} = {ptr};" if push else ""
        lines[found] = f"{indent}{proto}{t} (*const {ptr}){dims} = ({t} (*){dims}){call};{act}"
    for i, parts in uses:
        lines[i] = "".join(use.sub(f"(*{ptr})", s) if c else s for s, c in parts)
    rec = {"line": found + 1, "declaration": f"{t} {name}{dims};", "uses": len(uses)}
    if k is not None and n > 1:
        rec.update(ordinal=k + 1, of=n)
    if push:
        rec["push"] = True
    return "\n".join(lines).replace(hole, name), rec


def _macro_bodies(lines, name):
    """(line, body) of each #define whose body could name the local: a function-like macro whose parameter is
    `name` names the parameter, not the local (IS_UTF8(str) beside the local str), so its body is
    skipped; continuation lines are joined, so a name on a continued line is still found."""
    out, i = [], 0
    while i < len(lines):
        if not re.match(r"\s*#\s*define\b", lines[i]):
            i += 1
            continue
        at, text = i, lines[i]
        while text.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            text = text.rstrip()[:-1] + " " + lines[i]
        i += 1
        m = re.match(r"\s*#\s*define\s+([A-Za-z_]\w*)(\(([^)]*)\))?(.*)$", text, re.S)
        if not m:
            continue
        params = [x.strip() for x in m.group(3).split(",")] if m.group(2) else []
        if name not in params:
            out.append((at, m.group(4)))
    return out


def _norm_type(t):
    """A type written alike whatever its spacing: `const guint8 *` and `const guint8*`."""
    return re.sub(r"\s*\*", "*", " ".join(t.split()))


def _taken_param(name=r"\w+"):
    """The parameter form rewrite() writes, read back: the parameter's type (group 1) and name."""
    return re.compile(r"(?<![\w*])" + _PT + r"\s*\*\s*const ext_local_(" + name + r")\s*=\s*\(\s*\1\s*\*\s*\)\s*"
                      r"vp_sink_local\(\);\s*\*ext_local_\2\s*=\s*ext_arg_\2;")


def _param_rewrite(lines, fn, name, start, end):
    """(text, record) with parameter NAME of fn taken from vp_sink_local(), or None where fn has
    no parameter NAME. The header renames it ext_arg_NAME, the line of the body's opening brace
    copies it into the engine's object after the brace, and each use in the body reads it there.
    Refused where the parameter is not a scalar or pointer declared on its own."""
    b = next((i for i in range(start - 1, end) if "{" in lines[i]), None)
    if b is None:
        return None
    head = "\n".join(lines[start - 1:b + 1])
    m = re.search(r"\b" + re.escape(fn) + r"\s*\(", head)
    if not m:
        return None
    depth, j = 1, m.end()
    while j < len(head) and depth:
        depth += {"(": 1, ")": -1}.get(head[j], 0)
        j += 1
    plist = head[m.end():j - 1]
    one = re.compile(r"(?<![\w$])" + re.escape(name) + r"(?=\s*$)")
    decls = [d for d in plist.split(",") if one.search(d.strip())]
    if not decls:
        return None
    decl = " ".join(decls[0].split())
    if "(" in decl or "[" in decl:
        raise Refused(f"parameter {name} is declared as {decl!r}; the rewrite takes a scalar or "
                      f"pointer parameter declared on its own")
    t = decl[:decl.rfind(name)].strip()
    if not t or t in ("register",):
        raise Refused(f"parameter {name} has no type the rewrite can name ({decl!r})")
    tn = _norm_type(t)
    pos = [k for k, d in enumerate(plist.split(",")) if one.search(d.strip())][0]
    parts = plist.split(",")
    parts[pos] = one.sub("ext_arg_" + name, parts[pos].rstrip()) + parts[pos][len(parts[pos].rstrip()):]
    head2 = head[:m.end()] + ",".join(parts) + head[j - 1:]
    brace = head2.find("{", m.end() + len(",".join(parts)))
    ptr = f"ext_local_{name}"
    head2 = (head2[:brace + 1] + f" {tn} *const {ptr} = ({tn} *)vp_sink_local(); *{ptr} = ext_arg_{name};"
             + head2[brace + 1:])
    new_head = head2.split("\n")
    if len(new_head) != b - start + 2:
        raise Refused(f"the header of {fn} could not be rewritten in place")
    out = lines[:start - 1] + new_head + lines[b + 1:]
    out[start - 1] = "void *vp_sink_local(void); " + out[start - 1]
    use = re.compile(r"(?<![\w.$])(?<!->)" + re.escape(name) + r"\b")
    uses, in_c = 0, False
    for i in range(start - 1, end):
        parts_i, in_c = _code(out[i], in_c)
        if i < b:
            continue
        new_i = []
        for seg, is_code in parts_i:
            if is_code and i == b:
                # the brace line: only what follows the copy is the body's own text
                k = seg.find(f"*{ptr} = ext_arg_{name};")
                if k >= 0:
                    head_seg, tail_seg = seg[:k + len(f"*{ptr} = ext_arg_{name};")], seg[k + len(f"*{ptr} = ext_arg_{name};"):]
                    n2 = len(use.findall(tail_seg))
                    uses += n2
                    new_i.append(head_seg + use.sub(f"(*{ptr})", tail_seg))
                    continue
            if is_code:
                uses += len(use.findall(seg))
                new_i.append(use.sub(f"(*{ptr})", seg))
            else:
                new_i.append(seg)
        out[i] = "".join(new_i)
    return "\n".join(out), {"line": b + 1, "declaration": f"{tn} {name}", "uses": uses, "param": True}


_UNDO_DECL = re.compile(r"\b([A-Za-z_][\w ]*?)\s*\(\*const ext_local_(\w+)\)((?:\[[^\[\];=]+\])*) = "
                        r"[^;]*?" + _CALL + r"\)?;" + _ACT)
_UNDO_GLOBAL = re.compile(r"void \*vp_sink_global\(void\); typedef (.+?) ext_(static|global)_(\w+)"
                          r"((?:\[[^\[\];=]+\])+);")
_GLOBAL_USE = re.compile(r"\(\*\(ext_(?:static|global)_(\w+) \*\)vp_sink_global\(\)\)")
_UNDO_NOISE = re.compile(r"void \*vp_sink_local(?:_push)?\(void\); ?(?:void vp_sink_local_pop\(const void \*\); ?)?"
                         r"|(?:void )?\w*local_size\((?:unsigned long|sizeof[^;]*)\); ?")
# forms the targets carry beside the array form above (local_rewrite never writes them):
# a pointer local NAME (`void *vp_sink_local(void); char *fontfname = (char *)vp_sink_local();`,
# uses unchanged), a pointer local ext_local_NAME (`char *const ext_local_fname = (char *)
# vp_sink_local();`, uses ext_local_NAME), and a parameter NAME renamed ext_arg_NAME whose value the
# object holds (`const guint8 **const ext_local_key = (const guint8 **)vp_sink_local();
# *ext_local_key = ext_arg_key;`, uses (*ext_local_NAME))
_PT = r"([A-Za-z_][\w ]*?(?:\s*\*)*?)"
_UNDO_PTR = re.compile(r"void \*vp_sink_local\(void\); " + _PT + r"\s*\*\s*(\w+)\s*=\s*\(\s*\1\s*\*\s*\)\s*"
                       r"vp_sink_local\(\);")
_UNDO_PTR_EXT = re.compile(r"(?<![,&\w]\s)" + _PT + r"\s*\*\s*const ext_local_(\w+)\s*=\s*\(\s*\1\s*\*\s*\)\s*"
                           r"vp_sink_local\(\);")
_UNDO_PARAM = re.compile(r" ?" + _PT + r"\s*\*\s*const ext_local_(\w+)\s*=\s*\(\s*\1\s*\*\s*\)\s*vp_sink_local"
                         r"\(\);\s*\*ext_local_\2\s*=\s*ext_arg_\2;")


def _program_decl(program, fn, name):
    """The program's own declaration of NAME in fn's definition (or the whole text), on one line, or None."""
    import boundary
    d = boundary.definition(program, fn) if fn else None
    body = program[d[0]:d[1]] if d else program
    m = re.search(r"(?:^|[;{}])\s*((?!(?:return|sizeof|case|else|do|goto)\b)" + TYPE + r"(?:\s+[A-Za-z_]\w*)*?"
                  r"[\s*]+" + re.escape(name) + r"\s*(?:\[[^;{}]*\])*\s*(?:=[^;{}]*)?;)", boundary._strip(body))
    return " ".join(body[m.start(1):m.end(1)].split()) if m else None


def _undo_pointers(text, program, fn, names):
    """The pointer and parameter forms (above) undone; the pointer forms need the program's own text."""
    params = []

    def param(m):
        params.append(m.group(2))
        return ""
    text = _UNDO_PARAM.sub(param, text)
    for n in params:
        names.append(n)
        text = re.sub(r"\(\*ext_local_" + re.escape(n) + r"\)|\bext_arg_" + re.escape(n) + r"\b", n, text)
    if program is None:
        return text

    def pdecl(m):
        d = _program_decl(program, fn, m.group(2))
        if d is None:
            return m.group(0)
        names.append(m.group(2))
        return d
    text = _UNDO_PTR.sub(pdecl, text)
    ext = []

    def edecl(m):
        d = _program_decl(program, fn, m.group(2))
        if d is None:
            return m.group(0)
        ext.append(m.group(2))
        return d
    text = _UNDO_PTR_EXT.sub(edecl, text)
    for n in ext:
        names.append(n)
        text = re.sub(r"\bext_local_" + re.escape(n) + r"\b", n, text)
    return text


def undo(text, program=None, fn=None):
    """`text` with each local taken from vp_sink_local() declared as the program declares
    it again (`T NAME[D];` or `T NAME;`, uses back to NAME), on the same lines; also reads the forms earlier
    rewrites left (a trailing h_local_size(sizeof ...)), and the pointer and parameter forms the
    targets carry (_undo_pointers; a pointer local takes the declaration of the program's own text,
    `program`, in its function `fn`). The names restored, in order."""
    names = []

    def decl(m):
        names.append(m.group(2))
        return f"{' '.join(m.group(1).split())} {m.group(2)}{m.group(3)};"
    text = _UNDO_DECL.sub(decl, text)

    def gdecl(m):
        names.append(m.group(3))
        return f"{'static ' if m.group(2) == 'static' else ''}{m.group(1)} {m.group(3)}{m.group(4)};"
    text = _GLOBAL_USE.sub(r"\1", _UNDO_GLOBAL.sub(gdecl, text))

    def among(m):
        names.append(m.group(1))
        return m.group(1) + m.group(2)
    text = _taken_among().sub(among, text)
    for n in names:
        text = re.sub(r"\(\*ext_local_" + re.escape(n) + r"\)", n, text)
    text = _undo_pointers(text, program, fn, names)
    return (_UNDO_NOISE.sub("", text) if names else text), names


def module_column(path, line, column):
    """The report's `column` at the program's `line`, on that line of the module `path` as a rewrite left it."""
    if not (line and column) or not os.path.exists(path):
        return column
    with open(path, errors="replace") as fh:
        new = fh.read().split("\n")
    old = undo("\n".join(new))[0].split("\n")
    if len(old) != len(new):
        return column
    hits, n = [], 1
    for a, b in zip(old, new):
        m = re.match(r"\s*#\s*(?:line\s+)?(\d+)\b", b)
        if m:
            n = int(m.group(1))
            continue
        if n == int(line) and a != b:
            hits.append((a, b))
        n += 1
    if len(hits) != 1:
        return column
    import difflib
    for tag, i1, i2, j1, _ in difflib.SequenceMatcher(None, *hits[0], autojunk=False).get_opcodes():
        if tag == "equal" and i1 < column <= i2:
            return column - i1 + j1
    return column


_TAKEN_DIMS = re.compile(r"\(\*const ext_local_(\w+)\)((?:\[[^\[\];=]+\])+)\s*=[^;]*" + _CALL)
_TAKEN_GLOBAL_DIMS = re.compile(r"vp_sink_global\(void\); typedef .+? ext_(?:static|global)_(\w+)((?:\[[^\[\];=]+\])+);")


def resized(vul_text, cand_text):
    """(name, vulnerable dims, candidate dims) where the candidate declares a local the engine's
    object stands for with other dimensions than the vulnerable module (a patch that grows
    buf from DBL_DIG * 4 + 10 to + 20), in any rewritten form; else None. The object, and M on
    it, are the vulnerable module's, so such a candidate is not judged on it."""
    def dims(t):
        return {m.group(1): " ".join(m.group(2).split())
                for m in list(_TAKEN_DIMS.finditer(t)) + list(_TAKEN_GLOBAL_DIMS.finditer(t))}
    v, c = dims(vul_text), dims(cand_text)
    for n in sorted(set(v) & set(c)):
        if v[n] != c[n]:
            return n, v[n], c[n]
    return None


def _taken_global(name=r"\w+"):
    """The file-scope declaration rewrite_global() writes, read back: type, static or not, name and dimensions."""
    return re.compile(r"^\s*void \*vp_sink_global\(void\); typedef (.+?) ext_(static|global)_(" + name
                      + r")((?:\[[^\[\];=]+\])+);\s*(?://.*|/\*.*\*/)?\s*$")


def global_use(name, static=True):
    """The expression rewrite_global() puts in place of each use of NAME."""
    return f"(*(ext_{'static' if static else 'global'}_{name} *)vp_sink_global())"


def rewrite_global(text, name):
    """(text with the file-scope array NAME taken from vp_sink_global(), each use in the module
    rewritten), or (text, None) where the module declares no NAME at file scope. Raises Refused
    where the rewrite would not be exact. A module rewritten before stands as it is."""
    lines = text.split("\n")
    back = _taken_global(re.escape(name))
    for i, l in enumerate(lines):
        tk = back.match(l)
        if tk:
            st = "static " if tk.group(2) == "static" else ""
            return text, {"line": i + 1, "declaration": f"{st}{tk.group(1)} {name}{tk.group(4)};", "uses": 0}
    use = re.compile(r"(?<![\w.$])(?<!->)" + re.escape(name) + r"\b")
    decl = re.compile(r"^(\s*)(static\s+)?(" + TYPE + r")\s+" + re.escape(name)
                      + r"\s*((?:\[[^\[\];=]+\])+)\s*;(\s*(?://.*|/\*.*\*/)?\s*)$")
    found, uses, in_c, stack, head = None, [], False, [], ""
    for i, l in enumerate(lines):
        parts, in_c = _code(l, in_c)
        code = "".join(t if c else " " * len(t) for t, c in parts)
        if code.lstrip().startswith("#"):
            if use.search(code):
                raise Refused(f"line {i + 1}: a preprocessor line names {name}, and its expansion would not be rewritten")
            continue
        m = decl.match(l) if not stack else None
        if m and use.search(code):
            if found is not None:
                raise Refused(f"lines {found + 1} and {i + 1} both declare {name}")
            if re.search(STORAGE, m.group(3)):
                raise Refused(f"line {i + 1}: {name} is declared {' '.join(m.group(3).split())!r}, not defined here")
            found, parts_decl, head = i, m, ""
            continue
        starts, keep = {mm.start() for mm in use.finditer(code)}, []
        for k, ch in enumerate(code + "\n"):
            if k in starts:
                before = code[:k].rstrip()
                prev = re.search(r"([A-Za-z_]\w*|\S)\s*$", before)
                prev = prev.group(1) if prev else ""
                star = re.search(r"([A-Za-z_]\w*)\s*\*+\s*$", before)
                if (re.fullmatch(r"[A-Za-z_]\w*", prev) and prev not in NOT_TYPES) or (
                        prev == "*" and star and star.group(1) not in NOT_TYPES):
                    if stack and not any(stack):
                        continue                    # a member of a struct or union, another name
                    if not stack:
                        raise Refused(f"line {i + 1}: {name} is declared as {' '.join(l.split())[:80]!r}, and the "
                                      f"rewrite takes only an array declared alone with no initializer, "
                                      f"`[static] T {name}[N];`")
                    raise Refused(f"line {i + 1}: {name} is declared or shadowed here")
                if not any(stack):
                    raise Refused(f"line {i + 1}: {name} is used outside a function's body, where a call "
                                  f"cannot stand ({' '.join(l.split())[:80]!r})")
                if found is None:
                    raise Refused(f"line {i + 1}: {name} is used before its declaration at file scope")
                keep.append(k)
            if ch == "{":
                # a function's body opens where the text at file scope before it ends a parameter list
                stack.append(not stack and bool(re.search(r"\)\s*$", head)) and "=" not in head)
                head = ""
            elif ch == "}":
                if stack:
                    stack.pop()
                head = ""
            elif not stack:
                head = "" if ch == ";" else head + ch
        if keep:
            uses.append((i, keep))
    if found is None:
        return text, None
    indent, st, t, dims = (parts_decl.group(1), bool(parts_decl.group(2)),
                           " ".join(parts_decl.group(3).split()), parts_decl.group(4))
    lines[found] = (f"{indent}void *vp_sink_global(void); typedef {t} ext_{'static' if st else 'global'}_{name}{dims};"
                    + parts_decl.group(5))
    rep = global_use(name, st)
    for i, keep in uses:
        for k in reversed(keep):
            lines[i] = lines[i][:k] + rep + lines[i][k + len(name):]
    return "\n".join(lines), {"line": found + 1, "declaration": f"{'static ' if st else ''}{t} {name}{dims};",
                              "uses": len(uses)}


def rewrite_global_versions(tdir, name, write=True, only=None):
    """rewrite_global on every version file alike, or on none; with `only`, the vulnerable module and
    the versions it names. {file: record or None where the version declares no NAME}. Refused where
    the vulnerable module does not declare it, a header beside the module names it, or a version
    declares it with another element type; other dimensions stay that version's own."""
    files = version_files(tdir)
    vul = from_task.module_path(tdir)
    if vul not in files:
        raise Refused(f"no vulnerable module in {tdir}")
    if vul.endswith(".cpp"):
        raise Refused("a C++ module: a declaration of vp_sink_global would not have C linkage")
    use = re.compile(r"(?<![\w.$])(?<!->)" + re.escape(name) + r"\b")
    for h in sorted(glob.glob(os.path.join(tdir, "*.h"))):
        with open(h, errors="replace") as fh:
            in_c = False
            for ln in fh.read().split("\n"):
                parts, in_c = _code(ln, in_c)
                if use.search("".join(t if c else " " * len(t) for t, c in parts)):
                    raise Refused(f"{os.path.basename(h)} names {name}, and only the module is rewritten")
    if only is not None:
        files = [f for f in files if f == vul or os.path.basename(f) in only]
    done = {}
    for f in files:
        with open(f) as fh:
            text = fh.read()
        try:
            new, rec = rewrite_global(text, name)
        except Refused as e:
            raise Refused(f"{os.path.basename(f)}: {e}")
        if new.count("\n") != text.count("\n"):
            raise Refused(f"{os.path.basename(f)}: the rewrite moved a line")
        done[f] = (new, rec, new != text)
    want = (done[vul][1] or {}).get("declaration")
    if want is None:
        raise Refused(f"{os.path.basename(vul)} declares no array {name} at file scope")
    for f, (_, rec, changed) in done.items():
        if changed and _element(rec["declaration"]) != _element(want):
            raise Refused(f"{os.path.basename(f)} declares {rec['declaration']!r}, "
                          f"the vulnerable module {want!r}")
    if write:
        for f, (new, _, changed) in done.items():
            if changed:
                with open(f, "w") as fh:
                    fh.write(new)
    return {os.path.basename(f): rec for f, (_, rec, _) in done.items()}


def taken_global(tdir):
    """The file-scope array the vulnerable module takes from vp_sink_global() (rewrite_global), or None."""
    try:
        with open(from_task.module_path(tdir)) as fh:
            lines = fh.read().split("\n")
    except (OSError, SystemExit):
        return None
    return next((m.group(3) for m in map(_taken_global().match, lines) if m), None)


def version_files(tdir):
    """Every version of the module in the target directory: the vulnerable one, the
    patched one, the no-op and the candidates, never a harness."""
    return sorted(f for f in glob.glob(os.path.join(tdir, "*.c")) + glob.glob(os.path.join(tdir, "*.cpp"))
                  if not os.path.basename(f).startswith("harness"))


def rewrite_versions(tdir, fn, name, write=True, recursive=False, only=None, line=None):
    """Rewrite every version file alike, or none; with `only`, the vulnerable module and
    the versions it names. {file: record or None where the version does not declare
    NAME}. `line` is the report's line for NAME, which says which block's where the vulnerable
    module declares it in several; the other versions follow the vulnerable module's record (rewrite).
    Refused where the vulnerable module does not declare it, or a version declares
    it with another element type. One that declares it with other dimensions keeps them: its
    own harness carries its object (run.py; LOCAL_OBJECT_RESIZED where it has none). A version
    already rewritten stands as whoever rewrote it left it: it is neither written nor compared again."""
    files = version_files(tdir)
    vul = from_task.module_path(tdir)
    if vul not in files:
        raise Refused(f"no vulnerable module in {tdir}")
    if vul.endswith(".cpp"):
        raise Refused("a C++ module: a block-scope declaration of vp_sink_local would not have C linkage")
    if only is not None:
        files = [f for f in files if f == vul or os.path.basename(f) in only]
    done = {}
    for f in sorted(files, key=lambda f: f != vul):             # the vulnerable module first
        with open(f) as fh:
            text = fh.read()
        try:
            new, rec = (rewrite(text, fn, name, recursive, line=line) if f == vul else
                        rewrite(text, fn, name, recursive, like=done[vul][1] or {}))
        except Refused as e:
            raise Refused(f"{os.path.basename(f)}: {e}")
        if new.count("\n") != text.count("\n"):
            raise Refused(f"{os.path.basename(f)}: the rewrite moved a line")
        done[f] = (new, rec, new != text)
    want = (done[vul][1] or {}).get("declaration")
    if want is None:
        raise Refused(f"{os.path.basename(vul)}: {fn} declares no local {name}")
    for f, (_, rec, changed) in done.items():
        if changed and _element(rec["declaration"]) != _element(want):
            raise Refused(f"{os.path.basename(f)} declares {rec['declaration']!r}, "
                          f"the vulnerable module {want!r}")
    if write:
        for f, (new, _, changed) in done.items():
            if changed:
                with open(f, "w") as fh:
                    fh.write(new)
    return {os.path.basename(f): done[f][1] for f in files}


def taken(tdir, fn):
    """The local of fn the vulnerable module takes from vp_sink_local() (rewrite), or None."""
    try:
        with open(from_task.module_path(tdir)) as fh:
            lines = fh.read().split("\n")
        start, end, _ = from_task.function_by_name(lines, fn)
    except (OSError, SystemExit):           # no module, or no definition rewrite() could have read
        return None
    return next((m.group(2) for m in map(_taken().match, lines[start - 1:end]) if m),
                next((m.group(2) for m in map(_taken_param().search, lines[start - 1:end]) if m),
                     next((m.group(1) for m in map(_taken_among().search, lines[start - 1:end]) if m), None)))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("target_dir")
    ap.add_argument("function")
    ap.add_argument("name")
    ap.add_argument("--check", action="store_true", help="say what would change, write nothing")
    ap.add_argument("--recursive", action="store_true",
                    help="rewrite a function that calls itself; the harness must keep it from recursing")
    ap.add_argument("--line", type=int, help="the program's line that declares NAME, where several blocks do")
    ap.add_argument("--global", dest="file_scope", action="store_true",
                    help="NAME is an array the module declares at file scope")
    a = ap.parse_args()
    try:
        got = (rewrite_global_versions(a.target_dir, a.name, write=not a.check) if a.file_scope else
               rewrite_versions(a.target_dir, a.function, a.name, write=not a.check, recursive=a.recursive,
                                line=a.line))
    except Refused as e:
        print(f"LOCAL_NOT_REWRITTEN: {e}")
        return 1
    for f, rec in got.items():
        print(f"  {f}: " + (f"line {rec['line']}, {rec['uses']} use(s)" if rec else f"declares no {a.name}, left as is"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
