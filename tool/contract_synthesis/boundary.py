"""boundary.py -- close the analyzed module over the program's own code inside the boundary.

The boundary holds F and every callee whose result the vulnerable access's address depends on
(the slice's index calls; a call that only guards the access stays outside), every function
the carved pre-state points to, and, inside an appended definition, every callee its return
value depends on. Inside it the program's real
definition runs, never a stub: a callee the module does not
define is looked up in the program's source tree and its definition, with the static helpers
of its file that it calls, is appended to the module behind a #line directive, so reported
lines stay the callee's own. The same text is appended to every candidate, so the versions
differ only where the candidates do. Pointer-returning and void callees stay outside, where
the run on the PoC's recorded results are replayed.

    close(target) -> {"appended": [...], "missing": [...], "files": [...]}
"""
from __future__ import annotations
import os, re, subprocess

MARK = "/* vp boundary: the program's own definitions inside the analysis boundary */"
# Rounds of closing over the appended code, and the most functions appended.
ROUNDS, MAX_FUNCS = 4, 40
SKIP = ("llvm.", "vp_", "klee_", "__", "shim_")
_DECLARE = re.compile(r'^declare\b[^@]*?\b(i\d+)\s+@([\w.$]+)\(', re.M)
_CALL = re.compile(r'call\s+[^@]*@([\w.$]+)\(')


def _ir(target, src):
    import vp_layout as L
    r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-O0", "-g", "-w", *target.cflags,
                        f"-I{L.klee_include()}", src, "-o", "-"], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(next((ln for ln in r.stderr.splitlines() if "error" in ln), r.stderr[-200:]))
    return r.stdout


_DEFINE = re.compile(r'^define\b[^@]*@([\w.$]+)\(')
_USED_CALL = re.compile(r'^\s*(%[\w.$]+)\s*=\s*(?:tail\s+)?call\s+[^@]*?\b(i\d+)\s+(?:\([^)]*\)\s*)?@([\w.$]+)\(')


def _bodies(ll):
    out, cur = {}, None
    for line in ll.split("\n"):
        m = _DEFINE.match(line)
        if m:
            cur = m.group(1)
            out[cur] = []
        elif cur is not None:
            if line.startswith("}"):
                cur = None
            else:
                out[cur].append(line)
    return out


def carved_functions(target):
    """The program's functions the carve's pointer words name (capture.name_functions)."""
    import json
    try:
        with open(os.path.join(target.directory, "carve.json")) as fh:
            d = json.load(fh)
        # the report's object is data: a function word inside it belongs to some other object
        # sharing its allocation (a suballocator chunk), which F does not call through
        regions = [r for r in d.get("regions") or [] if r.get("id") != d.get("target_region")]
    except (OSError, ValueError, AttributeError, TypeError):
        return []
    return sorted({f["function"] for r in regions for f in r.get("functions") or [] if f.get("function")})


def _carve_doc(target):
    import json
    try:
        with open(os.path.join(target.directory, "carve.json")) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


_LOAD_LAST = re.compile(r"load (?:volatile )?.*\s(%[\w.$-]+|@[\w.$-]+)(?:, align \d+)?\s*$")


def _stored(lines, slot):
    """The SSA values stored to local `slot` (a function pointer's type has commas and
    %-names, so the operands are told from the types by their names)."""
    out = []
    for ln in lines:
        t = re.sub(r",?\s*!dbg ![0-9]+|, align \d+", "", ln.strip())
        if not t.startswith("store "):
            continue
        vals = [x for x in re.findall(r"%[\w.$-]+", t) if not re.match(r"%(struct|union|class)\.", x)]
        if len(vals) == 2 and vals[1] == slot:
            out.append(vals[0])
    return out


def called_through(ll, target):
    """The carved functions F calls through a pointer it loads from the carved state
    ((*swap_ext_in)(..) with swap_ext_in = backend->debug_swap.swap_ext_in): the
    word each indirect call's callee is loaded from, located in the carve, names it."""
    d = _carve_doc(target)
    if not d:
        return []
    try:
        import slice as vp_slice, materialize as M
        ssa = vp_slice.ssa_form(ll)
        params, lines, _t = vp_slice._function(ssa, target.function)
        if lines is None:
            return []
        defs, lay, carve = M.defs_of(lines), M.Layout(M.parse_structs(ssa)), M.Carve(d, target.directory)
        fns = M._functions(ssa)
    except Exception:
        return []
    named = {(int(r["id"]), int(f["off"])): f["function"] for r in d.get("regions") or []
             for f in r.get("functions") or [] if f.get("function")}
    out = []
    for ln in lines:
        m = re.search(r"\bcall [^@%(]*(?:\([^)]*\)\*?\s*)?(%[\w.$-]+)\(", ln)
        if not m:
            continue
        v = m.group(1)
        for _ in range(4):
            c = re.match(r"bitcast \S+\*? (%[\w.$-]+) to", M._rhs(defs, v))
            if not c:
                break
            v = c.group(1)
        # a function pointer's type has spaces and commas (void (%struct.bfd*, i8*)*), which
        # carvecrit._LOAD does not take: the address is the last operand
        lm = _LOAD_LAST.match(M._rhs(defs, v))
        if lm and M._rhs(defs, lm.group(1)).startswith("alloca "):
            # kept in F's own local first (a const local): the one value stored there
            st = _stored(lines, lm.group(1))
            lm = _LOAD_LAST.match(M._rhs(defs, st[0])) if len(st) == 1 else None
        if not lm:
            continue
        try:
            # through F's own locals too (a const local holding the table, then the word)
            r, o = M._locate(fns, lay, carve, target.function, lm.group(1), None)
        except Exception:
            continue
        f = named.get((int(r), int(o))) if not isinstance(r, str) else None
        if f and f not in out:
            out.append(f)
    return out


def neighbours(target):
    """{function: the other functions the carved region holding its word names}: which file
    defines a function several files define is told by the company it keeps."""
    d = _carve_doc(target) or {}
    out = {}
    for r in d.get("regions") or []:
        fs = {f["function"] for f in r.get("functions") or [] if f.get("function")}
        for f in fs:
            out.setdefault(f, set()).update(fs - {f})
    return out


def slice_callees(ll, target, appended):
    """Callees the module does not define on which the boundary depends: those the vulnerable
    access's address depends on in F, those an appended definition's return value depends on,
    and those the carved pre-state points to."""
    import slice as vp_slice
    rep = target.report or {}
    fr = rep.get("frame") or []
    line = fr[3] if len(fr) > 3 else None
    write = (rep.get("access") or "").startswith("WRITE")
    defined = set(_bodies(ll))
    want = set()
    if line is not None:
        sl = vp_slice.analyse(ll, target.function, line, write, [n for _t, n in target.params])
        if sl is not None:
            want |= set(sl["input"].get("index_calls") or [])
    # a function the carved pre-state points to is called through that pointer
    want |= set(carved_functions(target))
    ssa = vp_slice.ssa_form(ll)
    for g in appended:
        params, lines, _types = vp_slice._function(ssa, g)
        if lines is None:
            continue
        defs, _blocks = vp_slice._defs(lines)
        for ln in lines:
            m = re.match(r"\s*ret\s+\S+\s+(%[\w.$-]+)", ln)
            if m:
                want |= {c for c, _a in vp_slice.backward(defs, params, m.group(1))["calls"]}
    # what F calls through first: the cap must not go to entries of a table F never calls
    first = [g for g in called_through(ll, target) if g in want]
    return first + sorted(g for g in want if g not in defined and not g.startswith(SKIP)
                          and g not in first)


def _strip(text):
    """The text with comments and string and character literals blanked, offsets kept."""
    out, i, n = list(text), 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out[i:j] = [ch if ch == "\n" else " " for ch in text[i:j]]
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out[i + 1:j] = " " * (j - i - 1)
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _past_directives(s, k):
    """The offset of the first non-blank character at or after `k` that is not a preprocessor line; a `#if 0` block
    there is skipped to its `#else` or `#endif`, so a body written as `sig #if 0 {old} #else {live} #endif` (FLAC's
    bitreader.c) is read at its live branch."""
    n = len(s)
    while True:
        while k < n and s[k].isspace():
            k += 1
        if k >= n or s[k] != "#":
            return k
        e = s.find("\n", k)
        e = n if e < 0 else e
        line = s[k:e]
        k = e
        if re.match(r"#\s*if\s+0\b", line):
            depth = 1
            while depth and k < n:
                e = s.find("\n", k + 1)
                e = n if e < 0 else e
                d = s[k + 1:e].strip()
                k = e
                if re.match(r"#\s*if(?:n?def)?\b", d):
                    depth += 1
                elif re.match(r"#\s*endif\b", d):
                    depth -= 1
                elif depth == 1 and re.match(r"#\s*el(?:se|if)\b", d):
                    depth = 0


def definition(text, name):
    """(start, end) of the definition of `name` in a C file's text, or None. The start is the
    beginning of the line holding its return type."""
    s = _strip(text)
    for m in re.finditer(r'\b%s\s*\(' % re.escape(name), s):
        depth, j = 0, m.end() - 1
        while j < len(s):
            depth += {"(": 1, ")": -1}.get(s[j], 0)
            j += 1
            if depth == 0:
                break
        k = _past_directives(s, j)
        if k >= len(s) or s[k] != "{":
            continue
        line0 = s.rfind("\n", 0, m.start()) + 1
        head = s[line0:m.start()].strip()
        if not head:                                  # the return type is on the line above
            prev = s.rfind("\n", 0, max(0, line0 - 1)) + 1
            head, line0 = s[prev:line0].strip(), prev
        if not head or head.endswith((";", "}", ")")) or "=" in head:
            continue
        depth, e = 0, k
        while e < len(s):
            depth += {"{": 1, "}": -1}.get(s[e], 0)
            e += 1
            if depth == 0:
                return line0, e
    return None


def _project_files(target):
    tree = target.source_tree()
    if not tree:
        return []
    rel = (target.source_file or "").split("/")
    proj = os.path.join(tree, *rel[:2]) if len(rel) >= 2 else tree
    out = []
    for base, dirs, files in os.walk(proj, followlinks=False):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("tests", "test", "fuzz", "fuzzing")]
        out += [os.path.join(base, f) for f in files if f.endswith(".c")]
    return sorted(out)


def _find(files, name, own, hint=()):
    """(path, text, (start, end)) of the one project file defining `name`, F's own file aside."""
    hits = []
    for p in files:
        if os.path.basename(p) == own:
            continue
        try:
            t = open(p, errors="replace").read()
        except OSError:
            continue
        if name not in t:
            continue
        d = definition(t, name)
        if d:
            hits.append((p, t, d))
    return hits[0] if len(hits) == 1 else _by_company(hits, hint)


def _by_company(hits, hint):
    """Of several files defining a function (a static one a header gives each includer), the
    one that alone defines the most of `hint` (the functions carved beside its word)."""
    if not hint or len(hits) < 2:
        return None
    score = [sum(1 for h in hint if definition(t, h)) for t in (x[1] for x in hits)]
    best = max(score)
    return hits[score.index(best)] if best and score.count(best) == 1 else None


def _find_expanded(files, name, own, target, hint=()):
    """(path, text, (start, end)) of a definition only the preprocessor spells out (a
    function a macro defines, LIBSSH2_ALLOC_FUNC(libssh2_default_alloc)), from the expanded
    text of the one project file that names it and defines it so; None otherwise."""
    hits = []
    for p in files:
        if os.path.basename(p) == own:
            continue
        try:
            raw = open(p, errors="replace").read()
        except OSError:
            continue
        if not re.search(r"\b%s\b" % re.escape(name), raw):
            continue
        root = os.path.commonpath(files) if files else os.path.dirname(p)
        incs = sorted({os.path.dirname(f) for f in files} | {os.path.dirname(p)}
                      | {os.path.join(b, d) for b, ds, _f in os.walk(root) for d in ds if d == "include"})
        # a header the module's flags do not reach (a system library's) fails the run but
        # leaves the expansion of the rest; the definition is still read off it
        r = subprocess.run(["clang-14", "-E", "-P", "-w", *target.cflags,
                            *[x for i in incs for x in ("-I", i)], p],
                           capture_output=True, text=True, errors="replace")
        d = definition(r.stdout, name)
        if d:
            # reported lines point at the macro's use in the file, where the name is spelled
            line = raw.count("\n", 0, re.search(r"\b%s\b" % re.escape(name), raw).start()) + 1
            hits.append((p, r.stdout, d, line))
    return hits[0] if len(hits) == 1 else _by_company(hits, hint)


def _chunk(path, text, span, tree, line=None):
    rel = os.path.relpath(path, tree) if tree else path
    line = line or text.count("\n", 0, span[0]) + 1
    return f'#line {line} "{rel}"\n{text[span[0]:span[1]]}\n'


def closure_text(target):
    """(text to append, appended names, names inside the boundary with no definition found)."""
    vul = target.path(target.vulnerable)
    import header_module
    why = header_module.refusal(target.directory)   # a header with no single includer: the named cause
    if why:
        raise RuntimeError(why)
    base = open(vul, errors="replace").read()
    if MARK in base:
        base = base[:base.index(MARK)]
    files, tree = _project_files(target), target.source_tree()
    own = os.path.basename(target.source_file or "")
    appended, missing, chunks = [], [], []
    company = neighbours(target)

    def compiles(cs):
        tmp = vul + ".boundary.c"
        with open(tmp, "w") as fh:
            fh.write(base + ("\n" + MARK + "\n" + "".join(cs) if cs else ""))
        try:
            return _ir(target, tmp)
        except RuntimeError as e:
            return e
        finally:
            os.remove(tmp)
    ll = compiles(chunks)
    if isinstance(ll, Exception):
        raise RuntimeError(f"the module does not compile: {ll}")
    for _ in range(ROUNDS):
        new = [g for g in slice_callees(ll, target, appended) if g not in appended
               and not any(m.split(" ")[0] == g for m in missing)]
        if not new:
            break
        for g in new:
            if len(appended) >= MAX_FUNCS:
                missing.append(f"{g} (past the cap of {MAX_FUNCS})")
                continue
            hint = company.get(g) or ()
            hit = _find(files, g, own, hint) or _find_expanded(files, g, own, target, hint)
            if hit is None:
                missing.append(f"{g} (no single definition in the project)")
                continue
            ch = _chunk(hit[0], hit[1], hit[2], tree, hit[3] if len(hit) > 3 else None)
            got = compiles(chunks + [ch])
            if isinstance(got, Exception):
                missing.append(f"{g} (its definition does not compile in the module: {str(got)[:120]})")
                continue
            chunks.append(ch)
            appended.append(g)
            ll = got
    return ("\n" + MARK + "\n" + "".join(chunks)) if chunks else "", appended, missing


def candidate_files(target):
    """Every other C file of the target that defines F: the candidates, whatever their names."""
    vul = os.path.basename(target.vulnerable)
    out = []
    for f in sorted(os.listdir(target.directory)):
        if not f.endswith(".c") or f == vul or f.startswith(("harness", "vp_")):
            continue
        try:
            t = open(os.path.join(target.directory, f), errors="replace").read()
        except OSError:
            continue
        if definition(t, target.function):
            out.append(f)
    return out


def close(target, candidates=None):
    """Append the boundary's definitions to the module and to each candidate; idempotent."""
    text, appended, missing = closure_text(target)
    cands = candidate_files(target) if candidates is None else list(candidates)
    files = [target.path(target.vulnerable)] + [target.path(c) for c in cands]
    done = []
    for p in files:
        if not os.path.exists(p):
            continue
        t = open(p, errors="replace").read()
        if MARK not in t and not text:      # nothing to append: the file stays as it is
            done.append(os.path.basename(p))
            continue
        # the text before the mark ends in one newline either way, so a second close leaves the
        # file as the first wrote it
        t = (t[:t.index(MARK)] if MARK in t else t).rstrip("\n") + "\n"
        with open(p, "w") as fh:
            fh.write(t + text)
        done.append(os.path.basename(p))
    return {"appended": appended, "missing": missing, "files": done}


if __name__ == "__main__":
    import sys, json
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
    import targetspec
    print(json.dumps(close(targetspec.TARGETS[sys.argv[1]])))
