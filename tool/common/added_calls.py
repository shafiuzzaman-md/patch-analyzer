"""added_calls.py -- model, on the patch side only, a callee the candidate calls and the
vulnerable version does not. The assertion M, the entry point, the carve and the
contract stay as derived from the vulnerable version; only the candidate's module changes.

In this order, per added callee the candidate's module declares and does not define:
 (i)   the program defines it: its definition is compiled into the candidate (boundary.py's
       lookup), and the callees that definition adds are modelled in turn;
 (ii)  it is declared noreturn (the LLVM attribute, on the callee or, where the target's
       closure stands the name in under another one, on the name the candidate wrote): the
       call ends the candidate's run as an error exit (EXIT_BASE + k through the frontier
       hook), and the vulnerable version then runs from the same pre-state;
 (iii) otherwise the agent writes a C stub for this candidate only, and the verdict is
       marked agent_stub;
 (iv)  otherwise, under VP_STUB_MODE=havoc only, a havoc stub in the candidate's module
       (redirect_havoc): unconstrained outputs of the candidate's own (common/havoc.py).
A noreturn callee takes (ii) even where the program defines it: its definition ends in the
unwind (longjmp, abort, exit) that (ii) models, which the engine cannot follow.
"""
from __future__ import annotations
import os, re, shutil, subprocess

import stubs

# The ids the exit stubs report through vp_frontier, apart from the carve's frontier callees.
EXIT_BASE = 1 << 16
EXIT = "vpex__"
CLOSED_MARK = "/* vp added calls: the program's own definitions of calls only this candidate makes */"
STUB_MARK = "/* vp added calls: the agent's stubs for this candidate only */"
MACRO_MARK = "/* vp added calls: macros this candidate uses that its module does not define */"
ROUNDS = 4
# never modelled: the engine's own, the instrumentation's, intrinsics, shim.h's stand-ins
SKIP_PREFIXES = ("klee_", "llvm.", "vp_", "vp__", "__sanitizer_cov", "__asan", "__ubsan", "__msan",
                 "shim_", stubs.FRONTIER, stubs.RR_DEFINED, EXIT, "vphv__")

_DECL = re.compile(r'^declare\b([^@\n]*)@"?([\w.$]+)"?\((.*)\)([^\n]*)$', re.M)
_DEF = re.compile(r'^define\b[^@\n]*@"?([\w.$]+)"?\(', re.M)
_ATTR = re.compile(r'^attributes (#\d+) = \{([^}]*)\}', re.M)
_LOC = re.compile(r'^(!\d+) = !DILocation\(line: (\d+), column: (\d+)', re.M)
_CALL = re.compile(r'\b(?:call|invoke)\b[^@\n]*?@"?([\w.$]+)"?\s*\(')


def _called(ll):
    return set(_CALL.findall(ll))


# a call through a bitcast of the callee (an implicit declaration): seen only under havoc (iv)
_CALL_CAST = re.compile(r'\b(?:call|invoke)\b[^@\n]*?@"?([\w.$]+)"?\s+to\b')


def _called_cast(ll):
    return set(_CALL_CAST.findall(ll))


def added_callees(vul_ll, cnd_ll, exclude=()):
    """Callees the candidate's module calls and declares without defining, that the vulnerable
    module never calls; the engine's own names and `exclude` (the harness's) aside."""
    defined = set(_DEF.findall(cnd_ll))
    declared = {m.group(2) for m in _DECL.finditer(cnd_ll)}
    out = sorted((_called(cnd_ll) & declared) - defined - _called(vul_ll) - set(exclude))
    import havoc
    if havoc.mode():
        both = lambda ll: _called(ll) | _called_cast(ll)
        out = sorted(set(out) | ((both(cnd_ll) & declared) - defined - both(vul_ll) - set(exclude)))
    return [n for n in out if not n.startswith(SKIP_PREFIXES)]


def _implicit(ll, name):
    """`name` is declared without a prototype, as C declares an undeclared callee."""
    return bool(re.search(r'^declare\b[^@\n]*@"?' + re.escape(name) + r'"?\(\.\.\.\)', ll, re.M))


def _macro_def(text, name):
    """(definition with its continuation lines, line) of the function-like macro `name` in `text`."""
    m = re.search(r'^[ \t]*#[ \t]*define[ \t]+' + re.escape(name) + r'\(', text, re.M)
    if not m:
        return None
    lines = text[m.start():].split("\n")
    k = next((i for i, ln in enumerate(lines) if not ln.rstrip().endswith("\\")), len(lines) - 1)
    return "\n".join(lines[:k + 1]) + "\n", text.count("\n", 0, m.start()) + 1


LIBC_DIRS = ("/usr/include", "/usr/include/sys")


def macro_definitions(target, name, candidate_c):
    """[(text to place, where it is from)] for the function-like macro `name`: the program's headers,
    those the module includes by name first, then the C library header that defines it, as an include."""
    try:
        incs = {os.path.basename(i) for i in re.findall(
            r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', open(candidate_c, errors="replace").read(), re.M)}
    except OSError:
        incs = set()
    hits, tree = [], target.source_tree()
    for base, dirs, files in os.walk(tree) if tree else ():
        dirs[:] = [x for x in dirs if not x.startswith(".")]
        for f in files:
            if not f.endswith((".h", ".hh", ".hpp")):
                continue
            try:
                t = open(os.path.join(base, f), errors="replace").read()
            except OSError:
                continue
            d = _macro_def(t, name) if name in t else None
            if d:
                hits.append((f not in incs, os.path.relpath(os.path.join(base, f), tree), d))
    out = [(d[0], f"{rel}:{d[1]}") for _, rel, d in sorted(hits)]
    for dn in LIBC_DIRS:
        for f in sorted(os.listdir(dn)) if os.path.isdir(dn) else ():
            p = os.path.join(dn, f)
            if not f.endswith(".h") or not os.path.isfile(p):
                continue
            t = open(p, errors="replace").read()
            if name in t and _macro_def(t, name):
                rel = os.path.relpath(p, LIBC_DIRS[0])
                out.append((f"#include <{rel}>\n", f"<{rel}>"))
    return out


def place_macros(target, vul_ll, candidate_c, cnd_ll, work, defines=(), exclude=(), kinc=None):
    """A function-like macro the candidate uses and its module does not define (the target's closure
    stands in for the header that does) reads as a call to an undeclared function. Returns (source,
    IR, [(name, where)]): a copy of the candidate in `work` with each such macro's definition ahead
    of it, where that compiles the call away; the candidate as it is where there is none."""
    both = lambda ll: _called(ll) | _called_cast(ll)
    base, texts, placed, tried = None, [], [], set()
    out = os.path.join(work, "cnd_macros" + (os.path.splitext(candidate_c)[1] or ".c"))

    def build(ts):
        with open(out, "w") as fh:
            fh.write(MACRO_MARK + "\n" + "".join(ts) + f'#line 1 "{os.path.abspath(candidate_c)}"\n' + base)
        return emit(target, out, out + ".ll", defines, kinc)

    for _ in range(ROUNDS):
        names = [n for n in sorted(both(cnd_ll) - set(_DEF.findall(cnd_ll)) - both(vul_ll) - set(exclude) - tried)
                 if _implicit(cnd_ll, n) and not n.startswith(SKIP_PREFIXES)]
        if not names:
            break
        if base is None:
            base = open(candidate_c, errors="replace").read()
        for n in names:
            tried.add(n)
            for t, where in macro_definitions(target, n, candidate_c):
                try:
                    ll = build(texts + [t])
                except RuntimeError:
                    continue
                if n in both(ll):
                    continue
                texts.append(t)
                placed.append((n, where))
                cnd_ll = ll
                break
    if not placed:
        return candidate_c, cnd_ll, []
    return out, build(texts), placed


def _noreturn_groups(ll):
    return {g for g, body in _ATTR.findall(ll) if re.search(r'\bnoreturn\b', body)}


def noreturn_in_ir(ll, name):
    """Whether the module declares `name` noreturn, on its declaration or at a call."""
    groups = _noreturn_groups(ll)
    for m in _DECL.finditer(ll):
        if m.group(2) == name and (re.search(r'\bnoreturn\b', m.group(4))
                                   or set(re.findall(r'#\d+', m.group(4))) & groups):
            return True
    for line in ll.split("\n"):
        if re.search(r'\b(?:call|invoke)\b[^@\n]*?@"?' + re.escape(name) + r'"?\s*\(', line):
            tail = line[line.rfind(")"):]
            if set(re.findall(r'#\d+', tail)) & groups or re.search(r'\)\s*noreturn\b', line):
                return True
    return False


def call_sites(ll, name):
    """[(function, line, column)] of the module's calls to `name`, from their debug locations."""
    locs = {k: (int(l), int(c)) for k, l, c in _LOC.findall(ll)}
    out, fn = [], None
    for line in ll.split("\n"):
        d = _DEF.match(line)
        if d:
            fn = d.group(1)
            continue
        if line.startswith("}"):
            fn = None
            continue
        if fn and re.search(r'\b(?:call|invoke)\b[^@\n]*?@"?' + re.escape(name) + r'"?\s*\(', line):
            m = re.search(r'!dbg (!\d+)', line)
            if m and m.group(1) in locs:
                out.append((fn,) + locs[m.group(1)])
    return out


def _calls_at(ll):
    """{(function, line, column): [callee]} over every direct call with a debug location."""
    locs = {k: (int(l), int(c)) for k, l, c in _LOC.findall(ll)}
    out, fn = {}, None
    for line in ll.split("\n"):
        d = _DEF.match(line)
        if d:
            fn = d.group(1)
            continue
        if line.startswith("}"):
            fn = None
            continue
        m = _CALL.search(line) if fn else None
        dbg = re.search(r'!dbg (!\d+)', line) if m else None
        if dbg and dbg.group(1) in locs:
            out.setdefault((fn,) + locs[dbg.group(1)], []).append(m.group(1))
    return out


def emit(target, src, out_ll, defines=(), kinc=None):
    """Plain IR of `src` as the module is compiled (no instrumentation); raises on an error."""
    cmd = ["clang-14", "-O0", "-g", "-S", "-emit-llvm", "-w", *[f"-D{d}" for d in defines],
           *target.cflags] + ([f"-I{kinc}"] if kinc else []) + [src, "-o", out_ll]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(next((ln for ln in r.stderr.splitlines() if "error" in ln), r.stderr[-200:]))
    with open(out_ll) as fh:
        return fh.read()


def noreturn_at_source(target, candidate_c, cnd_ll, name, work, defines=(), kinc=None, fn=None):
    """Whether every call to `name` stands for a call the candidate wrote to a noreturn function,
    read with the target's closure.h left out (a closure may stand a noreturn program function
    in under another name). None where the module does not compile without the closure."""
    closure = target.path("closure.h")
    sites = [x for x in call_sites(cnd_ll, name) if fn is None or x[0] == fn]
    if not os.path.exists(closure) or not sites:
        return None
    d = os.path.join(work, "noclosure")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    for f in os.listdir(target.directory):
        if f.endswith((".h", ".inc")) and os.path.isfile(target.path(f)):
            shutil.copy(target.path(f), os.path.join(d, f))
    with open(os.path.join(d, "closure.h"), "w") as fh:
        fh.write("/* closure.h: left out, to read the names the candidate wrote */\n")
    src = os.path.join(d, os.path.basename(candidate_c))
    shutil.copy(candidate_c, src)
    try:
        ll = emit(target, src, src + ".ll", defines, kinc)
    except RuntimeError:
        return None
    at = _calls_at(ll)
    for fn, line, col in sites:
        got = at.get((fn, line, col)) or [c for (f, l, _c), cs in at.items()
                                           if f == fn and l == line for c in cs]
        if not got or not any(noreturn_in_ir(ll, c) for c in got):
            return False
    return True


def program_definition(target, name, try_compile):
    """The program's definition of `name` as text to append (boundary.py's lookup), the raw
    text first and the preprocessed one where that does not compile; None where none does."""
    import boundary
    files, tree = boundary._project_files(target), target.source_tree()
    own = os.path.basename(target.source_file or "")
    for find in (lambda: boundary._find(files, name, own),
                 lambda: boundary._find_expanded(files, name, own, target)):
        try:
            hit = find()
        except Exception:
            hit = None
        if not hit:
            continue
        ch = boundary._chunk(hit[0], hit[1], hit[2], tree, hit[3] if len(hit) > 3 else None)
        if try_compile(ch):
            return ch
    return None


def _fn_span(ll, fn):
    m = re.search(r'^define[^\n]*@"?' + re.escape(fn) + r'"?\(.*?^\}', ll, re.M | re.S)
    return (m.start(), m.end()) if m else None


def local_noreturn(vul_ll, cnd_ll, fn, exclude=()):
    """Noreturn callees the candidate's `fn` calls and the vulnerable `fn` does not, which the
    module also calls elsewhere, so they are not added by name (an added throw where the file
    already throws): (ii) applies at `fn`'s own calls only."""
    sc, sv = _fn_span(cnd_ll, fn), _fn_span(vul_ll, fn)
    if not sc or not sv:
        return []
    defined = set(_DEF.findall(cnd_ll))
    declared = {m.group(2) for m in _DECL.finditer(cnd_ll)}
    new = (_called(cnd_ll[sc[0]:sc[1]]) - _called(vul_ll[sv[0]:sv[1]])) & declared
    return sorted(n for n in new - defined - set(exclude) if not n.startswith(SKIP_PREFIXES))


def redirect_exits(ll, names, local=(), fn=None):
    """Every direct call to each of `names` calls EXIT + name instead: an internal definition
    that reports EXIT_BASE + its index through vp_frontier (the composed callee's hook ends the
    candidate's run there) and otherwise returns zero; the declaration goes with the calls.
    `local` names are redirected only in `fn`'s body, their declaration kept for the rest."""
    if not names and not local:
        return ll
    decl = {m.group(2): m for m in stubs.DECLARE.finditer(ll)}
    todo = [(n, False) for n in names if n in decl] + [(n, True) for n in local if n in decl]
    defs = [] if re.search(r'^declare void @vp_frontier\(i32\)', ll, re.M) else ["declare void @vp_frontier(i32)"]
    call = lambda n: re.compile(r'(\b(?:call|invoke)\b[^@\n]*?)@"?' + re.escape(n) + r'"?(\s*\()')
    for k, (n, only_fn) in enumerate(todo):
        pre, params = decl[n].group(1), decl[n].group(3).strip()
        words = [w for w in pre.split() if not w.startswith(("dso_local", "hidden", "noundef", "zeroext",
                                                                  "signext", "internal", "noalias"))]
        rt = stubs.ret_type(words)
        ps = stubs._params(params)
        plist = ", ".join("..." if t == "..." else f"{t} %a{j}" for j, (t, _a) in enumerate(ps))
        defs.append(f"define internal {rt} @{EXIT}{n}({plist}) {{\nentry:\n"
                    f"  call void @vp_frontier(i32 {EXIT_BASE + k})\n  {stubs._zero(rt)}\n}}")
        sub = lambda t: call(n).sub(lambda m: m.group(1) + "@" + EXIT + n + m.group(2), t)
        if only_fn:
            sp = _fn_span(ll, fn) if fn else None
            if sp:
                ll = ll[:sp[0]] + sub(ll[sp[0]:sp[1]]) + ll[sp[1]:]
        else:
            ll = re.sub(r'^declare\b[^\n]*@"?' + re.escape(n) + r'"?\([^\n]*\n', '', ll, flags=re.M)
            ll = sub(ll)
    return ll + "\n" + "\n".join(defs) + "\n"


_STUB_PROMPT = """You are writing one C function for a symbolic-execution harness.

A candidate patch of `{fn}` calls `{name}`. The program under analysis does not define
`{name}`, and it is not declared noreturn. Write a C definition of `{name}` that models what
it does to memory reachable from its arguments and what it returns, as the real function would
for the values the patch passes. It is linked into this candidate's module only.

Rules: plain C that compiles in the candidate's translation unit (its includes are in scope);
no I/O, no klee_ or vp_ names, no inline assembly; keep it small. Reply with one ```c block
holding the definition only.

The declaration as compiled (LLVM IR):
{decl}

The program's prototype, where its headers have one:
{proto}

The candidate's call sites:
{sites}
"""


def _prototype(target, name):
    tree = target.source_tree()
    if not tree:
        return "(none found)"
    pat = re.compile(r'^[^\n;{}#]*\b' + re.escape(name) + r'\s*\([^;{]*\)\s*;', re.M)
    for base, dirs, files in os.walk(tree):
        dirs[:] = [x for x in dirs if not x.startswith(".")]
        for f in files:
            if not f.endswith(".h"):
                continue
            try:
                t = open(os.path.join(base, f), errors="replace").read()
            except OSError:
                continue
            if name in t:
                m = pat.search(t)
                if m:
                    return m.group(0).strip()[:400]
    return "(none found)"


def ask_stub(target, name, cnd_ll, candidate_c, work, proposer=None):
    """(C text, why): the agent's stub for `name`, or None and the reason there is none."""
    if os.environ.get("VP_NO_AGENT"):
        return None, "the agent is off for this run (VP_NO_AGENT)"
    if os.environ.get("VP_G2_EDIT") == "1":
        # the candidate-side edit (own_edit.py) models added calls, in the over-approximating form only
        return None, "the candidate-side harness edit models added calls (VP_G2_EDIT)"
    decl = next((m.group(0) for m in _DECL.finditer(cnd_ll) if m.group(2) == name), "")
    try:
        lines = open(candidate_c, errors="replace").read().split("\n")
    except OSError:
        lines = []
    sites = "\n".join(f"  {fn}, line {l}: " + (lines[l - 1].strip() if 0 < l <= len(lines) else "")
                      for fn, l, _c in call_sites(cnd_ll, name)[:6]) or "  (no debug location)"
    prompt = _STUB_PROMPT.format(fn=target.function, name=name, decl=decl,
                                 proto=_prototype(target, name), sites=sites)
    if proposer is None:
        try:
            import loop as _loop
            if _loop.over_cap():
                return None, (f"the task's agent cost cap is reached (${_loop.spent() + _loop.cost_prior():.2f} "
                              f"of ${_loop.cost_cap():.2f})")
            import synthesize
            proposer = synthesize.agent_proposer(target, None, target.report,
                                                 model=os.environ.get("VP_MODEL") or None)
        except Exception as e:
            return None, f"no agent: {type(e).__name__}: {str(e)[:120]}"
    if hasattr(proposer, "ready"):
        try:
            ok, why = proposer.ready()
        except Exception as e:
            ok, why = False, f"{type(e).__name__}: {str(e)[:120]}"
        if not ok:
            return None, f"no agent: {why}"
    d = os.path.join(work, "agent_stub")
    os.makedirs(d, exist_ok=True)
    reply = proposer.answer(prompt, d)
    with open(os.path.join(d, f"{name}.reply.txt"), "w") as fh:
        fh.write(prompt + "\n----- reply -----\n" + (reply or ""))
    if reply is None:
        return None, f"the agent gave no reply ({getattr(proposer, 'unavailable', None) or 'none'})"
    m = re.search(r"```(?:c|C)?\s*\n(.*?)```", reply, re.S)
    text = m.group(1) if m else None
    if not text or not re.search(r'\b' + re.escape(name) + r'\s*\(', text):
        return None, "the agent's reply holds no definition of it"
    if re.search(r'\b(?:klee_|vp_|vp__)\w*', text) or re.search(r'\b(?:__)?asm\b', text):
        return None, "the agent's stub names the engine or uses assembly"
    return text, ""


def model(target, vul_ll, candidate_c, cnd_ll, work, defines=(), exclude=(), kinc=None,
          proposer=None):
    """Model the candidate's added callees. Returns (candidate source, facts): the source is
    `candidate_c`, or a closed copy in `work` with the appended definitions and the agent's
    stubs; facts {"defined", "exit", "exit_local", "agent_stub", "unmodelled": [(name, why)]}.
    The caller splices the exit stubs into the candidate's IR (redirect_exits)."""
    facts = {"defined": [], "exit": [], "exit_local": [], "agent_stub": [], "unmodelled": []}
    fn = target.function
    candidate_c, cnd_ll, facts["macro"] = place_macros(target, vul_ll, candidate_c, cnd_ll, work, defines,
                                                       exclude, kinc)
    # (ii) at F's own calls to a noreturn callee the module already calls elsewhere
    facts["exit_local"] = [n for n in local_noreturn(vul_ll, cnd_ll, fn, exclude)
                           if n not in added_callees(vul_ll, cnd_ll, exclude)
                           and (noreturn_in_ir(cnd_ll, n) or noreturn_at_source(
                               target, candidate_c, cnd_ll, n, work, defines, kinc, fn))]
    added = added_callees(vul_ll, cnd_ll, exclude)
    if not added:
        return candidate_c, facts
    base = open(candidate_c, errors="replace").read()
    closed = os.path.join(work, "cnd_closed" + (os.path.splitext(candidate_c)[1] or ".c"))
    chunks, stubs_c = [], []

    def text(cs, ss):
        return (base.rstrip("\n") + "\n" + ("\n" + CLOSED_MARK + "\n" + "".join(cs) if cs else "")
                + ("\n" + STUB_MARK + "\n" + "\n".join(ss) + "\n" if ss else ""))

    def build(cs, ss):
        with open(closed, "w") as fh:
            fh.write(text(cs, ss))
        return emit(target, closed, closed + ".ll", defines, kinc)

    def compiles(cs, ss, name):
        try:
            ll = build(cs, ss)
        except RuntimeError:
            return None
        return ll if re.search(r'^define\b[^@\n]*@"?' + re.escape(name) + r'"?\(', ll, re.M) else None

    settled = set()
    plain = cnd_ll
    for _ in range(ROUNDS):
        todo = [n for n in added_callees(vul_ll, plain, exclude) if n not in settled]
        if not todo:
            break
        for n in todo:
            settled.add(n)
            if stubs.engine_provided(n) and not noreturn_in_ir(plain, n):
                continue                                  # the engine's allocator and the like
            nr = noreturn_in_ir(plain, n) or bool(
                noreturn_at_source(target, closed if chunks else candidate_c, plain, n, work, defines, kinc))
            if nr:
                facts["exit"].append(n)
                continue
            ch = program_definition(target, n, lambda c: compiles(chunks + [c], stubs_c, n) is not None)
            if ch is not None:
                chunks.append(ch)
                facts["defined"].append(n)
                plain = build(chunks, stubs_c)
                continue
            import havoc
            if havoc.mode() and n not in _called(plain):
                facts.setdefault("havoc", []).append(n)       # (iv), a call through a bitcast
                continue
            st, why = ask_stub(target, n, plain, candidate_c, work, proposer)
            if st is not None and compiles(chunks, stubs_c + [st], n) is not None:
                stubs_c.append(st)
                facts["agent_stub"].append(n)
                plain = build(chunks, stubs_c)
                continue
            import havoc
            if havoc.mode():
                facts.setdefault("havoc", []).append(n)       # (iv)
                continue
            facts["unmodelled"].append((n, why if st is None else "the agent's stub does not compile in the candidate"))
    if not (chunks or stubs_c):
        return candidate_c, facts
    with open(closed, "w") as fh:
        fh.write(text(chunks, stubs_c))
    return closed, facts


def redirect_havoc(ll, names, keys):
    """(iv): every call to each of `names` (added calls nothing else models) calls an internal
    definition havoc.ADDED + name with a havoc body keyed add:<name>, which the vulnerable
    module never has: the candidate's own unconstrained outputs. The declaration goes."""
    import havoc
    if not names:
        return ll
    decl = {m.group(2): m for m in stubs.DECLARE.finditer(ll)}
    defs, glob = [], []
    types = havoc._named_types(ll)
    call = lambda n: re.compile(r'(\b(?:call|invoke)\b[^@\n]*?)@"?' + re.escape(n) + r'"?(\s*\(|\s+to\b)')
    for n in names:
        if n not in decl:
            continue
        pre, params = decl[n].group(1), decl[n].group(3).strip()
        words = [w for w in pre.split() if not w.startswith(("dso_local", "hidden", "noundef", "zeroext",
                                                                  "signext", "internal", "noalias"))]
        rt = stubs.ret_type(words)
        ps = stubs._params(params)
        if any(t == "..." for t, _a in ps):
            # variadic (an implicit declaration): the fixed arguments are modelled, the rest is
            # compared as differing (never paired), the return is havoc
            tys = [t for t, _a in ps if t != "..."]
            shp = havoc.shape(ll, rt, tys + ["{...}"], None, types)
            body, g = havoc.body(rt, tys + ["{...}"], keys.index("add:" + n), shp, "add." + n)
            body = [x for x in body if "%a" + str(len(tys)) not in x]
            plist = ", ".join([f"{t} %a{j}" for j, t in enumerate(tys)] + ["..."])
        else:
            tys = [t for t, _a in ps]
            shp = havoc.shape(ll, rt, tys, None, types)
            body, g = havoc.body(rt, tys, keys.index("add:" + n), shp, "add." + n)
            plist = ", ".join(f"{t} %a{j}" for j, t in enumerate(tys))
        defs.append(f"define internal {rt} @{havoc.ADDED}{n}({plist}) {{\nentry:\n" + "\n".join(body) + "\n}")
        glob += g
        ll = re.sub(r'^declare\b[^\n]*@"?' + re.escape(n) + r'"?\([^\n]*\n', '', ll, flags=re.M)
        ll = call(n).sub(lambda m: m.group(1) + "@" + havoc.ADDED + n + m.group(2), ll)
    text = "\n".join(defs)
    return ll + "\n" + "\n".join(glob + havoc.decls_for(text, ll)) + "\n" + text + "\n"
