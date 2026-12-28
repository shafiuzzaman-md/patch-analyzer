"""stubs.py -- zero-returning definitions for functions a module declares and never
defines, the same in the symbolic run and every native replay.
"""
from __future__ import annotations
import re

DECLARE = re.compile(r'^declare\s+(.*?)@"?([\w.$]+)"?\s*\((.*?)\)(?:\s*(?:#\d+|local_unnamed_addr|\w+))*\s*$', re.M)
DEFINE = re.compile(r'^define[^@]*@"?([\w.$]+)"?', re.M)
# What the engine, KLEE or the allocator define, or that KLEE handles as itself.
KEPT = {"malloc", "calloc", "realloc", "free", "memalign", "posix_memalign", "aligned_alloc", "valloc",
        "abort", "exit", "_exit", "__assert_fail", "__assert_rtn", "__stack_chk_fail", "klee_assume",
        "__errno_location"}
KEPT_PREFIXES = ("klee_", "llvm.", "vp_", "vp__", "__sanitizer_cov", "__asan", "__ubsan", "__msan")


def engine_provided(name: str) -> bool:
    """A name the engine, not the program, puts in the module (a shim.h stand-in, the
    allocator, an abort, an intrinsic); the two versions may differ over it."""
    return name.startswith("shim_") or name in KEPT or name.startswith(KEPT_PREFIXES)


def not_escapes(ll: str, exclude=()):
    """What a call may leave the module for without escaping the access check: a
    stubbed function (touches nothing) or one the engine models itself (the
    allocator, an abort)."""
    return set(undefined_functions(ll, exclude)) | KEPT


def undefined_functions(ll: str, exclude=()):
    """Names the IR declares and does not define, other than the kept ones and
    `exclude`, the callbacks a harness defines."""
    defined = set(DEFINE.findall(ll)) | set(exclude)
    out = []
    for m in DECLARE.finditer(ll):
        name = m.group(2)
        if name in defined or name in KEPT or name.startswith(KEPT_PREFIXES):
            continue
        out.append(name)
    return list(dict.fromkeys(out))


def _zero(rt):
    rt = rt.strip()
    if rt in ("", "void"):
        return "ret void"
    if rt.endswith("*") or rt == "ptr":
        return f"ret {rt} null"
    if re.fullmatch(r"i\d+", rt):
        return f"ret {rt} 0"
    if rt in ("float", "double", "half", "fp128", "x86_fp80"):
        return f"ret {rt} 0.0"
    return f"ret {rt} zeroinitializer"


# Pure libc functions a module leaves undefined, defined as themselves rather than as zero:
# the byte-order conversions, which a parser's every field read goes through.
_BSWAP = {"ntohs": "i16", "htons": "i16", "ntohl": "i32", "htonl": "i32"}
# The whole-range compares: both arrays are read over all n bytes, as ASan's strict_memcmp
# checks them (probes.interpose_bulk_memory_checked checks [p, p+n) at the call)
_CMP = ("memcmp", "bcmp")
_PURE = set(_BSWAP) | set(_CMP)
_CMP_BODY = ("entry:\n  br label %loop\nloop:\n  %i = phi i64 [ 0, %entry ], [ %i1, %body ]\n"
             "  %d = phi i32 [ 0, %entry ], [ %d1, %body ]\n  %more = icmp ult i64 %i, %a2\n"
             "  br i1 %more, label %body, label %done\nbody:\n"
             "  %pa = getelementptr i8, i8* %a0, i64 %i\n  %pb = getelementptr i8, i8* %a1, i64 %i\n"
             "  %x = load i8, i8* %pa\n  %y = load i8, i8* %pb\n  %xe = zext i8 %x to i32\n"
             "  %ye = zext i8 %y to i32\n  %s = sub i32 %xe, %ye\n  %z = icmp eq i32 %d, 0\n"
             "  %d1 = select i1 %z, i32 %s, i32 %d\n  %i1 = add i64 %i, 1\n  br label %loop\n"
             "done:\n  ret i32 %d\n")


def _pure(name, rt):
    """The IR definition of a pure libc function in _PURE, or None."""
    if name in _CMP:
        if rt.strip() != "i32":
            return None
        return f"define i32 @{name}(i8* %a0, i8* %a1, i64 %a2) {{\n{_CMP_BODY}}}"
    ty = _BSWAP.get(name)
    if ty is None or rt.strip() != ty:
        return None
    return (f"define {ty} @{name}({ty} %a0) {{\nentry:\n  %r = call {ty} @llvm.bswap.{ty}({ty} %a0)\n"
            f"  ret {ty} %r\n}}\ndeclare {ty} @llvm.bswap.{ty}({ty})")


def ret_type(words):
    """The return type ending a declaration's words: one type, which has spaces of its own as an
    aggregate, a vector, or a pointer to a function (`void (%struct.bfd*)*`). "void" for none."""
    k = len(words) - 1
    while k > 0:
        t = " ".join(words[k:])
        if sum(t.count(c) for c in "({[<") == sum(t.count(c) for c in ")}]>") and not t.startswith("("):
            break
        k -= 1
    return " ".join(words[max(k, 0):]) or "void"


def ir_stubs(ll: str, names):
    """A self-contained IR unit defining each of `names` from its declaration in `ll`:
    a zero return, nothing else. Named types the declarations mention are declared
    opaque, since a stub only passes pointers to them."""
    defs, types = [], set()
    for m in DECLARE.finditer(ll):
        pre, name, params = m.group(1), m.group(2), m.group(3).strip()
        if name not in names:
            continue
        words = [w for w in pre.split() if not w.startswith(("dso_local", "hidden", "noundef", "zeroext", "signext", "internal"))]
        rt = ret_type(words)
        types |= set(re.findall(r"%[A-Za-z_.$][\w.$]*", params + " " + rt))
        defs.append(_pure(name, rt) or f"define {rt} @{name}({params}) {{\nentry:\n  {_zero(rt)}\n}}")
    head = "".join(f"{t} = type opaque\n" for t in sorted(types))
    return head + "\n".join(defs) + "\n"



# ---- replay of F's recorded calls (materialize.replay_runtime) ----
_PARAM_ATTRS = {"noundef", "nonnull", "zeroext", "signext", "readonly", "readnone", "writeonly",
                "nocapture", "noalias", "returned", "inreg", "immarg", "nofree"}


def replay_names_in_ll(ll: str):
    """The callees the harness replays, in index order, from its vp_rr_names constant."""
    m = re.search(r'@vp_rr_names\s*=[^\n]*c"([^"]*?)(?:\\00)?"', ll)
    return [n for n in m.group(1).split(",") if n] if m else []


def replay_names_in_sources(paths):
    for path in paths:
        if not str(path).endswith(".c"):
            continue
        try:
            with open(path, errors="replace") as fh:
                m = re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', fh.read())
        except OSError:
            continue
        if m:
            return [n for n in m.group(1).split(",") if n]
    return []


def _params(text):
    """[(type, attrs)] of an IR parameter list; ("...", "") for varargs."""
    out, depth, cur = [], 0, ""
    for ch in text + ",":
        if ch in "({[<":
            depth += 1
        elif ch in ")}]>":
            depth -= 1
        if ch == "," and depth == 0:
            p = cur.strip(); cur = ""
            if not p:
                continue
            if p == "...":
                out.append(("...", "")); continue
            toks = p.split()
            ty, rest = [], []
            for t in toks:
                if not rest and (t not in _PARAM_ATTRS and not t.startswith(("align", "dereferenceable", "byval", "sret", "%\""))
                                 or not ty):
                    if t.startswith("%") and ty and not ty[-1].endswith(","):
                        rest.append(t); continue
                    ty.append(t)
                else:
                    rest.append(t)
            out.append((" ".join(ty), " ".join(x for x in rest if not x.startswith("%"))))
            continue
        cur += ch
    return out


def _replay_body(rt, params, c):
    """The IR body of a replayed callee: apply the recorded writes through each pointer
    argument, then return the recorded result converted to the declared type."""
    lines = []
    for k, (ty, _a) in enumerate(params):
        if ty.endswith("*"):
            lines.append(f"  %p{k} = bitcast {ty} %a{k} to i8*")
            lines.append(f"  call void @vp_rr_out(i32 {c}, i32 {k}, i8* %p{k})")
    for k, (ty, _a) in enumerate(params):
        # an integer argument against the one recorded with the result (materialize's vp_rr_arg; RR_ARG_DEFAULT)
        m = re.fullmatch(r"i(\d+)", ty.strip())
        if m and int(m.group(1)) <= 64:
            bits = int(m.group(1))
            if bits < 64:
                lines.append(f"  %vpz{k} = zext {ty} %a{k} to i64")
            lines.append(f"  call void @vp_rr_arg(i32 {c}, i32 {k}, i64 {'%a' if bits == 64 else '%vpz'}{k}, "
                         f"i32 {max(1, bits // 8)})")
    lines.append(f"  %v = call i64 @vp_rr_ret(i32 {c})")
    rt = rt.strip()
    if rt in ("", "void"):
        lines.append("  ret void")
    elif rt.endswith("*"):
        lines += [f"  %r = inttoptr i64 %v to {rt}", f"  ret {rt} %r"]
    elif rt == "i64":
        lines.append("  ret i64 %v")
    elif re.fullmatch(r"i\d+", rt) and int(rt[1:]) < 64:
        lines += [f"  %r = trunc i64 %v to {rt}", f"  ret {rt} %r"]
    elif rt == "double":
        lines += ["  %r = bitcast i64 %v to double", "  ret double %r"]
    elif rt == "float":
        lines += ["  %t = trunc i64 %v to i32", "  %r = bitcast i32 %t to float", "  ret float %r"]
    else:
        return None                     # an aggregate return: left to the zero stub
    return "\n".join(lines)


# a weak no-op the harness's vp_rr_arg replaces at link (materialize.replay_runtime): a harness without a recorded
# argument links without one
RR_ARG_DEFAULT = "define weak void @vp_rr_arg(i32 %c, i32 %k, i64 %v, i32 %n) {\nentry:\n  ret void\n}\n"


def with_rr_arg(head, body):
    """head plus the weak vp_rr_arg where the stubs call it and nothing defines it."""
    if "@vp_rr_arg(" in body and not re.search(r"^define\b[^\n]*@vp_rr_arg\(", head + body, re.M):
        return head + RR_ARG_DEFAULT
    return head


# a call through a pointer: `call <ret> %fp(` (an explicit function type, a varargs call, included)
_INDIRECT = re.compile(r'\b(?:call|invoke)\b[^@\n]*?\s%[\w.$-]+\s*\(')

# ---- a recorded callee the module defines, replayed where it would run against stubs ----
RR_DEFINED = "vprr__"
_DEF_LINE = re.compile(r'^define\b([^@\n]*)@"?([\w.$]+)"?\((.*)\)[^\n]*\{\s*$', re.M)
_CALLEE = re.compile(r'\b(?:call|invoke)\b[^@\n]*?@"?([\w.$]+)"?\s*(?:\(|to\b)')   # direct, or through a bitcast


def _bodies(ll):
    """{name: body text} of every function the module defines."""
    out, cur, buf = {}, None, []
    for line in ll.split("\n"):
        m = _DEF_LINE.match(line)
        if m:
            cur, buf = m.group(2), []
        elif cur is not None and line.startswith("}"):
            out[cur] = "\n".join(buf)
            cur = None
        elif cur is not None:
            buf.append(line)
    return out


def leaves_module(ll, name, keep=(), indirect=False):
    """The callees, other than the engine's, the allocator's, `keep` (the harness's callbacks)
    and the pure ones, that `name` reaches through the module's own definitions and that the
    module does not define: the calls a run inside the harness gives a zero stub. With
    `indirect` (the carve recorded F's calls through pointers into the program outside the
    module), a call through a pointer counts as one too ("<indirect>")."""
    bodies = _bodies(ll)
    # an external global nothing in the module defines is zeroed at link (ir_globals), as an
    # undefined callee is a zero stub: a callee reading one runs on state the harness never set
    ext = set(re.findall(r'^@"?([\w.$]+)"? = external (?:dso_local )?(?:global|constant)', ll, re.M))
    seen, todo, out = set(), [name], set()
    while todo:
        g = todo.pop()
        if g in seen:
            continue
        seen.add(g)
        out |= {"@" + v for v in re.findall(r'@"?([\w.$]+)"?', bodies.get(g, "")) if v in ext}
        if indirect and _INDIRECT.search(bodies.get(g, "")):
            out.add("<indirect>")
        for c in _CALLEE.findall(bodies.get(g, "")):
            if c in bodies:
                todo.append(c)
            elif not (engine_provided(c) or c in keep or c in _PURE or c.startswith(RR_DEFINED)):
                out.add(c)
    return sorted(out)


def replayed_defined(ll, fn, replay, keep=(), indirect=False):
    """The callees of `fn` the harness replays (`replay`, its vp_rr_names) that the module
    defines and whose run would leave the module for a zero stub: F's calls to them take
    the PoC run's recorded results, as an undefined callee's do, instead of a stub's zeros."""
    bodies = _bodies(ll)
    return [n for n in replay if n != fn and n in bodies and not engine_provided(n)
            and leaves_module(ll, n, keep, indirect)]


# a leaf's definition under RR_DEFINED, with or without parameters: none, the pointer a length callee's leaf measures
# (materialize.EXTENT_BOUND), or the callee's own where the leaf makes its recorded writes (leaf_replay)
LEAF_DEF = r"\s*\([^(){};]*\)\s*\{"


def harness_redirects(paths):
    """The callees a harness defines under RR_DEFINED (a module-defined callee whose recorded
    return is an input of F, materialize's "ret" leaf on it): F's calls to them go there."""
    out = []
    for path in paths:
        if not str(path).endswith(".c"):
            continue
        try:
            with open(path, errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        out += [n for n in re.findall(r"\b" + RR_DEFINED + r"([A-Za-z_][\w$]*)" + LEAF_DEF, text)
                if n not in out]
    return out


_LINKAGE = ("internal", "private", "dso_local", "hidden", "weak", "linkonce_odr", "available_externally")


def declared_names(ll: str):
    """Every function name the module declares, whether or not it also defines it."""
    return {m.group(2) for m in DECLARE.finditer(ll or "")}


def _rr_declare(pre, name, params):
    """`declare` of RR_DEFINED + name, with the signature the module gives `name`."""
    words = [w for w in pre.split() if w not in _LINKAGE]
    ps = ", ".join((t + " " + a).strip() for t, a in _params(params))
    return f"declare {' '.join(words) or 'void'} @{RR_DEFINED}{name}({ps})"


def redirect_replayed(ll, fn, names):
    """Calls to each of `names` call RR_DEFINED + name instead, declared with the signature the module
    gives that name, so the replay stub stands in for that callee without the harness ever defining the
    real name, which the program's own prototype would conflict with.
    A callee the module defines is redirected in `fn` alone, so other callers keep the real definition.
    A callee it only declares is redirected throughout the module, because nothing else defines it and a
    call below `fn` would otherwise reach a name with no definition."""
    if not names:
        return ll
    decls, seen = [], set()
    for m in _DEF_LINE.finditer(ll):
        if m.group(2) in names and m.group(2) not in seen:
            decls.append(_rr_declare(m.group(1), m.group(2), m.group(3)))
            seen.add(m.group(2))
    for m in DECLARE.finditer(ll):
        if m.group(2) in names and m.group(2) not in seen:
            decls.append(_rr_declare(m.group(1), m.group(2), m.group(3)))
            seen.add(m.group(2))
    # Scope the rewrite by whether the module defines the callee. A callee it defines is rewritten in
    # F's body alone, so every other caller still reaches the real definition. A callee it does not define
    # has no real definition to keep: rewriting F's body alone would leave a call one frame down on a
    # name nothing defines, and the leaf's input byte would decide nothing. materialize's access_leaves
    # takes a "ret" leaf for an undefined callee at any depth, so a leaf below F is routine.
    # `\s+to\b` admits a call through a bitcast, which is how clang emits a call to an unprototyped
    # callee; _CALLEE and redirect_frontier already match that form.
    def _rx(n):
        return r'(\b(?:call|invoke)\b[^@\n]*?)@"?' + re.escape(n) + r'"?(\s*\(|\s+to\b)'

    def _rep(n):
        return lambda m: m.group(1) + "@" + RR_DEFINED + n + m.group(2)

    defined = set(DEFINE.findall(ll))
    wide = [n for n in names if n not in defined]
    narrow = [n for n in names if n in defined]
    head = re.search(r'^define[^\n]*@"?' + re.escape(fn) + r'"?\(.*?^\}', ll, re.M | re.S)
    if not head and not wide:
        return ll
    if head and narrow:
        body = head.group(0)
        for n in narrow:
            body = re.sub(_rx(n), _rep(n), body)
        ll = ll[:head.start()] + body + ll[head.end():]
    for n in wide:
        ll = re.sub(_rx(n), _rep(n), ll)
    return ll + "\n" + "\n".join(decls) + "\n"


# ---- the frontier: a callee the PoC run never reached ends the path where F calls it ----
FRONTIER = "vpfr__"


def frontier_callees(carve):
    """The callees of F the capture wrapped (carve.json's calls.ids) that the PoC run never
    called (no record) and the engine does not provide: what such a call does is outside the
    captured state. Sorted, so an index names the same callee in every module."""
    calls = (carve or {}).get("calls") or {}
    recorded = {n for n, r in (calls.get("records") or {}).items() if r}
    return sorted(n for n in set(calls.get("ids") or {}) - recorded
                  if not engine_provided(n) and n not in _PURE and not n.startswith(ICALL))


def redirect_frontier(ll, fn, names):
    """`fn`'s direct calls to each of `names` that the module declares and does not define call
    FRONTIER + name instead, a definition of the module's own that reports the frontier
    (vp_frontier, the callee's index in `names`) and returns zero: where the composed callee or
    the replay driver armed a hook the path ends at the call, else the call is the stub it was."""
    decl = {m.group(2): m for m in DECLARE.finditer(ll)}
    defined = set(DEFINE.findall(ll))
    head = re.search(r'^define[^\n]*@"?' + re.escape(fn) + r'"?\(.*?^\}', ll, re.M | re.S)
    called = set(_CALLEE.findall(head.group(0))) if head else set()
    names = [(k, n) for k, n in enumerate(names) if n in decl and n not in defined and n in called]
    if not names:
        return ll
    head = re.search(r'^define[^\n]*@"?' + re.escape(fn) + r'"?\(.*?^\}', ll, re.M | re.S)
    if not head:
        return ll
    body = head.group(0)
    for _k, n in names:
        body = re.sub(r'(\b(?:call|invoke)\b[^@\n]*?)@"?' + re.escape(n) + r'"?(\s*\(|\s+to\b)',
                      lambda m: m.group(1) + "@" + FRONTIER + n + m.group(2), body)
    defs = ["declare void @vp_frontier(i32)"] if "declare void @vp_frontier(i32)" not in ll else []
    for k, n in names:
        pre, params = decl[n].group(1), decl[n].group(3).strip()
        words = [w for w in pre.split() if not w.startswith(("dso_local", "hidden", "noundef", "zeroext",
                                                                  "signext", "internal", "noalias"))]
        rt = ret_type(words)
        ps = _params(params)
        plist = ", ".join("..." if t == "..." else f"{t} %a{j}" for j, (t, _a) in enumerate(ps))
        defs.append(f"define internal {rt} @{FRONTIER}{n}({plist}) {{\nentry:\n"
                    f"  call void @vp_frontier(i32 {k})\n  {_zero(rt)}\n}}")
    return ll[:head.start()] + body + ll[head.end():] + "\n" + "\n".join(defs) + "\n"


def replayed_name(name):
    """The recorded callee a redirected declaration stands for."""
    return name[len(RR_DEFINED):] if name.startswith(RR_DEFINED) else name


NATIVE_STUB = "vpz__"


def native_parity(texts, in_libc, defined=()):
    """The native replay's modules with every call the symbolic link stubs (a function the
    IR declares, nothing linked defines, and the C library would supply natively) renamed to
    NATIVE_STUB + name, which link_native then stands in as stub_undefined does for KLEE: a
    zero, or the recorded results. Returns (texts, names renamed). `in_libc(name)` says
    whether the C library defines it; `defined` are names other linked units define."""
    names = [n for n in undefined_functions("\n".join(texts), defined)
             if n not in _PURE and not n.startswith(RR_DEFINED) and in_libc(n)]
    if not names:
        return list(texts), []
    pat = re.compile(r'@"?(' + "|".join(re.escape(n) for n in names) + r')"?(?=[\s(),*])')
    return [pat.sub(lambda m: "@" + NATIVE_STUB + m.group(1), t) for t in texts], names


def ir_stubs_replay(ll: str, names, replay, havoc=None):
    """ir_stubs, except that each name in `replay` (the harness's vp_rr_names, in index
    order) returns its recorded results instead of zero. `havoc` (VP_STUB_MODE=havoc, the KLEE
    build only: {"keys": havoc.Keys, "records": calls.records}): past the recording such a stub
    returns havoc values (havoc.guarded_def) instead of the replay's zero."""
    index = {n: i for i, n in enumerate(replay)}
    index.update({RR_DEFINED + n: i for i, n in enumerate(replay)})
    index.update({NATIVE_STUB + n: i for i, n in enumerate(replay)})
    defs, types, used, done = [], set(), False, set()
    hv_glob, hv_types = [], None
    for m in DECLARE.finditer(ll):
        pre, name, params = m.group(1), m.group(2), m.group(3).strip()
        if name not in names or name in done:
            continue
        done.add(name)                  # declared by the module and the harness both: one stub
        words = [w for w in pre.split() if not w.startswith(("dso_local", "hidden", "noundef", "zeroext", "signext", "internal"))]
        rt = ret_type(words)
        types |= set(re.findall(r"%[A-Za-z_.$][\w.$]*", params + " " + rt))
        body = None
        if _pure(name, rt):
            defs.append(_pure(name, rt))
            continue
        if name in index:
            ps = _params(params)
            if all(t != "..." for t, _ in ps):
                body = _replay_body(rt, ps, index[name])
                if body is not None:
                    plist = ", ".join(f"{t} {a} %a{k}".replace("  ", " ") for k, (t, a) in enumerate(ps))
                    if havoc is not None:
                        import havoc as hv
                        hv_types = hv._named_types(ll) if hv_types is None else hv_types
                        rec = replayed_name(name[len(NATIVE_STUB):] if name.startswith(NATIVE_STUB) else name)
                        shp = hv.shape(ll, rt, [t for t, _a in ps], (havoc.get("records") or {}).get(rec), hv_types,
                                       havoc.get("bases"))
                        kid = havoc["keys"].index(rec)
                        if kid in (havoc.get("summaries") or {}):
                            shp["summary"] = kid          # the agent's summary, checked on the records
                        d, g = hv.guarded_def(name, rt, plist, [t for t, _a in ps], index[name], kid, shp, body)
                        defs.append(d)
                        hv_glob += g
                    else:
                        defs.append(f"define {rt} @{name}({plist}) {{\nentry:\n{body}\n}}")
                    used = True
        if body is None:
            defs.append(f"define {rt} @{name}({params}) {{\nentry:\n  {_zero(rt)}\n}}")
    head = "".join(f"{t} = type opaque\n" for t in sorted(types))
    if used:
        head += "declare i64 @vp_rr_ret(i32)\ndeclare void @vp_rr_out(i32, i32, i8*)\n"
    if hv_glob or (havoc is not None and "@vp_hv_" in "\n".join(defs)):
        import havoc as hv
        head += "".join(x + "\n" for x in hv_glob + hv.decls_for("\n".join(defs)))
    head = with_rr_arg(head, "\n".join(defs))
    return head + "\n".join(defs) + "\n"

# An external global is defined as a zeroed global of its declared type, thread-local where
# declared, never as a function.
GLOBAL = re.compile(r'^@"?([\w.$]+)"?\s*=\s*external\s+((?:\w+\s+)*?)(?:global|constant)\s+'
                    r'([^,\n]+?)\s*(?:,\s*align\s+(\d+))?\s*$', re.M)
_TYPE = re.compile(r'^(%[A-Za-z_.$][\w.$]*) = type (.*)$', re.M)


def ir_globals(ll: str, names):
    """A self-contained IR unit defining each external global in `names` as it was
    declared: the same type, and thread-local where the declaration was. A named type is
    defined as `ll` defines it, so a struct-typed global can be zeroed; opaque otherwise."""
    defs, types = [], set()
    for m in GLOBAL.finditer(ll):
        name, attrs, ty, align = m.group(1), m.group(2) or "", m.group(3).strip(), m.group(4)
        if name not in names:
            continue
        tls = "thread_local " if "thread_local" in attrs else ""
        types |= set(re.findall(r"%[A-Za-z_.$][\w.$]*", ty))
        defs.append(f"@{name} = {tls}global {ty} zeroinitializer"
                    + (f", align {align}" if align else ""))
    known = dict(_TYPE.findall(ll))
    todo, body = sorted(types), {}
    while todo:
        tn = todo.pop()
        if tn in body:
            continue
        body[tn] = known.get(tn, "opaque")
        todo += [x for x in re.findall(r"%[A-Za-z_.$][\w.$]*", body[tn]) if x not in body]
    head = "".join(f"{tn} = type {b}\n" for tn, b in sorted(body.items()))
    return head + "\n".join(defs) + "\n"


UNDEF_LINK = re.compile(r"undefined reference to `([A-Za-z_]\w*)'")


def link_native(cmd, ll_texts, out_base, run):
    """Run the native link `cmd`; where the linker reports undefined references,
    define them and link once more. A name declared in `ll_texts` gets the typed
    stub of ir_stubs; any other gets a C definition returning zero. `run(cmd)`
    executes and returns the CompletedProcess. Returns (result, names stubbed)."""
    r = run(list(cmd))
    if r.returncode == 0:
        return r, []
    names = [n for n in dict.fromkeys(UNDEF_LINK.findall(r.stderr or ""))
             if n not in KEPT and not n.startswith(KEPT_PREFIXES)]
    if not names:
        return r, []
    ll = "\n".join(ll_texts)
    declared = {m.group(2) for m in DECLARE.finditer(ll)}
    units = []
    typed = [n for n in names if n in declared]
    if typed:
        with open(out_base + ".ll", "w") as fh:
            fh.write(ir_stubs_replay(ll, typed, replay_names_in_sources(cmd) or replay_names_in_ll(ll)))
        units.append(out_base + ".ll")
    external = {m.group(1) for m in GLOBAL.finditer(ll)}
    glob = [n for n in names if n not in declared and n in external]
    if glob:
        with open(out_base + "_globals.ll", "w") as fh:
            fh.write(ir_globals(ll, glob))
        units.append(out_base + "_globals.ll")
    plain = [n for n in names if n not in declared and n not in external]
    if plain:
        with open(out_base + ".c", "w") as fh:
            fh.write("/* stood in at link: what nothing linked defines */\n"
                     + "".join(f"long {n}() {{ return 0; }}\n" for n in plain))
        units.append(out_base + ".c")
    return run(list(cmd) + units), names


# ---- F's calls through function pointers (capture records them per call site and target) ----
ICALL = "vpic:"
# the boundary of an unrecorded (site, target), and the tokens a recorded target outside the
# module stands for: the shared table of cut addresses (cut_ranges)
from cut_ranges import CUT_LO, CUT_HI, icall_cut, icall_token   # noqa: E402,F401


_ATTRS_ARG = _PARAM_ATTRS | {"immarg"}
_LOC = re.compile(r'^!(\d+) = !DILocation\(line: (\d+), column: (\d+)', re.M)


def _fn_body(ll, fn):
    m = re.search(r'^define[^\n]*@"?' + re.escape(fn) + r'"?\(.*?^\}', ll, re.M | re.S)
    return m


# the first word of a constant expression standing as a call argument's value
_CONST_EXPR = re.compile(r'\s(?:getelementptr|bitcast|inttoptr|ptrtoint|addrspacecast|select|icmp|fcmp|trunc|'
                         r'zext|sext|fptrunc|fpext|fptoui|fptosi|uitofp|sitofp|extractvalue|insertvalue|'
                         r'extractelement|insertelement|shufflevector|blockaddress)\s')


def _arg_type(a):
    """The IR type of one call argument `type attrs value`, or None where it does not read so. The value
    is the last word, or a constant expression (a string literal's getelementptr), which has spaces and
    commas of its own."""
    s = a.strip()
    m = _CONST_EXPR.search(s)
    toks = s[:m.start()].split() if m else s.split()[:-1]
    if not toks:
        return None
    ty, skip = [], False
    for t in toks:
        if skip:
            skip = False
        elif t == "align":
            skip = True                 # align N
        elif t not in _ATTRS_ARG and not t.startswith(("align", "dereferenceable", "byval", "sret",
                                                       "noalias", "nocapture")):
            ty.append(t)
    return " ".join(ty) or None


def _top_args(text):
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur); cur = ""
            continue
        cur += ch
    if cur.strip():
        out.append(cur)
    return out


def indirect_sites(ll, fn):
    """F's calls through a function pointer, in order: [{"site": "vpic:L:C" (the call's debug
    location: the callee expression's first character), "line", "col", "slot" (where the pointer
    is loaded from: "%struct.T.<field>", "@global", else the function type), "ftype", "rt"
    (the call's text before the callee), "args" [(type, text)], "fp", "at" (the line's index in
    the module), "variadic"}]. A call with no debug location is not a site."""
    m = _fn_body(ll, fn)
    if not m:
        return []
    locs = {k: (int(a), int(b)) for k, a, b in _LOC.findall(ll)}
    start_line = ll.count("\n", 0, m.start())
    lines = m.group(0).split("\n")
    defs = {}
    for ln in lines:
        d = re.match(r'\s*(%[\w.$-]+) = (.*)$', ln)
        if d:
            defs[d.group(1)] = d.group(2)
    out = []
    for i, ln in enumerate(lines):
        c = re.match(r'(\s*(?:%[\w.$-]+ = )?(?:tail |musttail |notail )?call )(.*?)(%[\w.$-]+)\((.*)\)'
                     r'((?:\s*#\d+)?(?:,\s*!dbg !(\d+))?.*)$', ln)
        if not c or c.group(2).rstrip().endswith(("=", "@")) or "@" in c.group(2):
            continue
        rt, fp, args, dbg = c.group(2).strip(), c.group(3), c.group(4), c.group(6)
        if dbg is None or dbg not in locs:
            continue
        variadic = "..." in rt
        parts = [a for a in _top_args(args)]
        tys = [_arg_type(a) for a in parts]
        ftype = None
        lops = _top_args(re.sub(r',\s*!dbg !\d+', '', defs.get(fp, ""))[5:]) \
            if defs.get(fp, "").startswith("load ") else []
        slot = None
        if len(lops) >= 2 and lops[0].strip().endswith("*"):
            ftype = lops[0].strip()[:-1].strip()
            src = lops[1].strip().split()[-1]
            if src.startswith("@"):
                slot = src
            else:
                g = re.match(r'getelementptr (?:inbounds )?(%[\w.$"-]+), \S+ %[\w.$-]+, i\d+ 0, i\d+ (\d+)\s*(?:,|$)',
                             re.sub(r',\s*!dbg !\d+', '', defs.get(src, "")))
                if g:
                    slot = "%s.%s" % (g.group(1), g.group(2))
        rtt = re.sub(r'\b(noundef|zeroext|signext|inreg|noalias|nonnull|fastcc|ccc)\b', '', rt).strip()
        if ftype is None and not variadic and all(tys):
            ftype = "%s (%s)" % (rtt, ", ".join(tys))
        if not ftype:
            continue
        line, col = locs[dbg]
        out.append({"site": "%s%d:%d" % (ICALL, line, col), "line": line, "col": col,
                    "slot": slot or ftype, "ftype": ftype, "rt": rtt, "args": list(zip(tys, parts)),
                    "fp": fp, "at": start_line + i, "variadic": variadic or "..." in ftype})
    return out


def _match_sites(msites, sites):
    """{index in msites: recorded site name}: a module site takes the recorded site of its own
    location where the slot agrees; else, where both have the same number of sites through the
    slot, the one at the same ordinal among them (a module whose lines moved)."""
    out = {}
    for j, m in enumerate(msites):
        s = sites.get(m["site"])
        if s is not None and s.get("slot") == m["slot"]:
            out[j] = m["site"]
    for slot in {m["slot"] for m in msites}:
        mine = [j for j, m in enumerate(msites) if m["slot"] == slot]
        rec = sorted((n for n, s in sites.items() if s.get("slot") == slot),
                     key=lambda n: (int(sites[n]["line"]), int(sites[n]["col"])))
        if len(mine) != len(rec) or any(j in out for j in mine):
            continue
        for j, n in zip(mine, rec):
            out[j] = n
    return out


def recorded_targets(sites):
    """The names F's indirect calls reached in the recording, sorted (the token order)."""
    return sorted({t for s in (sites or {}).values() for t in (s.get("targets") or {})})


def redirect_indirect(ll, fn, sites, names, keep=(), havoc=None):
    """`fn`'s calls through a function pointer, where the carve recorded the site (calls.sites),
    call an internal dispatcher instead (one bitcast line inserted, the call rewritten in place):
    a pointer equal to a target recorded at the site replays that (site, target)'s records
    (`names`: the harness's vp_rr_names; a module function whose run stays in the module is
    called instead); a pointer equal to another recorded target's token, or a recorded target the
    replay cannot return, is the boundary (a read of icall_cut(k): the path ends there); anything
    else is called through, as before. Returns (ll, number of sites rewritten). `havoc`
    (VP_STUB_MODE=havoc, engine.havoc_context): a recorded (site, target) past its recording and
    another recorded target's token get havoc values (common/havoc.py) instead of the boundary;
    a null pointer, an unmatched site and an unreturnable target keep it."""
    if not sites:
        return ll, 0
    msites = [m for m in indirect_sites(ll, fn) if not m["variadic"]]
    match = _match_sites(msites, {n: x for n, x in sites.items() if not x.get("skipped")})
    import zlib
    bodies = _bodies(ll)
    tokens = recorded_targets(sites)
    lines = ll.split("\n")
    defs, n = [], 0
    hv_glob, hv_types = [], None
    if havoc is not None:
        import havoc as hvm
        hv_types = hvm._named_types(ll)

    def hv_block(label, key, rt, params, tag):
        # a havoc body for record key `key`, its own block of the dispatcher; an unrecorded
        # target at a site (key site:?) is shaped by the records of the site's recorded targets
        recs = havoc.get("records") or {}
        rr = recs.get(key) if not key.endswith(":?") else             [r for kk, v in recs.items() if kk.startswith(key[:-1]) for r in v] or None
        shp = hvm.shape(ll, rt, params, rr, hv_types, havoc.get("bases"))
        body, g = hvm.body(rt, params, havoc["keys"].index(key), shp, tag)
        hv_glob.extend(g)
        return [label + ":"] + body
    for j, m in enumerate(msites):
        s = match.get(j)
        k = n
        n += 1
        ln = lines[m["at"]]
        fp, ft = m["fp"], m["ftype"]
        cast = "  %%vpic.%d.fp = bitcast %s* %s to i8*" % (k, ft, fp)
        lines[m["at"]] = ln.replace("%s(" % fp, "@vpic.%d(i8* %%vpic.%d.fp, " % (k, k)
                                    if m["args"] else "@vpic.%d(i8* %%vpic.%d.fp" % (k, k), 1)
        lines[m["at"]] = cast + "\n" + lines[m["at"]]
        rt = m["rt"]
        params = [t for t, _a in m["args"]]
        plist = ", ".join(["i8* %fp"] + ["%s %%a%d" % (t, i) for i, t in enumerate(params)])
        cargs = ", ".join("%s %%a%d" % (t, i) for i, t in enumerate(params))
        b = ["define internal %s @vpic.%d(%s) {" % (rt, k, plist), "entry:", "  br label %t0"]
        targets = sorted((sites[s].get("targets") or {})) if s else []
        here = set()
        hv_extra = []
        for q, t in enumerate(targets):
            key = "%s:%s" % (s, t)
            crc = zlib.crc32(t.encode()) & 0xffffffff
            crc = crc - (1 << 32) if crc >= 1 << 31 else crc
            b += ["t%d:" % q,
                  "  %%p%d = call i8* @vp_program_function(i32 %d, i8* null)" % (q, crc),
                  "  %%z%d = icmp ne i8* %%p%d, null" % (q, q),
                  "  %%e%d = icmp eq i8* %%fp, %%p%d" % (q, q),
                  "  %%h%d = and i1 %%z%d, %%e%d" % (q, q, q),
                  "  br i1 %%h%d, label %%r%d, label %%t%d" % (q, q, q + 1),
                  "r%d:" % q]
            here.add(t)
            stays = t in bodies and not leaves_module(ll, t, keep, indirect=True)
            body = None
            if stays:
                b += ["  br label %run"]
                continue
            if key in names:
                body = _replay_body(rt, [(ty, "") for ty in params], names.index(key))
            if body is None:
                b += ["  br label %cut"]
                continue
            # past the recording: the boundary, as an unseen target
            b += ["  %%l%d = call i32 @vp_rr_left(i32 %d)" % (q, names.index(key)),
                  "  %%lz%d = icmp ne i32 %%l%d, 0" % (q, q),
                  "  br i1 %%lz%d, label %%rr%d, label %%%s" % (q, q, "hvq%d" % q if havoc is not None else "cut"),
                  "rr%d:" % q]
            if havoc is not None:
                hv_extra += hv_block("hvq%d" % q, key, rt, params, "vpic%d.q%d" % (k, q))
            body = re.sub(r'%(p\d+|v|r|t)\b', lambda mm: "%%%s.r%d" % (mm.group(1), q), body)
            b += body.split("\n")
        q = len(targets)
        # a null pointer (a target the carve could not name, a site the capture did not wrap): the boundary
        b += ["t%d:" % q, "  %nul = icmp eq i8* %fp, null", "  br i1 %nul, label %cut, label %u.0", "u.0:"]
        others = [t for t in tokens if t not in here]
        for u, t in enumerate(others):
            crc = zlib.crc32(t.encode()) & 0xffffffff
            crc = crc - (1 << 32) if crc >= 1 << 31 else crc
            b += ["  %%o%d = call i8* @vp_program_function(i32 %d, i8* null)" % (u, crc),
                  "  %%oz%d = icmp ne i8* %%o%d, null" % (u, u),
                  "  %%oe%d = icmp eq i8* %%fp, %%o%d" % (u, u),
                  "  %%oh%d = and i1 %%oz%d, %%oe%d" % (u, u, u),
                  "  br i1 %%oh%d, label %%%s, label %%u%d" % (u, "hvo" if havoc is not None and s else "cut", u),
                  "u%d:" % u]
        if havoc is not None and s and others:
            hv_extra += hv_block("hvo", "%s:?" % s, rt, params, "vpic%d.o" % k)
        b += ["  br label %run", "run:", "  %%f = bitcast i8* %%fp to %s*" % ft]
        if rt == "void":
            b += ["  call void %%f(%s)" % cargs, "  ret void"]
        else:
            b += ["  %%x = call %s %%f(%s)" % (rt, cargs), "  ret %s %%x" % rt]
        # the cut is published (engine.cut_table: under KLEE a "ptr" error inside a published
        # [lo, hi) is the recording's boundary, kind "unrecorded"), then read
        b += ["cut:",
              "  call void (i8*, ...) @klee_print_expr(i8* getelementptr inbounds ([7 x i8], [7 x i8]* "
              "@vpic.cut.lo, i64 0, i64 0), i64 %d)" % icall_cut(k),
              "  call void (i8*, ...) @klee_print_expr(i8* getelementptr inbounds ([11 x i8], [11 x i8]* "
              "@vpic.cut.hi, i64 0, i64 0), i64 %d)" % (icall_cut(k) + 1),
              "  %%c = load volatile i8, i8* inttoptr (i64 %d to i8*)" % icall_cut(k),
              "  " + _zero(rt)] + hv_extra + ["}"]
        defs.append("\n".join(b))
    if not n:
        return ll, 0
    out = "\n".join(lines)
    head = ['@vpic.cut.lo = private unnamed_addr constant [7 x i8] c"vp_cut\\00"',
            '@vpic.cut.hi = private unnamed_addr constant [11 x i8] c"vp_cut_end\\00"']
    for d in ("declare i8* @vp_program_function(i32, i8*)", "declare i64 @vp_rr_ret(i32)",
              "declare void @vp_rr_out(i32, i32, i8*)", "declare i32 @vp_rr_left(i32)",
              "declare void @klee_print_expr(i8*, ...)"):
        name = re.search(r"@([\w.]+)\(", d).group(1)
        if not re.search(r'^(?:declare|define)\b[^\n]*@' + re.escape(name) + r'\(', out, re.M):
            head.append(d)
    if "@vp_rr_arg(" in out + "\n".join(defs) and not re.search(r"^define\b[^\n]*@vp_rr_arg\(", out, re.M):
        head.append(RR_ARG_DEFAULT.rstrip("\n"))
    if havoc is not None:
        head += hv_glob + hvm.decls_for("\n".join(defs), out)
    return out + "\n" + "\n".join(defs) + "\n" + "\n".join(head) + "\n", n
