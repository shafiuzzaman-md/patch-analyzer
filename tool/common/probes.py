"""probes.py: instrumentation of LLVM textual IR.

Region, bound, coverage, access, call-event, prune and frame-local probes, the bulk-memory
and allocator redirection, and the checks that a module is fully instrumented.
"""
from __future__ import annotations
import re, zlib

DECL = "declare void @vp_region_hit(i32, i32)"
_LABEL = re.compile(r'^([%\w.\-]+):')
_PHI   = re.compile(r'^\s*%[\w.\-]+\s*=\s*phi\b')


def splice_region_hits(ll: str, fn: str, block_labels, variant: int) -> str:
    """Return `ll` with a hit probe at the head of each named block of @fn."""
    want = set(block_labels)
    if not want:
        return _ensure_decl(ll)
    out, in_fn, depth = [], False, 0
    cur_label, pending, emitted = None, False, 0

    lines = ll.split('\n')
    i = 0
    while i < len(lines):
        line = lines[i]
        if not in_fn and re.match(r'^define\b.*@' + re.escape(fn) + r'\b', line):
            in_fn, cur_label = True, "entry"
            out.append(line)
            # entry block: insert after the opening brace, before the allocas
            if "entry" in want:
                out.append(f"  call void @vp_region_hit(i32 {variant}, i32 0)")
                emitted += 1
            i += 1
            continue
        if in_fn:
            if line.startswith('}'):
                in_fn = False
                out.append(line); i += 1; continue
            m = _LABEL.match(line.strip())
            if m:
                cur_label = m.group(1)
                out.append(line)
                if cur_label in want:
                    # skip leading phi nodes, then insert
                    j = i + 1
                    while j < len(lines) and _PHI.match(lines[j]):
                        out.append(lines[j]); j += 1
                    bid = _block_id(cur_label)
                    out.append(f"  call void @vp_region_hit(i32 {variant}, i32 {bid})")
                    emitted += 1
                    i = j
                    continue
                i += 1
                continue
        out.append(line); i += 1
    return _ensure_decl('\n'.join(out))


def _block_id(label: str) -> int:
    """A block's number, or a stable hash of its label: the same bitcode from every run."""
    try:
        return int(label)
    except ValueError:
        return zlib.crc32(label.encode()) % 100000


def _ensure_decl(ll: str) -> str:
    if DECL in ll:
        return ll
    # place the declaration before the first existing declare, else append
    m = re.search(r'^declare\b', ll, re.M)
    if m:
        return ll[:m.start()] + DECL + "\n" + ll[m.start():]
    return ll.rstrip('\n') + "\n" + DECL + "\n"


# ---------------------------------------------------------------- bound probe
BOUND_DECL = "declare void @vp_bound_check(i32, i8*)"
_ASSIGN = re.compile(r'^\s*(%[\w.\-]+)\s*=\s*(.*)$')



_SSA = re.compile(r'%[\w.\-]+')


def _ptr_keys(body: str):
    """For each pointer SSA name, (base object, field signature), so two getelementptrs of
    one field compare equal. The signature is the constant index list, or "*" when any
    index is symbolic, which matches every field of that object.
    """
    keys, changed = {}, True
    lines = body.split('\n')
    while changed:
        changed = False
        for line in lines:
            a = _ASSIGN.match(line)
            if not a:
                continue
            lhs, rhs = a.group(1), a.group(2).split('!dbg')[0]
            op = _derived_operand(rhs)
            if not (op and op.startswith('%')):
                continue
            if rhs.startswith('getelementptr'):
                idx = ','.join(x.strip() for x in _split_top(rhs)[2:])
                base, sig = keys.get(op, (op, ''))
                sig = '*' if (sig == '*' or '%' in idx) else (sig + '/' + idx)
                k = (base, sig)
            else:
                k = keys.get(op, (op, ''))
            if keys.get(lhs) != k:
                keys[lhs] = k; changed = True
    return keys


def _holds(containers, key):
    """(definitely this field, possibly this field) for a pointer key; a possible match is
    neither checked nor ignored."""
    base, sig = key
    sigs = containers.get(base)
    if not sigs:
        return False, False
    if sig != '*' and sig in sigs:
        return True, False
    return False, ('*' in sigs or sig == '*')


def _sink_taint(body: str, root: str):
    """Values whose address derives from the sink pointer, to a fixpoint (a phi at a
    loop header takes a value defined further down). The one answer the splicer and
    the escape report both use, so they cannot disagree about what derives."""
    tainted, uncertain, containers = {root}, set(), {}
    keys = _ptr_keys(body)
    lines = body.split('\n')

    def key(name):
        return keys.get(name, (name, ''))

    changed = True
    while changed:
        changed = False
        for line in lines:
            st = re.match(r'\s*store\s+[^,]+\s+(%[\w.\-]+)\s*,\s*[^,]+\s+(%[\w.\-]+)', line)
            if st and (st.group(1) in containers
                       or key(st.group(1))[0] in containers) \
                   and st.group(1) not in tainted:
                if st.group(1) not in uncertain:
                    uncertain.add(st.group(1)); changed = True
                continue
            if st and st.group(1) in tainted:
                base, sig = key(st.group(2))
                if sig not in containers.setdefault(base, set()):
                    containers[base].add(sig); changed = True
                continue
            a = _ASSIGN.match(line)
            if not a:
                continue
            lhs, rhs = a.group(1), a.group(2)
            if lhs in tainted:
                continue
            ld = re.match(r'load\s+[^,]+,\s*[^,]+\s+(%[\w.\-]+)', rhs)
            if ld:
                k = key(ld.group(1))
                exact, wide = _holds(containers, k)
                if exact:
                    tainted.add(lhs); changed = True
                    continue
                if wide and lhs not in uncertain:
                    # A symbolic index makes the field only possibly the same: record the
                    # pointer as lost, not checked.
                    uncertain.add(lhs); changed = True
                continue
            hit = _derived_operand(rhs) in tainted
            if not hit and (rhs.startswith('phi ') or rhs.startswith('select ')):
                ops = _SSA.findall(rhs)
                hit = any(o in tainted for o in ops)
                # A merge of container addresses is followed no further, as a stored one is not.
                if not hit and any(o in containers or key(o)[0] in containers for o in ops):
                    if lhs not in uncertain:
                        uncertain.add(lhs); changed = True
                    continue
            if hit:
                tainted.add(lhs); changed = True
    return tainted, containers, uncertain


def _fn_body(ll: str, fn: str):
    m = re.search(r'^define[^\n]*@' + re.escape(fn) + r'\b.*?\n(.*?)\n\}', ll, re.S | re.M)
    return m.group(1) if m else None


def _sink_root(ll: str, fn: str, arg_index: int):
    """The SSA name of the function's argument the bound is declared against."""
    m = re.search(r'^define[^\n]*@' + re.escape(fn) + r'\s*\((.*?)\)', ll, re.M | re.S)
    if not m:
        return None
    names = []
    for a in [x.strip() for x in m.group(1).split(',')]:
        mm = re.search(r'(%[\w.\-]+)\s*$', a)
        names.append(mm.group(1) if mm else None)
    return names[arg_index] if arg_index < len(names) else None


def splice_bound_checks(ll: str, fn: str, arg_index: int, variant: int) -> str:
    """Insert `vp_bound_check(variant, addr)` before every load whose address derives
    from argument `arg_index` of @fn, so the bound predicate is evaluated at each
    sink-derived load. Derivation is _sink_taint's, shared with the escape report.
    """
    root = _sink_root(ll, fn, arg_index)
    body = _fn_body(ll, fn)
    if root is None or body is None:
        return _ensure_decl2(ll)
    tainted, containers, _ = _sink_taint(body, root)

    out, n, inside = [], 0, False
    for line in ll.split('\n'):
        # Names are per function, so only the function under test's own loads qualify.
        if _DEFINE_FN.match(line):
            inside = _DEFINE_FN.match(line).group(2) == fn
        elif line.startswith('}'):
            inside = False
        a = _ASSIGN.match(line) if inside else None
        if a:
            rhs = a.group(2)
            ld = re.match(r'load\s+([^,]+),\s*([^,]+)\s+(%[\w.\-]+)', rhs)
            if ld and ld.group(3) in tainted:
                addr = ld.group(3); ptr_ty = ld.group(2).strip()
                tmp = f"%vpbc{n}"; n += 1
                out.append(f"  {tmp} = bitcast {ptr_ty} {addr} to i8*")
                out.append(f"  call void @vp_bound_check(i32 {variant}, i8* {tmp})")
        out.append(line)
    return _ensure_decl2('\n'.join(out))


def _ensure_decl2(ll: str) -> str:
    if BOUND_DECL in ll:
        return ll
    m = re.search(r'^declare\b', ll, re.M)
    if m:
        return ll[:m.start()] + BOUND_DECL + "\n" + ll[m.start():]
    return ll.rstrip('\n') + "\n" + BOUND_DECL + "\n"

# --------------------------------------------------------------- local stores
_ALLOCA   = re.compile(r'^\s*(%[\w.$-]+)\s*=\s*alloca\b')
_DERIVED  = re.compile(r'^\s*(%[\w.$-]+)\s*=\s*((?:getelementptr|bitcast|addrspacecast)\b.*)$')
_COVSTORE = re.compile(r'^\s*call void @__sanitizer_cov_store\d+\(([^)]*)\)')
#   the argument list only; a call may carry a trailing !dbg or attribute group.
_OPERAND  = re.compile(r'(%[\w.$-]+)')
_DEFINE_FN = re.compile(r'^define\b([^@]*)@([\w.$]+)\s*\(')
_DIRECT_CALL = re.compile(r'\b(?:call|invoke)\b[^@\n]*?@([\w.$]+)\s*\(')
_LOAD_RHS = re.compile(r'^load\s+(?:volatile\s+)?([^,]+),\s*([^,]+?)\s+(%[\w.$-]+)')
_STORE = re.compile(r'^\s*store\s+(?:volatile\s+)?(.*)$')
# Intrinsics that take a slot's address without the slot's contents ever leaving
# the frame through them: the store callbacks this pass deletes, the load
# callbacks of the same family, lifetime markers and debug declarations.
_SLOT_BENIGN = ('__sanitizer_cov_store', '__sanitizer_cov_load', 'llvm.dbg.',
                'llvm.lifetime.')


def _split_top(s: str):
    """Split on commas outside any bracket, as an IR argument list needs."""
    out, depth, cur = [], 0, []
    for ch in s:
        if ch in '([{<':
            depth += 1
        elif ch in ')]}>':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(''.join(cur)); cur = []
        else:
            cur.append(ch)
    out.append(''.join(cur))
    return [x.strip() for x in out]


def _last_tok(s: str) -> str:
    toks = s.strip().split()
    return toks[-1] if toks else ''


def _derived_operand(rhs: str):
    """The pointer operand of a getelementptr, bitcast or addrspacecast, else None."""
    rhs = rhs.split('!dbg')[0]
    if rhs.startswith('getelementptr'):
        parts = _split_top(rhs)
        return _last_tok(parts[1]) if len(parts) > 1 else None
    if rhs.startswith(('bitcast', 'addrspacecast')):
        return _last_tok(rhs.split(' to ')[0])
    return None


def _paren_span(line: str, start: int):
    """The text between the parenthesis at `start` and its match, or None."""
    depth = 0
    for i in range(start, len(line)):
        if line[i] == '(':
            depth += 1
        elif line[i] == ')':
            depth -= 1
            if depth == 0:
                return line[start + 1:i]
    return None


def _parse_functions(ll: str):
    """Every defined function: name, parameter SSA names (None for an unnamed or
    attribute-only slot), and its body lines, in module order."""
    fns, cur = [], None
    for line in ll.split('\n'):
        if cur is None:
            m = _DEFINE_FN.match(line)
            if not m:
                continue
            args = _paren_span(line, m.end() - 1) or ''
            params = []
            for p in _split_top(args):
                t = _last_tok(p)
                params.append(t if t.startswith('%') else None)
            cur = {"name": m.group(2), "params": params, "lines": []}
            continue
        if line.startswith('}'):
            fns.append(cur); cur = None
            continue
        cur["lines"].append(line)
    return fns


def _direct_call(line: str):
    """(callee, [argument strings]) for a direct call on this line, else None."""
    m = _DIRECT_CALL.search(line)
    if not m:
        return None
    args = _paren_span(line, m.end() - 1)
    if args is None:
        return None
    return m.group(1), [a for a in _split_top(args) if a]


def _address_taken(ll: str, names):
    """Functions referenced anywhere other than as the callee of a direct call.

    A function whose address is taken can be called from a site the summary never
    saw, so it never gets a summary. Its own define line and every declare and
    metadata line are not references.
    """
    taken = set()
    for line in ll.split('\n'):
        s = line.lstrip()
        if s.startswith(('define', 'declare', '!', 'attributes', ';', 'source_filename',
                         'target ')):
            continue
        for m in re.finditer(r'@([\w.$]+)', line):
            if m.group(1) not in names:
                continue
            pre = line[:m.start()]
            if re.search(r'\b(?:call|invoke)\b[^@]*$', pre) \
                    and re.match(r'\s*\(', line[m.end():]):
                continue                          # the callee position, called as itself
            # Anything else, a call through a bitcast of the function included: the
            # site would not be parsed as a direct call, so the function must not
            # be summarised on the sites that were.
            taken.add(m.group(1))
    return taken


def _plain_slot(slot: str, lines, uses) -> bool:
    """Whether the address of alloca `slot` reaches nothing but same-typed loads
    and stores of the slot itself, plus the benign intrinsics.

    Every other use disqualifies it: a getelementptr or bitcast of the address (a
    memcpy into the slot goes through one), passing it to a call, storing it
    anywhere, comparing it, converting it. A load from a slot that fails is not
    known to be local.
    """
    for line in uses.get(slot, ()):
        s = line.strip()
        a = _ASSIGN.match(s)
        if a and a.group(1) == slot:
            continue                              # its own definition
        rhs = a.group(2) if a else s
        if a:
            ld = _LOAD_RHS.match(rhs)
            if ld and ld.group(3) == slot and slot not in _OPERAND.findall(ld.group(1)):
                continue                          # a load from the slot
            if rhs.startswith(('bitcast', 'addrspacecast')) and slot in _OPERAND.findall(rhs):
                # the address under another type, tolerated only for the callbacks
                # and markers clang attaches to every -O0 slot
                if all(_benign_use(u) for u in uses.get(a.group(1), ())
                       if not (_ASSIGN.match(u.strip()) and _ASSIGN.match(u.strip()).group(1) == a.group(1))):
                    continue
            return False
        st = _STORE.match(s)
        if st:
            parts = _split_top(st.group(1).split('!dbg')[0])
            if len(parts) >= 2 and _last_tok(parts[1]) == slot \
                    and slot not in _OPERAND.findall(parts[0]):
                continue                          # a store into the slot
            return False
        if _benign_use(s):
            continue
        return False
    return True


def _benign_use(line: str) -> bool:
    c = _direct_call(line)
    return bool(c) and c[0].startswith(_SLOT_BENIGN)


def _stored_into(slot: str, uses):
    """The value operands of every store whose pointer operand is the slot."""
    out = []
    for line in uses.get(slot, ()):
        st = _STORE.match(line.strip())
        if not st:
            continue
        parts = _split_top(st.group(1).split('!dbg')[0])
        if len(parts) >= 2 and _last_tok(parts[1]) == slot:
            out.append(_last_tok(parts[0]))
    return out


def _use_index(lines):
    uses = {}
    for line in lines:
        for o in set(_OPERAND.findall(line)):
            uses.setdefault(o, []).append(line)
    return uses


def _frame_locals(fn, param_local):
    """SSA names whose value is an address inside memory this call owns: the
    function's own allocas, anything derived from them, a pointer reloaded from a
    plain slot every store into which put such an address, and the parameters the
    callee summary vouches for. To a fixpoint, since a reload can precede the store
    that feeds it in a loop."""
    lines = fn["lines"]
    uses = _use_index(lines)
    local = set(p for p in param_local if p)
    plain = {}
    first_def = {}                                # each SSA name's first assignment, looked up per reload
    for line in lines:
        a = _ASSIGN.match(line)
        if a and a.group(1) not in first_def:
            first_def[a.group(1)] = line
    changed = True
    while changed:
        changed = False
        for line in lines:
            m = _ALLOCA.match(line)
            if m:
                if m.group(1) not in local:
                    local.add(m.group(1)); changed = True
                continue
            m = _DERIVED.match(line)
            if m:
                if m.group(1) not in local and any(o in local for o in _OPERAND.findall(m.group(2))):
                    local.add(m.group(1)); changed = True
                continue
            a = _ASSIGN.match(line)
            if not a or a.group(1) in local:
                continue
            ld = _LOAD_RHS.match(a.group(2).strip())
            if not ld or not ld.group(1).strip().endswith('*'):
                continue                          # not a pointer reload
            slot = ld.group(3)
            if not _ALLOCA.match(first_def.get(slot, '')):
                continue                          # only a raw alloca is a slot
            if slot not in plain:
                plain[slot] = _plain_slot(slot, lines, uses)
            if not plain[slot]:
                continue
            vals = _stored_into(slot, uses)
            if vals and all(v in local or v == 'null' for v in vals):
                local.add(a.group(1)); changed = True
    return local


def _callee_summary(ll: str, fns, entry):
    """Per (callee, parameter): local where every direct call site passes a local pointer,
    as a least fixpoint. An address-taken or entry callee gets none.

    Returns (name -> local SSA names, name -> summarised parameter names).
    """
    names = {f["name"] for f in fns}
    taken = _address_taken(ll, names)
    summary = {}
    locals_of = {}
    for _ in range(16):
        locals_of = {f["name"]: _frame_locals(f, summary.get(f["name"], ())) for f in fns}
        sites = {}
        for f in fns:
            for line in f["lines"]:
                c = _direct_call(line)
                if not c or c[0] not in names:
                    continue
                loc = locals_of[f["name"]]
                sites.setdefault(c[0], []).append(
                    [(_last_tok(a) in loc or _last_tok(a) == 'null') for a in c[1]])
        new = {}
        for f in fns:
            n = f["name"]
            if n in entry or n in taken or n not in sites:
                continue
            new[n] = {p for j, p in enumerate(f["params"])
                      if p and all(len(s) > j and s[j] for s in sites[n])}
        if new == summary:
            break
        summary = new
    return locals_of, summary


def strip_local_stores(ll: str, entry=()):
    """Delete the store callbacks whose address derives from an alloca of a frame inside
    the call (_frame_locals, _callee_summary). What is not provably local is kept.

    Returns (transformed ll, number of callbacks removed).
    """
    fns = _parse_functions(ll)
    locals_of, _summary = _callee_summary(ll, fns, set(entry))
    out, removed, cur = [], 0, None
    for line in ll.split('\n'):
        m = _DEFINE_FN.match(line)
        if m:
            cur = m.group(2)
        elif line.startswith('}'):
            cur = None
        m = _COVSTORE.match(line)
        if m and cur and any(o in locals_of.get(cur, ()) for o in _OPERAND.findall(m.group(1))):
            removed += 1; continue      # a store to memory this call owns
        out.append(line)
    return '\n'.join(out), removed


def local_summary(ll: str, entry=()):
    """The per-callee parameter summary strip_local_stores works from, for tests."""
    fns = _parse_functions(ll)
    _, summary = _callee_summary(ll, fns, set(entry))
    return {k: sorted(v) for k, v in summary.items() if v}



# ------------------------------------------------------- bulk memory
# The argument list runs to the call's last ')': a constant expression inside it,
# `bitcast ({ i32, i32 }* @g to i8*)`, has parentheses of its own.
_MEMI = re.compile(r'^(\s*)call void @llvm\.(memcpy|memmove|memset)\.[\w.]+\((.*)\)'
                   r'(\s*#\d+)?(.*)$')
_WRAP = {"memcpy": "vp_cov_memcpy", "memmove": "vp_cov_memmove", "memset": "vp_cov_memset"}
# A whole-range compare the module leaves to libc: both [p, p+n) are read, as ASan's
# strict_memcmp checks them (strncmp and strncasecmp stop where they differ, not here)
# A call of the module's own stand-in for a bulk libc routine (shim.h's #define memcpy shim_memcpy):
# the stand-in is a defined function, so its byte accesses are checked by their own address only, and a
# range that starts outside the object never meets the object. Its ranges are checked at the call.
_SHIMBULK = re.compile(r'^(\s*)(?:%[\w.$\-]+\s*=\s*)?(?:(?:tail|notail|musttail)\s+)?call\b[^@(]*'
                       r'@shim_(memcpy|memmove|memset)\((.*)\)(\s*#\d+)?(.*)$')
_CMPCALL = re.compile(r'^(\s*)(?:%[\w.$\-]+\s*=\s*)?(?:(?:tail|notail|musttail)\s+)?call\b[^@(]*'
                      r'@(memcmp|bcmp)\((.*)\)(\s*#\d+)?(.*)$')


# Parameter attributes that may sit between an argument's type and its value.
_ARG_ATTRS = {"noalias", "nocapture", "nonnull", "readonly", "readnone", "writeonly",
              "noundef", "immarg", "signext", "zeroext", "inreg", "returned", "nofree"}


def _arg_type_and_value(arg):
    """An IR argument is a type, then any attributes, then the value, which may be a
    constant expression with spaces of its own: `i8* bitcast ({ i32, i32 }* @g to i8*)`."""
    toks = arg.strip().split()
    i = 1
    while i < len(toks) - 1:
        if toks[i] in _ARG_ATTRS or toks[i].startswith(("dereferenceable", "byval(", "align(")):
            i += 1
        elif toks[i] == "align" and i + 2 < len(toks):
            i += 2
        else:
            break
    return toks[0], " ".join(toks[i:])


def interpose_bulk_memory(ll: str):
    """Redirect each memcpy, memmove and memset whose destination is not an alloca, or
    derived from one, to the engine, so its writes are logged.

    Returns (transformed ll, number of intrinsic calls redirected).
    """
    out, n = [], 0
    local = set()
    for line in ll.split('\n'):
        if line.startswith('define'):
            local = set()
        m = _ALLOCA.match(line)
        if m:
            local.add(m.group(1)); out.append(line); continue
        m = _DERIVED.match(line)
        if m:
            if any(o in local for o in _OPERAND.findall(m.group(2))):
                local.add(m.group(1))
            out.append(line); continue
        m = _MEMI.match(line)
        if m:
            indent, kind, args, _attrs, tail = m.groups()
            parts = _split_top(args)
            if len(parts) >= 3:
                dst_t, dst_v = _arg_type_and_value(parts[0])
                if dst_v not in local:
                    mid_t, mid_v = _arg_type_and_value(parts[1])
                    len_t, len_v = _arg_type_and_value(parts[2])
                    out.append(f"{indent}call void @{_WRAP[kind]}"
                               f"({dst_t} {dst_v}, {mid_t} {mid_v}, {len_t} {len_v})"
                               f"{tail}")
                    n += 1
                    continue
        out.append(line)
    if n:
        decls = "\n".join(
            f"declare void @{w}(i8*, {'i8' if w.endswith('memset') else 'i8*'}, i64)"
            for w in sorted(set(_WRAP.values())))
        out.append(decls)
    return '\n'.join(out), n


# The callee of a call instruction. LLVM prints the whole function type before a
# varargs callee, so parenthesised spans before the callee are skipped; a constant
# expression in callee position (a call through a bitcast of a function) names no
# symbol and is read as indirect.
_CALL_KW = re.compile(r'\bcall\b')


def _callee(line: str):
    """("direct", name) or ("indirect", operand) for the call on this line, else None."""
    m = _CALL_KW.search(line)
    if not m:
        return None
    i, skipped = m.end(), False
    while True:
        j = line.find('(', i)
        if j < 0:
            return None
        head = line[i:j].split()
        if not head:
            return ("indirect", None) if skipped else None
        tok = head[-1]
        if tok.startswith('@'):
            return ("direct", tok[1:])
        # `call %struct.x* (%struct.x*, i32, ...) @f(...)`: a named or pointer return type
        # before a variadic call's parameter types is not an operand.
        if tok.startswith('%') and not (tok.endswith('*') or
                                        tok.startswith(('%struct.', '%union.', '%class.'))):
            return ("indirect", tok)
        span = _paren_span(line, j)
        if span is None:
            return None
        i, skipped = j + len(span) + 2, True


def _is_indirect_call(line: str) -> bool:
    c = _callee(line)
    return c is not None and c[0] == "indirect"


def _engine_owned(name: str) -> bool:
    """The runtime's own symbols by exact name, never a vp_ prefix test, so a candidate
    cannot opt out of the escape analysis by naming a helper."""
    if name.startswith(("llvm.dbg", "llvm.lifetime", "__sanitizer_cov")):
        return True
    try:
        from engine import engine_symbols
    except Exception:
        return name.startswith("vp_")          # standalone use, no engine module
    return name in engine_symbols()


def taint_escapes(ll: str, fn: str, arg_index: int):
    """Where the sink pointer leaves what the bound probe can follow (ptrtoint, a call
    argument, a store to reachable memory, an indirect call, a symbolically indexed
    container), by the splicer's own derivation.
    """
    root = _sink_root(ll, fn, arg_index)
    body = _fn_body(ll, fn)
    if root is None or body is None:
        return []
    tainted, containers, uncertain = _sink_taint(body, root)
    # Addresses of a container, under any cast or field: a callee can reload the
    # sink pointer through one.
    container_addrs = set(containers) | {n for n, (b, _) in _ptr_keys(body).items()
                                         if b in containers}
    escapes = []
    # A pointer value reloaded from a spill slot, keyed by the slot, so that two
    # reloads of one slot compare equal; the frame's own memory, addressed directly,
    # is kept apart from memory a reloaded pointer points to.
    lines = body.split('\n')
    direct = {m.group(1) for m in (_ALLOCA.match(l) for l in lines) if m}
    val, in_global = {}, set()
    for l in lines:
        m = re.match(r'\s*(%[\w.\-]+)\s*=\s*load\s+[^,]+,\s*[^,]+\s+(%[\w.\-]+)', l)
        d = _DERIVED.match(l)
        if m:
            val[m.group(1)] = m.group(2) if m.group(2) in direct else val.get(m.group(2), m.group(2))
        elif d:
            op = _derived_operand(d.group(2))
            if op in direct:
                direct.add(d.group(1))
            elif op in val:
                val[d.group(1)] = val[op]
            # An address inside a global: its base names one, or derives from one.
            if '@' in d.group(2).split('!dbg')[0] or op in in_global:
                in_global.add(d.group(1))
    # A pointer the derivation could not pin to a field is reported as an escape.
    if uncertain:
        escapes.append(("symbolic index", f"{len(uncertain)} load(s) reached through "
                                          f"a symbolically indexed container"))
    # A tainted pointer stored through memory the frame does not own can be
    # reloaded by a callee that reaches that memory: the pointer it was stored
    # through, once handed to a call, or a global, which every call reaches.
    stashed = set()
    for line in body.split('\n'):
        a = _ASSIGN.match(line)
        if a and a.group(2).startswith('ptrtoint'):
            if set(_SSA.findall(a.group(2))) & tainted:
                escapes.append(("ptrtoint", line.strip()))
                continue
        # The destination is read whole: an element of a global aggregate is a
        # constant expression with commas of its own, `getelementptr (... @g ...)`.
        st = _STORE.match(line)
        parts = _split_top(st.group(1).split('!dbg')[0]) if st else []
        if len(parts) >= 2 and _last_tok(parts[0]) in tainted:
            dst = _last_tok(parts[1])
            if '@' in parts[1] or dst in in_global:
                escapes.append(("store to global", line.strip()))
            elif dst in val:
                stashed.add(val[dst])
            continue
        c = _callee(line)
        if c and c[0] == "direct" and not _engine_owned(c[1]):
            arglist = line[line.index('(', line.index('@' + c[1])):]
            args = set(_SSA.findall(arglist))
            if args & tainted:
                escapes.append(("call " + c[1], line.strip()))
            elif args & container_addrs:
                escapes.append(("container address handed to " + c[1], line.strip()))
            elif stashed and any(val.get(x) in stashed for x in args):
                escapes.append(("stored pointer handed to " + c[1], line.strip()))
            continue
        # An indirect call names no callee, so its arguments are checked here.
        if c and c[0] == "indirect":
            arglist = line[line.index('('):] if '(' in line else line
            if set(_SSA.findall(arglist)) & (tainted | container_addrs):
                escapes.append(("indirect call", line.strip()))
    return escapes


def splice_call_events(ll: str):
    """Place `vp_call_event(id)` before every call, in every defined function, whose
    callee this module only declares: the runtime logs the sequence into the window's
    observation, so a call a candidate moves, drops or wraps in a helper is a change
    in behaviour. Engine symbols, KLEE's, and intrinsics (observed through their
    effects) are not events; an indirect call is the event -1. Returns (ll, count)."""
    declared = set(re.findall(r'^declare[^@]*@([\w.$]+)', ll, re.M))
    out, n, in_fn = [], 0, False
    for line in ll.split('\n'):
        if _DEFINE_FN.match(line):
            in_fn = True
        elif line.startswith('}'):
            in_fn = False
        elif in_fn:
            c = _callee(line)
            if c and c[0] == "indirect":
                out.append(f"  call void @vp_call_event(i32 -1)"); n += 1
            elif (c and c[1] in declared and not _engine_owned(c[1])
                  and not c[1].startswith(('klee_', 'llvm.'))):
                out.append(f"  call void @vp_call_event(i32 {zlib.crc32(c[1].encode()) & 0x7fffffff})"); n += 1
        out.append(line)
    ll = '\n'.join(out)
    if n and 'declare void @vp_call_event(i32)' not in ll:
        ll += '\ndeclare void @vp_call_event(i32)\n'
    return ll, n


def splice_block_coverage(ll: str, fn: str):
    """Probe every basic block of @fn, numbered in order, for a coverage bitmap.

    Returns (transformed ll, number of blocks).
    """
    body = _fn_body(ll, fn)
    if body is None:
        return ll, 0
    # A block no branch names has no predecessors (clang -O0 leaves one after a noreturn
    # call); it is neither probed nor counted.
    live = {m.group(1) for m in re.finditer(r'\blabel\s+(%[%\w.\-]+)', body)}
    out, in_fn, n = [], False, 0
    lines = ll.split('\n')
    i = 0
    while i < len(lines):
        line = lines[i]
        if not in_fn and re.match(r'^define\b.*@' + re.escape(fn) + r'\b', line):
            in_fn = True
            out.append(line)
            out.append(f"  call void @vp_cov_hit(i32 {n})")
            n += 1
            i += 1
            continue
        if in_fn:
            if line.startswith('}'):
                in_fn = False
                out.append(line); i += 1; continue
            m = _LABEL.match(line.strip())
            if m:
                out.append(line)
                j = i + 1
                while j < len(lines) and _PHI.match(lines[j]):
                    out.append(lines[j]); j += 1
                if ("%" + m.group(1)) not in live:
                    i = j
                    continue
                out.append(f"  call void @vp_cov_hit(i32 {n})")
                n += 1
                i = j
                continue
        out.append(line); i += 1
    text = '\n'.join(out)
    if "declare void @vp_cov_hit(i32)" not in text:
        m = re.search(r'^declare\b', text, re.M)
        decl = "declare void @vp_cov_hit(i32)\n"
        text = (text[:m.start()] + decl + text[m.start():]) if m else text + "\n" + decl
    return text, n

# ---------------------------------------------------------------- pruning
# A state that can no longer reach the sink or a changed block is classified where
# it stands: from there both versions execute the same unchanged code on the same
# pre-state. Reachability is over-approximated (an unresolved, indirect or
# indirectbr call counts as reaching) and decided in the function under test only.
_CALLEE_NAME = re.compile(r'\bcall\b[^@\n]*@([\w.$]+)\s*\(')
_SITE = re.compile(r'@vp_(bound_check|region_hit)\w*\(')
_BENIGN_CALLEES = ('llvm.dbg.', 'llvm.lifetime.', 'llvm.memcpy', 'llvm.memmove',
                   'llvm.memset', '__sanitizer_cov_', 'vp_cov_hit', 'vp_cov_memcpy',
                   'vp_cov_memmove', 'vp_cov_memset', 'vp_prune')

def _functions(ll: str):
    """name -> blocks, each (label, lines). The entry block's label is None."""
    fns, lines, i = {}, ll.split('\n'), 0
    while i < len(lines):
        m = re.match(r'^define\b.*@([\w.$]+)\s*\(', lines[i])
        if not m:
            i += 1; continue
        blocks = [[None, []]]
        i += 1
        while i < len(lines) and not lines[i].startswith('}'):
            lm = _LABEL.match(lines[i].strip())
            if lm:
                blocks.append([lm.group(1), []])
            else:
                blocks[-1][1].append(lines[i])
            i += 1
        fns[m.group(1)] = blocks
        i += 1
    return fns


def _reaches(text: str, fns, live_fns) -> bool:
    """Whether this block's own instructions can reach an interesting site."""
    if _SITE.search(text) or 'indirectbr' in text or 'callbr' in text:
        return True
    for line in text.split('\n'):
        if _is_indirect_call(line):
            return True
        m = _CALLEE_NAME.search(line)
        if m:
            c = m.group(1)
            if c in live_fns or (c not in fns and not c.startswith(_BENIGN_CALLEES)):
                return True
    return False


def _live_functions(fns):
    """Functions from which a probe site is reachable, to a fixpoint over calls."""
    live = set()
    changed = True
    while changed:
        changed = False
        for name, blocks in fns.items():
            if name in live:
                continue
            text = '\n'.join(l for _, ls in blocks for l in ls)
            if _reaches(text, fns, live):
                live.add(name); changed = True
    return live


def _dead_blocks(blocks, fns, live_fns):
    """Indices of blocks in one function from which no probe site is reachable."""
    idx = {lab: k for k, (lab, _) in enumerate(blocks)}
    succ, target = [], []
    for lab, ls in blocks:
        text = '\n'.join(ls)
        succ.append({idx[x] for x in re.findall(r'label %([\w.\-]+)', text) if x in idx})
        target.append(_reaches(text, fns, live_fns))
    live = {k for k, t in enumerate(target) if t}
    changed = True
    while changed:
        changed = False
        for k in range(len(blocks)):
            if k not in live and succ[k] & live:
                live.add(k); changed = True
    return {k for k in range(len(blocks)) if k not in live}


def dead_blocks(ll: str, fn: str):
    """Indices of blocks of @fn from which no probe site is reachable, or None
    when the module does not define it."""
    fns = _functions(ll)
    if fn not in fns:
        return None
    return _dead_blocks(fns[fn], fns, _live_functions(fns))


def prune_admissible(vul_ll: str, vul_fn: str) -> bool:
    """Whether the candidate may carry prune probes: only when the vulnerable version
    reaches no bound check and no changed block from its entry, since a prune ends the
    state before the vulnerable run."""
    dead = dead_blocks(vul_ll, vul_fn)
    return dead is not None and 0 in dead


def splice_prune(ll: str, fn: str, variant: int):
    """A prune probe at the entry of every block of @fn that cannot reach the sink
    or a changed block. Returns (transformed ll, number of probes).

    Placing these is only sound where prune_admissible says so; the caller checks.
    """
    fns = _functions(ll)
    if fn not in fns:
        return ll, 0
    dead = _dead_blocks(fns[fn], fns, _live_functions(fns))
    if not dead:
        return ll, 0
    out, in_fn, k, n = [], False, 0, 0
    lines, i = ll.split('\n'), 0
    probe = f"  call void @vp_prune(i32 {variant})"
    while i < len(lines):
        line = lines[i]
        if not in_fn and re.match(r'^define\b.*@' + re.escape(fn) + r'\s*\(', line):
            in_fn, k = True, 0
            out.append(line)
            if 0 in dead:
                out.append(probe); n += 1
            i += 1; continue
        if in_fn:
            if line.startswith('}'):
                in_fn = False; out.append(line); i += 1; continue
            if _LABEL.match(line.strip()):
                k += 1
                out.append(line)
                j = i + 1
                while j < len(lines) and (_PHI.match(lines[j]) or 'landingpad' in lines[j]):
                    out.append(lines[j]); j += 1
                if k in dead:
                    out.append(probe); n += 1
                i = j; continue
        out.append(line); i += 1
    text = '\n'.join(out)
    if "declare void @vp_prune(i32)" not in text:
        m = re.search(r'^declare\b', text, re.M)
        decl = "declare void @vp_prune(i32)\n"
        text = (text[:m.start()] + decl + text[m.start():]) if m else text + "\n" + decl
    return text, n


# ------------------------------------------------ object-gated access checks
# VP_SINK_OBJECT=1: every load and store in every defined function reports its address
# and width, and the runtime decides by address whether it left [base, E) of the sink object.
# An access that cannot be checked (unknown width, unparsed, atomic, inline asm, exception
# handling) raises SpliceError, reported as ACCESS_NOT_CHECKABLE.
class SpliceError(ValueError):
    """The module holds an access the instrumentation cannot check."""


ACCESS_DECL = ("declare void @vp_bound_check_w(i32, i8*, i64)\n"
               "declare void @vp_bound_check_range(i32, i8*, i64)\n"
               "declare void @vp_base(i8*)")

_GEP_DEF = re.compile(r'^\s*(%[\w.$\-]+)\s*=\s*getelementptr\s+(?:inbounds\s+)?(.*)$')
_CAST_DEF = re.compile(r'^\s*(%[\w.$\-]+)\s*=\s*bitcast\s+(.*?)\s+to\s+[^,]*?(?:,\s*!.*)?$')


def _declare_base(text):
    if "call void @vp_base(" in text and "declare void @vp_base(" not in text:
        text += "\ndeclare void @vp_base(i8*)\n"
    return text


_DBG = re.compile(r'!dbg ![0-9]+')
_PTR_SLOT = re.compile(r'^\s*(%[\w.$\-]+)\s*=\s*alloca\s+([^,]*\*)\s*(?:,.*)?$')
_PTR_STORE = re.compile(r'^\s*store\s+(?:volatile\s+)?')


class _Bases:
    """The pointer each address is based on, within one function: the operand that a chain of
    getelementptr and bitcast instructions starts from (the C standard's "based on"). A pointer
    kept in a local slot keeps its base in a shadow slot beside it, so a reload recovers it."""

    def __init__(self):
        self.of, self.slots, self.n = {}, set(), 0

    @staticmethod
    def shadow(slot):
        return "%vpb." + slot[1:]

    def through_slots(self, line):
        """Lines to add after `line`: a shadow slot for a pointer slot, the base stored beside a
        pointer stored to one, and the base loaded beside a pointer loaded from one."""
        m = _PTR_SLOT.match(line)
        if m:
            self.slots.add(m.group(1))
            sh = self.shadow(m.group(1))
            return [f"  {sh} = alloca i8*", f"  store i8* null, i8** {sh}"]
        if _PTR_STORE.match(line) and not line.lstrip().startswith("store atomic"):
            parts = _strip_meta(_PTR_STORE.sub("", line, count=1))
            if len(parts) == 2:
                try:
                    vty, val = _split_type_value(parts[0])
                    _pty, addr = _split_type_value(parts[1])
                except SpliceError:
                    return []
                if addr in self.slots and (vty.endswith('*') or vty == 'ptr'):
                    bty, bval = self.of.get(val, (vty, val))
                    if bval == "null" or bval.startswith(("%", "@")):
                        b = "null" if bval == "null" else f"bitcast ({bty} {bval} to i8*)" \
                            if bval.startswith("@") else None
                        if b is None:
                            self.n += 1
                            tmp = f"%vpbs{self.n}"
                            return [f"  {tmp} = bitcast {bty} {bval} to i8*",
                                    f"  store i8* {tmp}, i8** {self.shadow(addr)}"]
                        return [f"  store i8* {b}, i8** {self.shadow(addr)}"]
            return []
        m = _LOAD_RE.match(line)
        if m:
            parts = _strip_meta(m.group(2).replace("volatile ", "", 1))
            if len(parts) == 2:
                try:
                    _pty, addr = _split_type_value(parts[1])
                except SpliceError:
                    return []
                vty = parts[0].strip()
                if addr in self.slots and (vty.endswith('*') or vty == 'ptr'):
                    b = "%vpbl." + m.group(1)[1:]
                    self.of[m.group(1)] = ("i8*", b)
                    return [f"  {b} = load i8*, i8** {self.shadow(addr)}"]
        return []

    def feed(self, line):
        if _DEFINE.match(line):
            self.of, self.slots = {}, set()
            return
        m = _GEP_DEF.match(line)
        if m:
            parts = _split_top(m.group(2))
            if len(parts) >= 2:
                self._link(m.group(1), parts[1])
            return
        m = _CAST_DEF.match(line)
        if m:
            self._link(m.group(1), m.group(2))

    def _link(self, name, operand):
        try:
            ty, val = _split_type_value(operand)
        except SpliceError:
            return
        if re.fullmatch(r'[%@][\w.$\-]+', val) and (ty.endswith('*') or ty == 'ptr'):
            self.of[name] = self.of.get(val, (ty, val))

    def call(self, addr, tmp, indent="  "):
        """The lines that name `addr`'s base for the next check, or [] when it is its own."""
        b = self.of.get(addr)
        if b is None or b[1] == addr:
            return []
        if b[1].startswith('@'):
            return [f"{indent}call void @vp_base(i8* bitcast ({b[0]} {b[1]} to i8*))"]
        return [f"{indent}{tmp} = bitcast {b[0]} {b[1]} to i8*",
                f"{indent}call void @vp_base(i8* {tmp})"]

def _strip_meta(rest: str) -> str:
    """Drop trailing `, align N` / `, !dbg ...` operands from an instruction tail."""
    out = []
    for p in _split_top(rest):
        if p.startswith(('align ', '!', 'syncscope', 'nontemporal', 'invariant')):
            continue
        out.append(p)
    return out


def _width(ty: str):
    """Bytes accessed by a load/store of this type, or None when unknown.

    Only what -O0 C reaches through scalar accesses is sized. Everything else
    (x86_fp80, vectors, aggregates, half, fp128) is refused rather than guessed:
    a wrong width in either direction would be a silent gap or a conviction.
    """
    ty = ty.strip()
    m = re.fullmatch(r'i(\d+)', ty)
    if m:
        return max(1, (int(m.group(1)) + 7) // 8)
    if ty.endswith('*') or ty == 'ptr':     # typed pointer, or LLVM 15's opaque one
        return 8
    if ty == 'float':
        return 4
    if ty == 'double':
        return 8
    return None


_LOAD_RE  = re.compile(r'^\s*(%[\w.$\-]+)\s*=\s*load\s+(.*)$')
_STORE_RE = re.compile(r'^\s*store\s+(.*)$')
_TYPE_WORD = re.compile(r'^(?:i\d+|float|double|half|bfloat|x86_fp80|fp128|ppc_fp128|x86_mmx|x86_amx|'
                        r'%[\w.$\-]+|\[.*\]|\{.*\}|<.*>|void|label|token|metadata|opaque)(?:\s*\*+)?$')


def _parse_access(line: str):
    """(kind, value_type, ptr_type, address) for a load or store line, else None.

    Raises SpliceError on an access it cannot parse or must not check: atomics,
    and any load/store spelled in a way the parser does not recognise. Silence
    would be a check that never existed.
    """
    m = _LOAD_RE.match(line)
    if m:
        rest = m.group(2)
        if rest.startswith('atomic'):
            raise SpliceError(f"atomic load: {line.strip()}")
        if rest.startswith('volatile '):
            rest = rest[len('volatile '):]
        parts = _strip_meta(rest)
        if len(parts) != 2:
            raise SpliceError(f"unparsed load: {line.strip()}")
        vty, ptr = parts
        pty, addr = _split_type_value(ptr)
        return "load", vty, pty, addr
    m = _STORE_RE.match(line)
    if m:
        rest = m.group(1)
        if rest.startswith('atomic'):
            raise SpliceError(f"atomic store: {line.strip()}")
        if rest.startswith('volatile '):
            rest = rest[len('volatile '):]
        parts = _strip_meta(rest)
        if len(parts) != 2:
            raise SpliceError(f"unparsed store: {line.strip()}")
        val, ptr = parts
        vty, _ = _split_type_value(val)
        pty, addr = _split_type_value(ptr)
        return "store", vty, pty, addr
    return None


def _split_type_value(tv: str):
    """'i8* %p' -> ('i8*', '%p'); handles nested types and constant expressions."""
    tv = tv.strip()
    # the value is the last top-level token: an SSA name, a global, a constant
    # expression `getelementptr (...)`, `bitcast (...)`, or a literal
    depth, i = 0, len(tv) - 1
    # walk back over one balanced trailing group, if the value is a constexpr
    if tv.endswith(')'):
        j = i
        while j >= 0:
            if tv[j] == ')': depth += 1
            elif tv[j] == '(': depth -= 1
            if depth == 0:
                break
            j -= 1
        # the keyword before the group (getelementptr inbounds / bitcast / ...)
        k = tv.rfind(' ', 0, j)
        head = tv[:k].strip() if k > 0 else ''
        # back over `inbounds` and the opcode
        toks = head.split()
        while toks and toks[-1] in ('inbounds', 'getelementptr', 'bitcast', 'inttoptr',
                                    'ptrtoint', 'addrspacecast', 'nsw', 'nuw', 'select',
                                    'add', 'sub', 'mul', 'icmp', 'exact'):
            toks.pop()
        ty = ' '.join(toks)
        val = tv[len(ty):].strip()
        return ty, val
    k = tv.rfind(' ')
    if k < 0:
        raise SpliceError(f"unparsed operand: {tv}")
    return tv[:k].strip(), tv[k + 1:].strip()


_DEFINE = re.compile(r'^define\b[^@]*@([\w.$\-]+)\s*\(')
_ATOMIC_OPS = re.compile(r'^\s*(?:%[\w.$\-]+\s*=\s*)?(?:atomicrmw|cmpxchg|va_arg)\b')
_ASM = re.compile(r'\bcall\b[^"]*\basm\b')


def splice_access_checks(ll: str, variant: int):
    """Width-aware checks before every load and store in every defined function,
    gated by runtime address with no static exemption for frame locals (a gep rooted
    at an alloca can address the sink object).

    Returns (transformed ll, stats) with stats = {"checks": n, "per_fn": {fn: n}}.
    Raises SpliceError on anything it cannot check.
    """
    out, n, per_fn, fn = [], 0, {}, None
    bases = _Bases()
    for line in ll.split('\n'):
        bases.feed(line)
        d = _DEFINE.match(line)
        if d:
            fn = d.group(1)
            per_fn.setdefault(fn, 0)
        if fn is not None:
            if _ATOMIC_OPS.match(line):
                raise SpliceError(f"{fn}: atomic operation: {line.strip()}")
            if _ASM.search(line) or line.lstrip().startswith('callbr'):
                raise SpliceError(f"{fn}: inline asm: {line.strip()}")
            if line.lstrip().startswith(('invoke ', 'landingpad')) or ' = invoke ' in line:
                raise SpliceError(f"{fn}: exception-handling instruction: {line.strip()}")
        acc = _parse_access(line) if fn is not None else None
        if acc:
            kind, vty, pty, addr = acc
            w = _width(vty)
            if w is None:
                raise SpliceError(f"{fn}: {kind} of unknown width ({vty}): {line.strip()}")
            tmp = f"%vpsk{n}"; n += 1
            per_fn[fn] += 1
            out.append(f"  {tmp} = bitcast {pty} {addr} to i8*")
            dbg = _DBG.search(line)
            dbg = f", {dbg.group(0)}" if dbg else ""
            out.extend(bases.call(addr, f"%vpsb{n}"))
            out.append(f"  call void @vp_bound_check_w(i32 {variant}, i8* {tmp}, i64 {w}){dbg}")
        out.append(line)
        if fn is not None:
            out.extend(bases.through_slots(line))
    text = '\n'.join(out)
    if "declare void @vp_bound_check_w(" not in text:
        m = re.search(r'^declare\b', text, re.M)
        text = (text[:m.start()] + ACCESS_DECL + "\n" + text[m.start():]) if m \
            else text + "\n" + ACCESS_DECL + "\n"
    return _declare_base(text), {"checks": n, "per_fn": per_fn}


_COV_WIDTHS = (1, 2, 4, 8, 16)


_MEM_INTRINSIC_CALL = re.compile(r"^\s*call void @llvm\.(?:memcpy|memmove|memset)\.")
_DBG_ATTACH = re.compile(r", !dbg (![0-9]+)")


def dbg_for_mem_intrinsics(ll: str):
    """(ll, n): a call to llvm.memcpy, memmove or memset that clang emitted with no !dbg (a coerced struct return's
    copy) takes the location of the nearest instruction before it in its function, else the next one.
    KLEE lowers such a call to its own memcpy, which has debug info, and LLVM's verifier refuses an inlinable call
    with no location in a function that has one ("Broken module found")."""
    rows = ll.split("\n")
    n, start = 0, None
    for i, r in enumerate(rows):
        if _DEFINE.match(r):
            start = i
            continue
        if start is None:
            continue
        if r.startswith("}"):
            start = None
            continue
        if _MEM_INTRINSIC_CALL.match(r) and "!dbg" not in r:
            loc = None
            for j in range(i - 1, start, -1):
                m = _DBG_ATTACH.search(rows[j])
                if m:
                    loc = m.group(1); break
            if loc is None:
                for j in range(i + 1, len(rows)):
                    if rows[j].startswith("}"):
                        break
                    m = _DBG_ATTACH.search(rows[j])
                    if m:
                        loc = m.group(1); break
            if loc is not None:
                rows[i] = r + ", !dbg " + loc
                n += 1
    return "\n".join(rows), n


def cover_odd_stores(ll: str):
    """(ll, n): every store SanitizerCoverage's trace-stores leaves without a callback, a width other than 1, 2, 4, 8
    or 16 bytes (a 48-bit bitfield's `store i48`), is given the callbacks of power-of-two pieces that cover
    exactly its bytes, so the undo log records it like any other store (check_store_instrumentation)."""
    out, n, prev = [], 0, ""
    for line in ll.split('\n'):
        s = line.strip()
        try:                                    # an access it cannot parse is refused by the checks after
            acc = _parse_access(line) if s.startswith('store ') else None
        except SpliceError:
            acc = None
        if acc and not prev.startswith('call void @__sanitizer_cov_store'):
            _kind, vty, pty, addr = acc
            w = _width(vty)
            if w and w not in _COV_WIDTHS:
                base = f"%vpos{n}"; n += 1
                out.append(f"  {base} = bitcast {pty} {addr} to i8*")
                off = 0
                while off < w:
                    sz = next(p for p in (8, 4, 2, 1) if p <= w - off)
                    g, c = f"%vpos{n}g", f"%vpos{n}c"; n += 1
                    out.append(f"  {g} = getelementptr i8, i8* {base}, i64 {off}")
                    out.append(f"  {c} = bitcast i8* {g} to i{8 * sz}*")
                    out.append(f"  call void @__sanitizer_cov_store{sz}(i{8 * sz}* {c})")
                    off += sz
        out.append(line)
        if s:
            prev = s                            # the input's previous line: a callback trace-stores placed
    text = '\n'.join(out)
    if n:
        for sz in (1, 2, 4, 8):
            decl = f"declare void @__sanitizer_cov_store{sz}(i{8 * sz}*)"
            if f"@__sanitizer_cov_store{sz}(" in text and not re.search(
                    r"^declare[^\n]*@__sanitizer_cov_store%d\(" % sz, text, re.M):
                text += "\n" + decl + "\n"
    return text, n


def check_store_instrumentation(ll: str):
    """Refuse a module with a store not directly preceded by its __sanitizer_cov_store
    callback, or with an attribute that disables instrumentation."""
    if re.search(r'\b(?:nosanitize_coverage|no_sanitize|disable_sanitizer_instrumentation)\b', ll):
        raise SpliceError("the module carries an attribute that disables instrumentation "
                          "(nosanitize_coverage / no_sanitize / "
                          "disable_sanitizer_instrumentation)")
    prev, fn, body = "", None, []

    def check(fn, body):
        # the coverage pass skips a function whose entry block ends in `unreachable` (bfd's
        # abort-only stubs); control never leaves that block, so its stores end with the path
        ent = []
        for s in body:
            if re.match(r'^[\w.$\-]+:', s):
                break
            ent.append(s)
            if re.match(r'^(?:br|ret|switch|indirectbr|resume|unreachable)\b', s):
                break
        if ent and re.match(r'^unreachable\b', ent[-1]):
            return
        prev = ""
        for s in body:
            if s.startswith('store ') and not prev.startswith('call void @__sanitizer_cov_store'):
                raise SpliceError(f"{fn}: a store the undo log does not see: {s}")
            prev = s
    for line in ll.split('\n'):
        d = _DEFINE.match(line)
        if d:
            fn = d.group(1); body = []; continue
        if fn is None:
            continue
        if line.startswith('}'):
            check(fn, body)
            fn = None; continue
        s = line.strip()
        if s:
            body.append(s)


_CALL_LINE = re.compile(r'\bcall\b[^@\n]*@([\w.$\-]+)\s*\(')
# Intrinsics that touch no memory the tool needs to see. Anything else under
# llvm.* is refused: a masked load or an atomic memcpy is an access the callbacks
# never report.
_PURE_INTRINSICS = ('llvm.dbg.', 'llvm.lifetime.', 'llvm.trap', 'llvm.ubsantrap',
                    'llvm.expect', 'llvm.assume', 'llvm.bswap', 'llvm.ctlz', 'llvm.cttz',
                    'llvm.ctpop', 'llvm.abs', 'llvm.smax', 'llvm.smin', 'llvm.umax',
                    'llvm.umin', 'llvm.fabs', 'llvm.sqrt', 'llvm.floor', 'llvm.ceil',
                    'llvm.trunc', 'llvm.round', 'llvm.rint', 'llvm.nearbyint',
                    'llvm.copysign', 'llvm.fma', 'llvm.fmuladd', 'llvm.minnum',
                    'llvm.maxnum', 'llvm.pow', 'llvm.exp', 'llvm.log', 'llvm.sin',
                    'llvm.cos', 'llvm.sadd.', 'llvm.uadd.', 'llvm.ssub.', 'llvm.usub.',
                    'llvm.smul.', 'llvm.umul.', 'llvm.sadd.sat', 'llvm.fshl', 'llvm.fshr',
                    'llvm.bitreverse', 'llvm.is.constant', 'llvm.donothing',
                    'llvm.stacksave', 'llvm.stackrestore', 'llvm.objectsize',
                    'llvm.prefetch', 'llvm.sideeffect', 'llvm.experimental.noalias')
_BULK_INTRINSICS = ('llvm.memcpy.p', 'llvm.memmove.p', 'llvm.memset.p')


def _defined_functions(ll: str):
    return set(re.findall(r'^define\b[^@]*@([\w.$\-]+)\s*\(', ll, re.M))


def defined_symbols(ll: str):
    """{name: (kind, linkage)} for every function and global variable the module
    defines; kind is "function" or "global", linkage "external", "internal" or
    "private". Declarations (`declare`, `= external global`) are not definitions."""
    out = {}
    for m in re.finditer(r'^define\b([^@]*)@([\w.$\-]+)\s*\(', ll, re.M):
        attrs = m.group(1)
        out[m.group(2)] = ("function",
                           "internal" if " internal " in f" {attrs} " else
                           "private" if " private " in f" {attrs} " else "external")
    for m in re.finditer(r'^@([\w.$\-]+)\s*=\s*([^\n]*?)\b(?:global|constant)\b', ll, re.M):
        attrs = m.group(2)
        if re.search(r'\bexternal\b', attrs):
            continue                             # a declaration, not a definition
        out[m.group(1)] = ("global",
                           "internal" if re.search(r'\binternal\b', attrs) else
                           "private" if re.search(r'\bprivate\b', attrs) else "external")
    return out


_AT_NAME = re.compile(r'@"?([\w.$]+)"?')


def address_taken_externals(texts, stubbed=()):
    """Declared-only functions whose address appears outside a direct call in `texts`.
    With none, an indirect call cannot leave instrumented code."""
    defined, declared = set(stubbed), set()
    for t in texts:
        defined |= _defined_functions(t)
        declared |= {m.group(1) for m in re.finditer(r'^declare\b[^@\n]*@"?([\w.$]+)"?\s*\(', t, re.M)}
    out = set()
    for t in texts:
        for line in t.split('\n'):
            st = line.lstrip()
            if not st or st.startswith(('declare', 'define', '!', ';', 'attributes')):
                continue
            c = _callee(line)
            skip = None
            if c and c[0] == "direct":
                m = re.search(r'@"?' + re.escape(c[1]) + r'"?\s*\(', line)
                skip = m.start() if m else None
            for m in _AT_NAME.finditer(line):
                if m.start() == skip:
                    continue
                n = m.group(1)
                if n in declared and n not in defined and not n.startswith(
                        ('llvm.', 'klee_', 'vp_', 'vp__', '__sanitizer_cov')):
                    out.add(n)
    return out


def drop_resolved_indirect(escapes, texts, stubbed=()):
    """The escapes without the indirect calls, where no function the program uses as
    data is outside instrumented code (address_taken_externals); unchanged otherwise.
    Returns (escapes, how many indirect calls were resolved this way)."""
    if not any(k == "indirect call" for k, _ in escapes):
        return escapes, 0
    if address_taken_externals(texts, stubbed):
        return escapes, 0
    kept = [e for e in escapes if e[0] != "indirect call"]
    return kept, len(escapes) - len(kept)


# what an indirect-call dispatcher (stubs.redirect_indirect, vpic.<k>) calls: the replay and the target
# tokens the harness defines, and the published cut
DISPATCHER_CALLS = frozenset({"vp_program_function", "vp_rr_ret", "vp_rr_out", "vp_rr_left", "klee_print_expr"})

# the replay accessors the harness defines, which a closure.h stand-in calls to answer a recorded call
REPLAY_ACCESSORS = frozenset({"vp_rr_ret", "vp_rr_out", "vp_rr_left", "vp_rr_put", "vp_rr_count", "vp_rr_mod",
                              "vp_rr_at", "vp_rr_past_c"})
_C_DEF = re.compile(r"^[ \t]*(?:static\s+|inline\s+|const\s+|unsigned\s+|signed\s+|struct\s+\w+\s*)*"
                    r"[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;{)]*\)\s*\{", re.M)


def closure_standins(text):
    """Names of the functions a closure.h text defines: the stand-ins compiled into the module."""
    body = re.sub(r"/\*.*?\*/|//[^\n]*", "", text or "", flags=re.S)
    return frozenset(_C_DEF.findall(body))


def standin_replays(ll: str, standins=()):
    """The stand-ins whose body answers through a replay accessor: F's calls to them are replayed."""
    out, fn = set(), None
    for line in (ll or "").split('\n'):
        d = _DEFINE.match(line)
        if d:
            fn = d.group(1); continue
        if fn is None:
            continue
        if line.startswith('}'):
            fn = None; continue
        cm = _CALL_LINE.search(line)
        if cm and fn in standins and cm.group(1) in REPLAY_ACCESSORS:
            out.add(fn)
    return out


# Intrinsics on the calling frame alone: a variadic function's va_list (va_start, va_copy, va_end) and the stack
# pointer's save and restore. KLEE implements them, and the frame is not pre-state, so the undo log needs nothing.
_FRAME_INTRINSICS = ('llvm.va_start', 'llvm.va_end', 'llvm.va_copy', 'llvm.stacksave', 'llvm.stackrestore')


def module_escapes(ll: str, callbacks=(), stubbed=(), standins=()):
    """Where control leaves checked code: a declared-only callee, an indirect call, an
    intrinsic that touches memory. Calls to `callbacks` are counted instead, and
    `stubbed` names are skipped. A replay accessor called from one of `standins`
    (closure.h's functions) is the engine's own call, as a dispatcher's is.
    Returns (escapes, callback_counts).
    """
    defined = _defined_functions(ll)
    escapes, counts = [], {}
    fn = None
    for line in ll.split('\n'):
        d = _DEFINE.match(line)
        if d:
            fn = d.group(1); continue
        if fn is None:
            continue
        if line.startswith('}'):
            fn = None; continue
        if _is_indirect_call(line):
            escapes.append(("indirect call", f"{fn}: {line.strip()}"))
            continue
        cm = _CALL_LINE.search(line)
        if not cm:
            continue
        c = cm.group(1)
        if c in defined:
            continue
        if c.startswith(_PURE_INTRINSICS) or c.startswith(_BULK_INTRINSICS) or c.startswith(_FRAME_INTRINSICS):
            continue
        if c.startswith('llvm.'):
            escapes.append(("intrinsic " + c, f"{fn}: {line.strip()}"))
            continue
        if c.startswith('__sanitizer_cov_') or _engine_owned(c):
            continue
        if c in callbacks:
            counts[c] = counts.get(c, 0) + 1
            continue
        if c in stubbed:
            continue
        if fn.startswith("vpic.") and c in DISPATCHER_CALLS:
            continue            # an indirect-call dispatcher (stubs.redirect_indirect): the engine's own calls
        if fn in standins and c in REPLAY_ACCESSORS:
            continue            # a closure.h stand-in answering a recorded call
        escapes.append(("call " + c, f"{fn}: {line.strip()}"))
    return escapes, counts


_ALLOCA_FULL = re.compile(r'^(\s*)(%[\w.$\-]+)\s*=\s*alloca\s+(.*)$')
FRAME_DECL = "declare void @vp_frame_local(i8*, i64)"


def splice_frame_locals(ll: str):
    """Register every alloca with the undo log (vp_frame_local) as it is made, so a
    callback's store into a frame local is known to be made inside the window. The size
    is the type's size times the array count. Runs last. Returns (ll, number registered).
    """
    out, k = [], 0
    for line in ll.split('\n'):
        out.append(line)
        m = _ALLOCA_FULL.match(line)
        if not m:
            continue
        indent, name, rest = m.groups()
        parts = _split_top(rest)
        ty = parts[0]
        if ty.startswith('inalloca '):
            ty = ty[len('inalloca '):].strip()
        count = None
        for x in parts[1:]:
            if x.startswith(('align', '!', 'addrspace')):
                continue
            count = x
        t = f"%vpfl{k}"; k += 1
        out.append(f"{indent}{t}.p = bitcast {ty}* {name} to i8*")
        out.append(f"{indent}{t}.e = getelementptr {ty}, {ty}* null, i32 1")
        out.append(f"{indent}{t}.s = ptrtoint {ty}* {t}.e to i64")
        size = f"{t}.s"
        if count is not None:
            cty, cval = count.split(None, 1)
            if cval.startswith('%') and cty != 'i64':
                out.append(f"{indent}{t}.c = zext {cty} {cval} to i64")
                cval = f"{t}.c"
            out.append(f"{indent}{t}.n = mul i64 {size}, {cval}")
            size = f"{t}.n"
        out.append(f"{indent}call void @vp_frame_local(i8* {t}.p, i64 {size})")
    text = '\n'.join(out)
    if k and "declare void @vp_frame_local(" not in text:
        m = re.search(r'^declare\b', text, re.M)
        text = (text[:m.start()] + FRAME_DECL + "\n" + text[m.start():]) if m \
            else text + "\n" + FRAME_DECL + "\n"
    return text, k


def rename_symbol(ll: str, old: str, new: str) -> str:
    """Every reference to @old becomes @new, and nothing that merely starts with it."""
    return re.sub(r'@' + re.escape(old) + r'(?![\w.$\-])', '@' + new, ll)


# Allocator calls go to the runtime's window-aware versions (vp_undolog.c).
_ALLOC = {"malloc": "vp_malloc", "calloc": "vp_calloc", "realloc": "vp_realloc", "free": "vp_free"}
# Libiberty's x-allocators (the allocator, a failed request the program's exit), under their own
# names and closure.h's stand-ins for them
_XALLOC = {"xmalloc": "vp_xmalloc", "xcalloc": "vp_xcalloc", "xrealloc": "vp_xrealloc",
           "hz_xmalloc": "vp_xmalloc", "hz_xcalloc": "vp_xcalloc", "hz_xrealloc": "vp_xrealloc"}


def _ir_type(s: str, i: int):
    """The LLVM type that starts at s[i]: (type text, index after it), or None."""
    n = len(s)
    while i < n and s[i] == ' ':
        i += 1
    j = i
    if s.startswith('<{', i):
        depth, j = 0, i
        while j < n:
            if s.startswith('<{', j): depth += 1; j += 2; continue
            if s.startswith('}>', j):
                depth -= 1; j += 2
                if depth == 0: break
                continue
            j += 1
    elif i < n and s[i] in '[{<':
        close = {'[': ']', '{': '}', '<': '>'}[s[i]]
        depth, j = 0, i
        while j < n:
            if s[j] == s[i]: depth += 1
            elif s[j] == close:
                depth -= 1
                if depth == 0: j += 1; break
            j += 1
    else:
        m = re.match(r'%"[^"]+"|%[\w.$-]+|i\d+|half|bfloat|float|double|x86_fp80|fp128|ppc_fp128|void|ptr', s[i:])
        if not m:
            return None
        j = i + m.end()
        k = j
        while k < n and s[k] == ' ':
            k += 1
        if k < n and s[k] == '(':                  # a function type, then its pointer
            depth = 0
            while k < n:
                if s[k] == '(': depth += 1
                elif s[k] == ')':
                    depth -= 1
                    if depth == 0: k += 1; break
                k += 1
            j = k
    while j < n and s[j] == '*':
        j += 1
    return s[i:j], j


_GLOBAL_DEF = re.compile(r'^(@[\w.$-]+|@"[^"]+") = ([^=]*?)\bglobal\b')
_CONST_DEF = re.compile(r'^(@[\w.$-]+|@"[^"]+") = ([^=]*?)\bconstant\b')


def global_key(ident):
    """The pairing key of a module global (register_module_globals): its name without the variant suffix, so the
    two variants' copies pair, and the harness names the module's own storage of a carved global by it."""
    return zlib.crc32(ident.encode()) & 0x7fffffff


def register_module_globals(ll: str, suffix: str, variant: int):
    """Append @vp_module_globals_<suffix>, registering each writable global as pre-state
    (vp_module_global) and each constant as an identity only (vp_module_symbol), keyed by
    its name without the variant suffix (a string literal by its content), so the two
    variants' copies pair. Returns (ll, how many writable globals were registered)."""
    import zlib
    calls, n_writable = [], 0
    for line in ll.split('\n'):
        m = _GLOBAL_DEF.match(line)
        ro = False
        if not m:
            m = _CONST_DEF.match(line)
            ro = True
        if not m:
            continue
        name, head = m.group(1), m.group(2)
        bare = name[1:].strip('"')
        literal = bare.startswith('.str')
        if literal and not ro:
            continue
        # The runtime's own globals are static in its own units, so a vp_ name here is the module's.
        if (bare.startswith(('llvm.', '__sanitizer')) or 'external' in head
                or 'section "llvm.metadata"' in line or 'thread_local' in head):
            continue
        t = _ir_type(line, m.end())
        if not t:
            continue
        ty = t[0]
        orig = re.sub(r'_' + re.escape(suffix) + r'$', '', bare)
        # a literal is paired by its bytes: .str numbering shifts when a patch adds one
        ident = line[m.end():] if literal else orig
        key = global_key(ident)
        callee = "vp_module_symbol" if ro else "vp_module_global"
        n_writable += not ro
        calls.append(f"  call void @{callee}(i8* bitcast ({ty}* {name} to i8*), "
                     f"i64 ptrtoint ({ty}* getelementptr ({ty}, {ty}* null, i32 1) to i64), "
                     f"i32 {key}, i32 {variant})")
    fn = (f"define void @vp_module_globals_{suffix}() {{\n" + "\n".join(calls) + "\n  ret void\n}\n")
    for callee in ("vp_module_global", "vp_module_symbol"):
        decl = f"declare void @{callee}(i8*, i64, i32, i32)\n"
        if decl.strip() not in ll:
            fn += decl
    return ll + "\n" + fn, n_writable


def interpose_allocator(ll: str):
    """Point the allocator calls of a module at the runtime's window-aware versions.
    A name the module defines itself is left alone. Returns (ll, names renamed)."""
    defined = defined_symbols(ll)
    done = []
    for name, to in sorted({**_ALLOC, **_XALLOC}.items()):
        if name in defined or not re.search(r'@' + re.escape(name) + r'(?![\w.$\-])', ll):
            continue
        if re.search(r'@' + re.escape(to) + r'(?![\w.$\-])', ll):
            # already declared under the new name: drop the old declaration, rename uses
            ll = re.sub(r'^declare[^\n]*@' + re.escape(name) + r'\([^\n]*\n', '', ll, flags=re.M)
        ll = rename_symbol(ll, name, to)
        done.append(name)
    return ll, done


_TARGET_ALLOC = {"vp_malloc": ("vp_target_malloc", "i8* @vp_target_malloc(i64, i32)"),
                 "vp_calloc": ("vp_target_calloc", "i8* @vp_target_calloc(i64, i64, i32)"),
                 "vp_realloc": ("vp_target_realloc", "i8* @vp_target_realloc(i8*, i64, i32)"),
                 "vp_xmalloc": ("vp_target_xmalloc", "i8* @vp_target_xmalloc(i64, i32)"),
                 "vp_xcalloc": ("vp_target_xcalloc", "i8* @vp_target_xcalloc(i64, i64, i32)"),
                 "vp_xrealloc": ("vp_target_xrealloc", "i8* @vp_target_xrealloc(i8*, i64, i32)")}
_TARGET_CALL = re.compile(r'@(' + "|".join(map(re.escape, _TARGET_ALLOC)) + r')\(')
_DILOC = re.compile(r'^(![0-9]+) = !DILocation\(line: (\d+)', re.M)


def bind_target_alloc(ll: str, site: dict):
    """The target object is an allocation F's run makes: in the function `site["function"]`, the
    allocator call (after interpose_allocator) at source line `site["line"]` becomes the runtime's
    vp_target_* with the call number `site["seq"]` (0 the first), whose seq-th call per version
    returns the engine's object at that version's extent (vp_undolog.c). A site without a line (engine.candidate_site: the patch changed the call's line) is the function's only call of the site's
    callee, none where it has more. Returns (ll, calls bound)."""
    fn, line, seq = site.get("function"), int(site.get("line") or 0), int(site.get("seq") or 0)
    want = None if line else {**_ALLOC, **_XALLOC}.get(site.get("callee") or "")
    lines = {m.group(1): int(m.group(2)) for m in _DILOC.finditer(ll)}
    out, inside, hits = [], False, []
    for ln in ll.split('\n'):
        if ln.startswith('define'):
            inside = re.search(r'@"?' + re.escape(fn or "") + r'"?\(', ln) is not None
        elif ln.startswith('}'):
            inside = False
        m = inside and _TARGET_CALL.search(ln)
        d = m and re.search(r'!dbg (![0-9]+)', ln)
        if m and (m.group(1) == want if want else (line and d and lines.get(d.group(1)) == line)):
            hits.append(len(out))
        out.append(ln)
    if want and len(hits) != 1:
        hits = []
    for i in hits:
        ln = out[i]
        m = _TARGET_CALL.search(ln)
        depth, j = 0, m.end() - 1
        while j < len(ln):                           # the call's closing parenthesis
            depth += {'(': 1, ')': -1}.get(ln[j], 0)
            if depth == 0:
                break
            j += 1
        to = _TARGET_ALLOC[m.group(1)][0]
        ln = (ln[:m.start()] + '@' + to + '(' + ln[m.end():j] + f', i32 {seq}' + ln[j:])
        out[i] = ln.replace(' noalias ', ' ', 1)    # the engine's object aliases across calls
    n = len(hits)
    text = '\n'.join(out)
    for name, (to, decl) in _TARGET_ALLOC.items():
        if '@' + to + '(' in text and f'declare {decl}' not in text:
            text += f"\ndeclare {decl}\n"
    return text, n


_SIZED_DECL = "declare i8* @vp_target_sized(i64, i32, i32, i32)"


def bind_target_sized(ll: str, site: dict):
    """Rewrite F's call to the program allocator site["callee"] (a module-defined recorded callee) into
    @vp_target_sized(size, head, tail, seq): the seq-th call returns the engine's object, the whole block,
    offset by site["head"] (the header before the pointer the callee returns) at extent head + size + tail,
    size the operand at index site["size_arg"]. Runs before replay_redirect, where the call still names the
    program callee. site["line"] None binds F's only call of it, none where it has more (bind_target_alloc's
    rule). Returns (ll, bound, const): const counts matched calls whose size operand is a literal (the arena
    gate). Only an i8*-returning callee is bound."""
    fn = site.get("function"); line = int(site.get("line") or 0); seq = int(site.get("seq") or 0)
    callee = site["callee"]; ai = int(site["size_arg"]); tail = int(site.get("tail") or 0)
    head = int(site.get("head") or 0)
    lines = {m.group(1): int(m.group(2)) for m in _DILOC.finditer(ll)}
    call_re = re.compile(r'(%[\w.$-]+)\s*=\s*call\s+([^@]+?)\s*@' + re.escape(callee) + r'\(')
    src, inside, hits = ll.split('\n'), False, []
    for i, ln in enumerate(src):
        if ln.startswith('define'):
            inside = re.search(r'@"?' + re.escape(fn or "") + r'"?\(', ln) is not None
        elif ln.startswith('}'):
            inside = False
        m = inside and call_re.search(ln)
        d = m and re.search(r'!dbg (![0-9]+)', ln)
        if m and ((not line) or (d and lines.get(d.group(1)) == line)) and m.group(2).strip() == 'i8*':
            hits.append(i)
    if not line and len(hits) != 1:
        hits = []
    out, bound, const = [], 0, 0
    for i, ln in enumerate(src):
        m = i in hits and call_re.search(ln)
        if m:
            res = m.group(1)
            lp = ln.index('(', m.end() - 1)
            depth, j = 0, lp
            while j < len(ln):
                depth += {'(': 1, ')': -1}.get(ln[j], 0)
                if depth == 0:
                    break
                j += 1
            args = _split_top(ln[lp + 1:j])
            if ai < len(args):
                sty, sval = _arg_type_and_value(args[ai])
                is_const = bool(re.fullmatch(r'-?\d+', sval))
                tailmd = ln[j + 1:]
                if sty == 'i64':
                    out.append(f'  {res} = call i8* @vp_target_sized(i64 {sval}, i32 {head}, i32 {tail}, i32 {seq})'
                               f'{tailmd}')
                    bound += 1; const += int(is_const); continue
                if re.fullmatch(r'i\d+', sty):
                    out.append(f'  %vpsz{bound} = zext {sty} {sval} to i64')
                    out.append(f'  {res} = call i8* @vp_target_sized(i64 %vpsz{bound}, i32 {head}, i32 {tail}, '
                               f'i32 {seq}){tailmd}')
                    bound += 1; const += int(is_const); continue
        out.append(ln)
    text = '\n'.join(out)
    if bound and _SIZED_DECL not in text:
        text += '\n' + _SIZED_DECL + '\n'
    return text, bound, const


def bind_target_site(ll: str, site: dict):
    """bind_target_alloc, and where the site's line binds no call in this module while the vulnerable F makes
    one call of the site's allocator (site["unique"], engine.candidate_site), F's only call of it."""
    text, n = bind_target_alloc(ll, site)
    if not n and site.get("line") and site.get("unique"):
        text, n = bind_target_alloc(ll, dict(site, line=None))
    return text, n


def interpose_bulk_memory_checked(ll: str, variant: int):
    """interpose_bulk_memory, plus object-gated range checks on both ranges of every
    memcpy and memmove, on the destination of every memset, local or not, and on both
    [p, p+n) of a memcmp or bcmp the module does not define (ASan's strict_memcmp).
    Returns (ll, redirected, checked).
    """
    out, n, k = [], 0, 0
    local = set()
    bases = _Bases()
    own = _defined_functions(ll)
    for line in ll.split('\n'):
        bases.feed(line)
        if line.startswith('define'):
            local = set()
        m = _SHIMBULK.match(line)
        if m:
            indent, parts = m.group(1), _split_top(m.group(3))
            if len(parts) == 3:
                len_t, len_v = _arg_type_and_value(parts[2])
                if len_t == 'i64':
                    # memcpy and memmove: the source, then the destination; memset: the destination
                    for a in ((parts[1], parts[0]) if m.group(2) != 'memset' else (parts[0],)):
                        a_t, a_v = _arg_type_and_value(a)
                        if a_t != 'i8*':
                            out.append(f"{indent}%vprc{k} = bitcast {a_t} {a_v} to i8*")
                            a_v = f"%vprc{k}"
                        out.extend(bases.call(a_v, f"%vprb{k}", indent))
                        out.append(f"{indent}call void @vp_bound_check_far(i32 {variant}, i8* {a_v}, i64 {len_v})")
                        k += 1
            out.append(line)
            continue
        m = _CMPCALL.match(line)
        if m and m.group(2) not in own:
            indent, parts = m.group(1), _split_top(m.group(3))
            if len(parts) != 3:
                raise SpliceError(f"unparsed {m.group(2)} call: {line.strip()}")
            len_t, len_v = _arg_type_and_value(parts[2])
            if len_t != 'i64':
                raise SpliceError(f"{m.group(2)} with a {len_t} length: {line.strip()}")
            for a in parts[:2]:
                a_t, a_v = _arg_type_and_value(a)
                if a_t != 'i8*':
                    out.append(f"{indent}%vprc{k} = bitcast {a_t} {a_v} to i8*")
                    a_v = f"%vprc{k}"
                out.extend(bases.call(a_v, f"%vprb{k}", indent))
                out.append(f"{indent}call void @vp_bound_check_range(i32 {variant}, i8* {a_v}, i64 {len_v})")
                k += 1
            out.append(line)
            continue
        m = _ALLOCA.match(line)
        if m:
            local.add(m.group(1)); out.append(line); continue
        m = _DERIVED.match(line)
        if m:
            if any(o in local for o in _OPERAND.findall(m.group(2))):
                local.add(m.group(1))
            out.append(line); continue
        m = _MEMI.match(line)
        if m:
            indent, kind, args, _attrs, tail = m.groups()
            parts = _split_top(args)
            if len(parts) < 3:
                raise SpliceError(f"unparsed bulk intrinsic: {line.strip()}")
            dst_t, dst_v = _arg_type_and_value(parts[0])
            mid_t, mid_v = _arg_type_and_value(parts[1])
            len_t, len_v = _arg_type_and_value(parts[2])
            if len_t != 'i64':
                raise SpliceError(f"bulk intrinsic with a {len_t} length: {line.strip()}")
            if kind != 'memset':
                out.extend(bases.call(mid_v, f"%vprb{k}", indent))
                out.append(f"{indent}call void @vp_bound_check_range(i32 {variant}, "
                           f"i8* {mid_v}, i64 {len_v})")
                k += 1
            out.extend(bases.call(dst_v, f"%vprb{k}", indent))
            out.append(f"{indent}call void @vp_bound_check_range(i32 {variant}, "
                       f"i8* {dst_v}, i64 {len_v})")
            k += 1
            if dst_v not in local:
                out.append(f"{indent}call void @{_WRAP[kind]}"
                           f"({dst_t} {dst_v}, {mid_t} {mid_v}, {len_t} {len_v})"
                           f"{tail}")
                n += 1
                continue
        out.append(line)
    if n:
        decls = "\n".join(
            f"declare void @{w}(i8*, {'i8' if w.endswith('memset') else 'i8*'}, i64)"
            for w in sorted(set(_WRAP.values())))
        out.append(decls)
    text = '\n'.join(out)
    if k and "declare void @vp_bound_check_range(" not in text:
        m = re.search(r'^declare\b', text, re.M)
        text = (text[:m.start()] + ACCESS_DECL + "\n" + text[m.start():]) if m \
            else text + "\n" + ACCESS_DECL + "\n"
    if "call void @vp_bound_check_far(" in text and "declare void @vp_bound_check_far(" not in text:
        m = re.search(r'^declare\b', text, re.M)
        far = "declare void @vp_bound_check_far(i32, i8*, i64)"
        text = (text[:m.start()] + far + "\n" + text[m.start():]) if m else text + "\n" + far + "\n"
    return _declare_base(text), n, k


def _fn_type(ll, name):
    """The IR function type of @name's definition (`ret (params)`), or None."""
    m = re.search(r'^define\b([^\n]*?)@' + re.escape(name) + r'\(', ll, re.M)
    if not m:
        return None
    line_end = ll.find("\n", m.end())
    rest = ll[m.end() - 1:line_end]
    depth, j = 0, 0
    for j, ch in enumerate(rest):
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if depth == 0:
            break
    import stubs
    params = [t for t, _a in stubs._params(rest[1:j])]
    pre = m.group(1).rstrip()
    stars = len(pre) - len(pre.rstrip("*"))
    core = pre.rstrip("*")
    close = core[-1:] if core else ""
    if close in "}]>":
        opn = {"}": "{", "]": "[", ">": "<"}[close]
        d, k = 0, len(core) - 1
        while k >= 0:
            d += {close: 1, opn: -1}.get(core[k], 0)
            if d == 0:
                break
            k -= 1
        if k > 0 and core[k - 1] == "<" and close == "}":
            k -= 1                                 # a packed struct <{ ... }>
        ret = core[k:]
    elif close == ")":
        # a function-pointer return (`void (%struct.bfd*)*`, bfd's _bfd_dummy_target): its
        # parameter list back to the match, behind the return type it starts with
        d, k = 0, len(core) - 1
        while k >= 0:
            d += {")": 1, "(": -1}.get(core[k], 0)
            if d == 0:
                break
            k -= 1
        head = core[:k].split()
        ret = (head[-1] if head else "void") + " " + core[k:]
    else:
        ret = core.split()[-1] if core.split() else "void"
    return f"{ret}{'*' * stars} ({', '.join(params)})"


def program_functions(ll, names, suffix, tokens=()):
    """Append @vp_program_function(key, name) to the module: the address of the module's own
    definition of each name in `names` (renamed with `suffix` where it is external), looked up
    by the CRC-32 of the name; null for any other. A harness reaches a function the carved
    pre-state points to through it (vp_harness.h). A name in `tokens` (a target F's recorded
    indirect calls reached outside the module) the module does not define stands for a token
    address (stubs.icall_token, never callable), so F's call-site dispatcher (stubs.redirect_indirect)
    tells its targets apart."""
    import stubs
    cases, rets = [], []
    tok = {t: j for j, t in enumerate(sorted(set(tokens or ())))}
    for k, name in enumerate(sorted(set(names) | set(tok))):
        sym = next((s for s in (f"{name}_{suffix}", name)
                    if re.search(r'^define\b[^\n]*@' + re.escape(s) + r'\(', ll, re.M)), None)
        ty = _fn_type(ll, sym) if sym else None
        if not ty and name not in tok:
            continue
        key = zlib.crc32(name.encode()) & 0xffffffff
        key = key - (1 << 32) if key >= 1 << 31 else key
        cases.append(f"    i32 {key}, label %vpf.{k}")
        if ty:
            rets.append(f"vpf.{k}:\n  ret i8* bitcast ({ty}* @{sym} to i8*)")
        else:
            rets.append(f"vpf.{k}:\n  ret i8* inttoptr (i64 {stubs.icall_token(tok[name])} to i8*)")
    body = ["define i8* @vp_program_function(i32 %k, i8* %n) {", "entry:"]
    if cases:
        body += ["  switch i32 %k, label %vpf.none ["] + cases + ["  ]"] + rets + ["vpf.none:"]
    body += ["  ret i8* null", "}"]
    # the call-site dispatchers declared it
    ll = re.sub(r'^declare [^\n]*@vp_program_function\([^\n]*\n?', '', ll, flags=re.M)
    return ll.rstrip("\n") + "\n\n" + "\n".join(body) + "\n"
