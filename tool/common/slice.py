"""slice.py -- intraprocedural backward slice of the reported access: what the faulting
pointer, its index and the guarding branches depend on. A callee's result is an input of
the function, and a load through a pointer is a read of the object behind it.
"""
from __future__ import annotations
import re
import subprocess

DBG_LINE = re.compile(r"^(![0-9]+) = !DILocation\(line: (\d+),", re.M)
DBG_COL = re.compile(r"^(![0-9]+) = !DILocation\(line: \d+, column: (\d+)", re.M)


class Loc(int):
    """A source line that also carries the report's column, where it gave one, so the slice
    can tell apart two accesses on one line (`(x->p)[i]` and `x->sz`), and the access's size. Compares and hashes as the line."""
    column = None
    size = None


def at(line, column=None, size=None):
    """`line` as a Loc carrying `column` and the access's `size` in bytes; the line itself
    where there is neither."""
    if line is None or not (column or size):
        return line
    loc = Loc(int(line))
    loc.column = int(column) if column else None
    loc.size = int(size) if size else None
    return loc


def report_size(text):
    """The bytes the reported access reads or writes (`READ of size N`), or None."""
    m = re.search(r"(?:READ|WRITE) of size (\d+)", text or "")
    return int(m.group(1)) if m else None


def _width(ty):
    """The bytes a load or store of IR type `ty` moves, or None."""
    if ty.endswith("*") or ty == "ptr":
        return 8
    m = re.fullmatch(r"i(\d+)", ty)
    return int(m.group(1)) // 8 if m else {"float": 4, "double": 8}.get(ty)


def report_column(text, fn, line):
    """The column the sanitizer report gives for `fn` at `line` (`file:line:col`), or None."""
    for m in re.finditer(r"#\d+ 0x[0-9a-f]+ in (\S+) \S+?:(\d+):(\d+)", text or ""):
        if m.group(1) == fn and int(m.group(2)) == int(line or -1):
            return int(m.group(3))
    return None
DEFINE = re.compile(r"^define [^\n]*@([\w.$-]+)\(([^\n]*)\)[^\n]*\{\n(.*?)^\}", re.M | re.S)
VAR = re.compile(r"%[\w.$-]+")
GLOBAL = re.compile(r"@[\w.$-]+")


def ssa_form(ll: str) -> str:
    """The module with its allocas promoted (clang -O0 marks every function optnone,
    which mem2reg honours; the mark is dropped for this reading only)."""
    r = subprocess.run(["opt-14", "-S", "-mem2reg"], input=ll.replace(" optnone", ""),
                       capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ll


def _function(ll: str, fn: str):
    """(params, body lines) of the definition of `fn`."""
    for m in DEFINE.finditer(ll):
        if m.group(1) == fn:
            params = [p.strip() for p in _split_top(m.group(2))]
            names = [VAR.findall(p)[-1] if VAR.search(p) else f"%{i}" for i, p in enumerate(params)]
            types = [p.split()[0] for p in params]
            return names, m.group(3).split("\n"), types
    return None, None, None


def _value(operand: str):
    """The value of a `type value` operand: its last name or constant."""
    toks = re.findall(r"%[\w.$-]+|@[\w.$-]+|-?\b\d+\b|\bnull\b|\bundef\b", operand)
    return toks[-1] if toks else operand.strip()


def _split_top(s: str):
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch in "([{<") - (ch in ")]}>")
        if ch == "," and depth == 0:
            out.append(cur); cur = ""
        else:
            cur += ch
    return out + ([cur] if cur.strip() else [])


def local_names(lines, all_text):
    """SSA name -> the source name of the local it holds, from the debug records the
    frontend leaves (llvm.dbg.declare for an address, llvm.dbg.value for a value)."""
    names = {m.group(1): m.group(2) for m in
             re.finditer(r"^(![0-9]+) = !DILocalVariable\(name: \"([^\"]+)\"", all_text, re.M)}
    out = {}
    for line in lines:
        m = re.search(r"call void @llvm\.dbg\.(?:declare|value)\(metadata ([^,]+), metadata (![0-9]+)", line)
        if m and m.group(2) in names:
            v = _value(m.group(1))
            if v.startswith("%"):
                out.setdefault(v, names[m.group(2)])
    return out


def _defs(lines):
    """name -> (rhs, block) for every SSA definition; and the block of every line."""
    defs, block, blocks = {}, "entry", {}
    for i, line in enumerate(lines):
        m = re.match(r"^([\w.$-]+):", line)
        if m:
            block = m.group(1); continue
        blocks[i] = block
        m = re.match(r"^\s*(%[\w.$-]+) = (.*)$", line)
        if m:
            defs[m.group(1)] = (m.group(2), block)
    return defs, blocks


def _line_of(lines, locs):
    """line index -> source line, from the !dbg attachments."""
    out = {}
    for i, line in enumerate(lines):
        m = re.search(r"!dbg (![0-9]+)", line)
        if m and m.group(1) in locs:
            out[i] = locs[m.group(1)]
    return out


def crash_access(lines, src_lines: dict, line: int, write: bool, src_cols=None):
    """The instruction at `line` whose pointer the report faulted on: a store for a
    write, a load for a read, or a bulk memory call; (index, kind, pointer, size). Where
    `line` carries the report's column (Loc) and `src_cols` maps instructions to theirs,
    the access at that column is preferred over the first on the line."""
    found = []
    for i, src in src_lines.items():
        if src != line:
            continue
        t = lines[i].strip()
        m = re.match(r"^store (?:volatile )?(\S+) (.+?), (.+?)(?:, align \d+)?(?:, !dbg.*)?$", t)
        if m and write:
            found.append((i, "store", _value(m.group(3)), m.group(1))); continue
        m = re.match(r"^%[\w.$-]+ = load (?:volatile )?(\S+), (.+?)(?:, align \d+)?(?:, !dbg.*)?$", t)
        if m and not write:
            found.append((i, "load", _value(m.group(2)), m.group(1))); continue
        m = re.search(r"call [^@]*@([\w.$]*v?snprintf[\w.$]*)\((.*)\)", t)
        if m and write:
            # a formatted write into its first argument, bounded by its second (as in
            # g_snprintf(np, maxname + 1, ...), which a target's closure may rename);
            # the report names the caller's line
            args = [a.strip() for a in _split_top(m.group(2))]
            found.append((i, "bulk:" + m.group(1), _value(args[0]),
                          _value(args[1]) if len(args) > 1 else "")); continue
        # a prefixed stand-in is the bulk call too (closure.h's `#define memset hz_memset`)
        m = re.search(r"call [^@]*@((?:llvm\.|\w*_)?(?:memcpy|mempcpy|memmove|memset|strcpy|stpcpy|strncpy|stpncpy|strlcpy|strcat|strncat|strlcat|memcmp|memmem|strlen|strcmp|strncmp|memchr|"
                      r"strnlen|strchr|strtol|strtoul|strtoll|strtoull|atoi|atol|atoll)[\w.]*)\((.*)\)", t)
        if m:
            args = [a.strip() for a in _split_top(m.group(2))]
            k = 0 if write else (1 if len(args) > 1 else 0)
            if not write and re.search(r"strlen|strnlen|memchr|strchr|strto|ato[il]", m.group(1)):
                k = 0                     # the one object read; the second argument is a value
            if re.search(r"strchr|strto|ato[il]", m.group(1)):
                # a string read to its end; the third argument of
                # strtol is the base, no size
                found.append((i, "bulk:" + m.group(1), _value(args[0]), ""))
                continue
            elif not write and re.search(r"cmp|memmem", m.group(1)) and len(args) > 1 \
                    and not VAR.match(_value(args[1])) and VAR.match(_value(args[0])):
                k = 0                     # both are read: the one not a constant (a literal)
            found.append((i, "bulk:" + m.group(1), _value(args[k]), _value(args[2]) if len(args) > 2 else ""))
    col = getattr(line, "column", None)
    if col and src_cols:
        at_col = [f for f in found if src_cols.get(f[0]) == col]
        if at_col:
            found = at_col
    # the report's access size tells apart two loads at one column (Tables->TheCurves[i]->
    # Table16[j]: the pointer load and the 2-byte element load)
    size = getattr(line, "size", None)
    if size and len(found) > 1:
        found = [f for f in found if f[1] in ("load", "store") and _width(f[3]) == size] or found
    # a local's own slot is never the faulting access, and an indexed access is preferred
    # over a field read at the same place (ctx->text[off] over ctx->text: a macro's
    # expansion gives all its loads the one column)
    slots = {m.group(1) for m in (re.match(r"\s*(%[\w.$-]+) = alloca\b", ln) for ln in lines) if m}
    found = [f for f in found if f[2] not in slots] or found
    if len(found) > 1:
        defs, _ = _defs(lines)
        indexed = [f for f in found
                   if any(not re.match(r"-?\d+$", x) for x in base_and_index(defs, {}, f[2])[1])]
        found = indexed or found
    return found[0] if found else None


def cols_of(lines, ssa):
    """line index -> source column, from the !dbg attachments."""
    return _line_of(lines, {m.group(1): int(m.group(2)) for m in DBG_COL.finditer(ssa)})


def backward(defs, params, value, seen=None):
    """Everything `value` depends on: {'params': {name}, 'globals': {name}, 'calls':
    [(callee, argtext)], 'loads': [pointer], 'constants': {int}, 'phis': {name}}."""
    out = {"params": set(), "globals": set(), "calls": [], "loads": [], "constants": set(), "phis": set()}
    seen = seen if seen is not None else set()
    work = [value]
    while work:
        v = work.pop()
        if v in seen:
            continue
        seen.add(v)
        if v.startswith("@"):
            out["globals"].add(v[1:]); continue
        if v in params:
            out["params"].add(v); continue
        if v not in defs:
            continue
        rhs, _ = defs[v]
        if rhs.startswith("phi "):
            out["phis"].add(v)
            for inc in re.findall(r"\[ ([^,]+), %[\w.$-]+ \]", rhs):
                inc = inc.strip()
                if VAR.match(inc) or GLOBAL.match(inc):
                    work.append(inc)
                elif re.match(r"-?\d+$", inc):
                    out["constants"].add(int(inc))
            continue
        if rhs.startswith("load "):
            m = re.match(r"load (?:volatile )?\S+, \S+\*? (%[\w.$-]+|@[\w.$-]+)", rhs)
            if m:
                out["loads"].append(m.group(1)); work.append(m.group(1))
            continue
        m = re.search(r"call [^@]*@([\w.$-]+)\((.*)\)", rhs)
        if m:
            out["calls"].append((m.group(1), m.group(2)))
            for a in _split_top(m.group(2)):
                for w in VAR.findall(a) + GLOBAL.findall(a):
                    work.append(w)
            continue
        body = re.sub(r",?\s*!dbg ![0-9]+", "", rhs)
        for w in VAR.findall(body) + GLOBAL.findall(body):
            if not w.startswith("%struct.") and not w.startswith("%union."):
                work.append(w)
        for c in re.findall(r"(?:^|[ ,(])(-?\d+)(?=[ ,)]|$)", body):
            if not re.match(r"^(align|i\d+)", c):
                out["constants"].add(int(c))
    return out


def _named(base, via, params):
    """Whether a base is one the engine can name: an argument, a global, or a value a
    callee returned. A local the slice could not get behind is not."""
    return base in params or base.startswith("@") or bool(via and via[-1][0] == "call")


def base_and_index(defs, params, ptr, seen=None):
    """The pointer's base after every getelementptr and cast, the index values, and
    the way there: a load means the pointer was read from memory (a field, a
    stored pointer), a call that a callee returned it.

    Where the pointer walks in a loop its definition is a phi over the value it
    started from and the value it advanced to. Both are followed and the one that
    reaches a nameable base wins, since the object is what the walk started from and
    the advance is an index into it."""
    indices, via = [], []
    seen = set() if seen is None else seen
    v = ptr
    for _ in range(64):
        if v in params or v.startswith("@") or v not in defs or v in seen:
            break
        seen.add(v)
        rhs, _ = defs[v]
        body = re.sub(r",?\s*!dbg ![0-9]+", "", rhs)
        m = re.match(r"getelementptr (?:inbounds )?(.+)", body)
        if m:
            parts = [p.strip() for p in _split_top(m.group(1))]
            for p in parts[2:]:                 # type, base, then the indices
                indices.append(_value(p))
            v = _value(parts[1])
            continue
        m = re.match(r"(?:bitcast|addrspacecast|inttoptr|ptrtoint) (.+?) to ", body)
        if m:
            v = _value(m.group(1)); continue
        m = re.match(r"load (?:volatile )?\S+, (.+?)(?:, align \d+)?$", body)
        if m:
            via.append(("load", v)); v = _value(m.group(1)); continue
        m = re.search(r"call [^@]*@([\w.$-]+)\(", body)
        if m:
            via.append(("call", m.group(1))); break
        if body.startswith("phi "):
            incs = [i.strip() for i in re.findall(r"\[ ([^,]+), %[\w.$-]+ \]", body)]
            nxt = [i for i in incs if (VAR.match(i) or GLOBAL.match(i)) and i != v]
            if nxt:
                indices.append(v)          # the pointer walks; its steps are index-like
                for c in nxt:              # the incoming that reaches a nameable base
                    b, bi, bv = base_and_index(defs, params, c, set(seen))
                    if _named(b, bv, params):
                        return b, [i for i in indices + bi if i not in ("null", "undef")], via + bv
                v = nxt[0]; continue
        break
    return v, [i for i in indices if i not in ("null", "undef")], via


def guards(defs, blocks, lines, access_index):
    """The branch conditions on the paths from the entry to the access's block."""
    preds = {}
    for i, line in enumerate(lines):
        m = re.match(r"^([\w.$-]+):\s+; preds = (.*)$", line)
        if m:
            preds[m.group(1)] = [p.strip().lstrip("%") for p in m.group(2).split(",")]
    target = blocks.get(access_index)
    reach, work = set(), [target]
    while work:
        b = work.pop()
        if b in reach or b is None:
            continue
        reach.add(b); work.extend(preds.get(b, []))
    conds = []
    for i, line in enumerate(lines):
        m = re.match(r"^\s*br i1 (%[\w.$-]+), label %([\w.$-]+), label %([\w.$-]+)", line)
        if m and blocks.get(i) in reach:
            c = m.group(1)
            rhs = defs.get(c, ("", ""))[0]
            excludes = (m.group(2) in reach) != (m.group(3) in reach)
            conds.append((c, re.sub(r",?\s*!dbg ![0-9]+", "", rhs), excludes))
    return conds


def origin(name, params, param_names, via=(), locals_=None):
    """Where a pointer comes from: a parameter, a global, a callee's result, or a
    local; `via` says whether it was read out of memory on the way (a field of it)."""
    if via and via[-1][0] == "call":
        o = {"kind": "call", "callee": via[-1][1]}
    elif name in params:
        k = params.index(name)
        o = {"kind": "param", "index": k, "name": param_names[k] if k < len(param_names) else name}
    elif name.startswith("@"):
        o = {"kind": "global", "name": name[1:]}
    else:
        o = {"kind": "local", "name": (locals_ or {}).get(name, name), "ssa": name}
    if any(kind == "load" for kind, _ in via) and o["kind"] != "call":
        o = {"kind": "field", "of": o}
    return o


# Routines whose result is an offset into the object they are handed, fixed by the first
# terminator or match in it.
SCANS = {"strlen", "strnlen", "wcslen", "strchr", "strrchr", "strchrnul", "index", "rindex",
         "memchr", "memrchr", "strcspn", "strspn", "strpbrk", "strstr", "strcasestr"}


def _bare(callee):
    c = re.sub(r"^(?:shim_|__)+", "", callee)
    return re.sub(r"(?:_chk|_sse\d*|_avx\d*)$", "", c)


# the comparison in words, since the reason is read by people
_PRED = {"eq": "equal to", "ne": "other than", "ult": "below", "slt": "below",
         "ule": "at most", "sle": "at most", "ugt": "above", "sgt": "above",
         "uge": "at least", "sge": "at least"}


def _through_scan(defs, params, value, sink):
    """Whether a value came from a scan over `sink`. The call's argument is followed back
    rather than read, since the pointer reaches it through casts and copies."""
    if not VAR.match(value):
        return False
    d = backward(defs, params, value)
    # A value that came through a load is a byte of the object, not an offset into it,
    # so a constant beside it is a character and not a length.
    return (sink in d["params"] and not d["loads"]
            and any(_bare(c) in SCANS for c, _ in d["calls"]))


def region_bytes(vul_ll: str, cnd_ll: str, fn: str, sink_param: int, object_size: int):
    """How many of the object's first bytes the changed code needs to go both ways; an
    index the slice cannot pin needs the whole object. The versions are diffed in SSA form.
    Returns the bytes, why, and whether the answer is the whole object."""
    import regiondiff as _rd
    ssa = ssa_form(cnd_ll)
    changed = [b.raw for b in _rd.region(ssa_form(vul_ll), ssa, fn).R_p]
    params, lines, _ = _function(ssa, fn)
    if lines is None or not (0 <= sink_param < len(params)):
        return {"bytes": object_size, "whole": True, "why": "the changed code could not be read"}
    sink = params[sink_param]
    defs, _ = _defs(lines)
    found = []                      # (bytes, why), the largest of which is the answer
    for blk in changed:
        for ln in blk:
            body = re.sub(r",?\s*!dbg ![0-9]+", "", ln)
            # a branch on the scan's result: both ways once that many bytes vary
            m = re.search(r"icmp (\w+) \S+ ([^,]+), (\S+)", body)
            if m:
                pred, a, b = m.group(1), m.group(2).strip(), m.group(3).strip()
                for x, y in ((a, b), (b, a)):
                    if re.match(r"-?\d+$", y) and _through_scan(defs, params, x, sink):
                        c = abs(int(y))
                        # equality against c puts the terminator at c, so c + 1 bytes;
                        # an ordering only has to reach c, which the pinned tail ends
                        need = c + 1 if pred in ("eq", "ne") else max(c, 1)
                        found.append((need, "the changed code branches on a scan over the "
                                            f"object being {_PRED.get(pred, pred)} {c}"))
            # a read of the object in the changed code itself
            m = re.match(r"\s*(%[\w.$-]+) = load (?:volatile )?\S+, \S+\*? (%[\w.$-]+|@[\w.$-]+)", body)
            if not m:
                continue
            base, idx, _ = base_and_index(defs, params, m.group(2))
            if base != sink:
                continue
            ks = [int(i) for i in idx if re.match(r"-?\d+$", i)]
            if len(ks) == len(idx):
                need, note = max(ks, default=0) + 1, None
                note = f"the changed code reads the object at offset {need - 1}"
            elif all(re.match(r"-?\d+$", i) or _through_scan(defs, params, i, sink) for i in idx):
                # the scan stops at the domain's end, so the read lands inside it
                need = max([abs(int(i)) for i in idx if re.match(r"-?\d+$", i)] or [1], default=1)
                note = f"the changed code reads the object at a scan's result offset by {need}"
            else:
                return {"bytes": object_size, "whole": True,
                        "why": "the changed code reads the object at an index the slice cannot "
                               "pin, so the domain is the object"}
            found.append((need, note))
    want, why = max(found, default=(1, "the changed code reads nothing of the object"))
    want = min(max(want, 1), object_size)
    return {"bytes": want, "whole": want >= object_size, "why": why}


def analyse(ll: str, fn: str, line: int, write: bool, param_names=()):
    """The slice of the access the report names, or None when it is not found."""
    ssa = ssa_form(ll)
    params, lines, types = _function(ssa, fn)
    if lines is None:
        return None
    ints = {p for p, t in zip(params, types) if re.match(r"i\d+$", t)}
    locs = {m.group(1): int(m.group(2)) for m in DBG_LINE.finditer(ssa)}
    src_lines = _line_of(lines, locs)
    lnames = local_names(lines, ssa)
    acc = crash_access(lines, src_lines, line, write, cols_of(lines, ssa))
    if acc is None:
        return None
    i, kind, ptr, size = acc
    defs, blocks = _defs(lines)
    base, indices, via = base_and_index(defs, params, ptr)
    idx = {"params": set(), "globals": set(), "calls": [], "loads": [], "constants": set(), "phis": set()}
    for x in indices:
        if re.match(r"-?\d+$", x):
            idx["constants"].add(int(x)); continue
        d = backward(defs, params, x)
        for k in ("params", "globals", "constants", "phis"):
            idx[k] |= d[k]
        idx["calls"] += d["calls"]; idx["loads"] += d["loads"]
    conds = guards(defs, blocks, lines, i)
    gd = []
    for c, rhs, taken in conds:
        d = backward(defs, params, c)
        m = re.match(r"(?:icmp|fcmp) (\w+) \S+ (\S+), (\S+)", rhs)
        gd.append({"cond": rhs[:80], "taken": taken, "pred": m.group(1) if m else "", "params": sorted(d["params"]),
                   "calls": sorted({x[0] for x in d["calls"]}), "loads": len(d["loads"]),
                   "constants": sorted(d["constants"])})
    all_calls = {x[0] for x in idx["calls"]} | {x for g in gd for x in g["calls"]}
    load_origins = []
    for p in idx["loads"] + [l for c, _, _ in conds for l in backward(defs, params, c)["loads"]]:
        b, _, v = base_and_index(defs, params, p)
        o = origin(b, params, param_names, v, lnames)
        if o not in load_origins:
            load_origins.append(o)
    lengths = sorted((idx["params"] | {q for g in gd for q in g["params"]}) & ints)
    return {"access": {"kind": kind, "line": line, "type": size, "write": write},
            "sink": {"origin": origin(base, params, param_names, via, lnames), "index_params": sorted(idx["params"]),
                     "index_constants": sorted(idx["constants"]), "index_loop": bool(idx["phis"])},
            "input": {"calls": sorted(all_calls), "loads_through": load_origins,
                      # the calls whose results the address itself depends on, guards aside
                      "index_calls": sorted({x[0] for x in idx["calls"]})},
            "length": [origin(p, params, param_names, (), lnames) for p in lengths],
            "guards": gd, "params": params, "param_names": list(param_names)}
