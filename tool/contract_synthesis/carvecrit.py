"""carvecrit.py -- the carving criteria: which objects the carve must hold, named as
typed access paths from the vulnerability slice (phase 1, patch-blind) and from a
candidate's patch impact (phase 2, read by the engine, never the agent).

A follow-rule is the symbolic form of what materialize.eval_location
resolves against a finished carve, but computed before the carve exists, from the module IR
and Layout alone:

    Rule = {
      "root":   {"param": k} | {"global": name},
      "hops":   [ {"off": int, "size": int, "each"?: stride}, ... ],   # at off in the current object a
                                                       # pointer word; deref it; its object
                                                       # is sized to hold that word (off+8)
      "object": {"size": int, "enclosing": bool,
                 "array": {"stride": int, "count": int} | None},
      "role":   "target" | "arg" | "path",
      "why":    "sink.origin" | "index" | "loads_through" | "length" | "guard" | "dominates"
                | "sink.deref" | "patch.reads" | "patch.forward" | "callee.reads"
                | "own.reads"
    }

access_chain is eval_location with the carve resolution replaced by chain emission.
eval_location resolves the same chain, so one function defines it for both capture and
materialize.
"""
from __future__ import annotations
import re

import materialize as M
import slice as S

MAX_REGION_BYTES = 65584          # mirror capture.MAX_REGION_BYTES (sink chunk ceiling)
_LOAD = re.compile(r'load (?:volatile )?(\S+), \S+\*? (%[\w.$-]+|@[\w.$-]+)')


def _is_ptr(ty):
    ty = (ty or "").strip()
    return ty.endswith("*") or ty == "ptr"


def _pointee(ty):
    """The pointee IR type of a pointer type, or None for an opaque ptr."""
    ty = (ty or "").strip()
    if ty.endswith("*"):
        return ty[:-1].strip()
    return None


def _floor8(n):
    return max(8, int(n))


def _rz_max():
    return M._rz_max()


def _size_of(lay, ty):
    """sizeof an IR type, floored to 8, or None where it is not known."""
    if not ty:
        return None
    try:
        return _floor8(lay.size_align(ty)[0])
    except Exception:
        return None


def _param_slot(defs, slot, params_ssa):
    """The parameter a stack slot holds, where the slot is an alloca stored once, with it
    (materialize.defs_of records each slot's stored values)."""
    if not M._rhs(defs, slot).startswith("alloca"):
        return None
    vals = defs.get(("stores", slot)) or []
    return vals[0] if len(vals) == 1 and vals[0] in params_ssa else None


def _accessed_type(defs, lay, v, base, declared):
    """The type the object at `base` is accessed as on the way to `v`: the source type of the
    getelementptr nearest the base where it is larger than the `declared` pointee (a void *
    field cast to a struct pointer, sc_hsm's card->drv_data), else `declared`."""
    seen, cur = None, v
    for _ in range(128):
        if cur == base or cur not in defs:
            break
        rhs = re.sub(r',?\s*!dbg ![0-9]+', '', defs[cur])
        m = re.match(r'getelementptr (?:inbounds )?(.+)', rhs)
        if m:
            parts = M._split_top(m.group(1))
            seen, cur = parts[0].strip(), M._value(parts[1])
            continue
        m = re.match(r'(?:bitcast|addrspacecast) (.+?) to ', rhs)
        if not m:
            break
        cur = M._value(m.group(1))
    if seen and (_size_of(lay, seen) or 0) > (_size_of(lay, declared) or 0):
        return seen
    return declared


def _param_extent(defs, lay, lines, param):
    """The bytes F reaches through parameter `param` at constant offsets: the end of the
    furthest load or store based on it, or the size of the struct it is accessed as, whichever
    is larger (0 where F reads nothing through it)."""
    body = [re.sub(r",?\s*!dbg ![0-9]+", "", ln.strip()) for ln in lines]
    # the values that are the parameter: itself, and what F loads back from a slot it stored the
    # parameter into (a -O0 slot read through a cast: sym = (struct pef_asymbol *) sym_arg)
    same, slots = {param}, set()

    def root(x):
        for _ in range(8):
            m = re.match(r"(?:bitcast|addrspacecast) \S+ (%[\w.$-]+) to ", defs.get(x, "") or "")
            if not m:
                break
            x = m.group(1)
        return x
    for _ in range(3):
        for t in body:
            st = re.match(r"store (?:volatile )?\S+ (%[\w.$-]+), \S+\*? (%[\w.$-]+)", t)
            if st and root(st.group(1)) in same:
                slots.add(root(st.group(2)))
            ld = re.match(r"(%[\w.$-]+) = load ", t)
            if ld and root(_mem_ptr(t) or "") in slots:
                same.add(ld.group(1))
            # a phi or select taking the parameter on one path (sym = sym ? sym : &local)
            ph = re.match(r"(%[\w.$-]+) = (?:phi|select) (.*)$", t)
            if ph and any(root(v) in same for v in re.findall(r"%[\w.$-]+", ph.group(2))):
                same.add(ph.group(1))
    end = 0
    for t in body:
        ptr = _mem_ptr(t)
        if not ptr:
            continue
        try:
            b, o, dyn, _dt = M.base_offset(defs, lay, ptr, same)
        except Exception:
            continue
        if b not in same or b in slots or dyn or int(o) < 0:
            continue
        m = re.match(r"(?:%[\w.$-]+ = load (?:volatile )?|store (?:volatile )?)(.*)$", t)
        ops = S._split_top(m.group(1)) if m else []
        ty = ops[0].strip() if ops else ""
        if t.startswith("store"):
            ty = ty.rsplit(" ", 1)[0] if " " in ty else ty
        try:
            w = M._type_bytes(ty, lay) or 8
        except Exception:
            w = 8
        end = max(end, int(o) + int(w), int(_size_of(lay, _accessed_type(defs, lay, ptr, b, None)) or 0))
    return end


def _cursor_starts(defs, lay, v, pset):
    """Where the pointer phi `v` starts: the incoming values, through nested phis, that do
    not step a phi of the web (cip = phi [data], [cip + 1]; entry = phi [&t[pos]],
    [phi [entry + 1], [t]]). [] where `v` is no phi or nothing steps it (no loop cursor)."""
    web, work, vals = set(), [v], []
    while work:
        x = work.pop()
        if x in web:
            continue
        m = re.match(r'phi \S+ (.*)', re.sub(r',?\s*!dbg ![0-9]+', '', M._rhs(defs, x) or ""))
        if not m:
            if x == v:
                return []
            vals.append(x)
            continue
        web.add(x)
        if len(web) > 8:
            return []
        work += [val.strip() for val in re.findall(r'\[\s*([^,\]]+),', m.group(1))]
    outside, stepped = [], False
    for val in dict.fromkeys(vals):
        try:
            b = M.base_offset(defs, lay, val, pset | web)[0]
        except Exception:
            return []
        if b in web:
            stepped = True
        else:
            outside.append(val)
    return outside if stepped else []


def _same_chain_phi(defs, lay, v, params_ssa, ptypes, depth, fns, each=False):
    """The chain of a pointer phi whose incoming values are one access path computed again on
    each path (pts = &exec->pts at entry and again after a `retry:` label), or None. Every
    incoming value must resolve, none may be computed from the phi (that is a cursor), and all
    must agree on root, hops, offset and the number of dynamic indices: the phi then names the
    same object at the same place whichever edge it came in on."""
    rhs = re.sub(r',?\s*!dbg ![0-9]+', '', M._rhs(defs, v) or "")
    m = re.match(r'phi \S+ (.*)', rhs)
    if not m:
        return None
    ins = list(dict.fromkeys(x.strip() for x in re.findall(r'\[\s*([^,\]]+),', m.group(1))))
    if len(ins) < 2 or any(not x.startswith("%") or _depends_on(defs, x, {v}) for x in ins):
        return None
    got = []
    for x in ins:
        try:
            got.append(access_chain(defs, lay, x, params_ssa, ptypes, depth + 1, fns, each))
        except (RuntimeError, ValueError, KeyError, IndexError):
            return None
    g0 = got[0]
    if any(g[:3] != g0[:3] or len(g[4]) != len(g0[4]) for g in got[1:]):
        return None
    return g0


def _cursor_start(defs, lay, v, pset):
    """Where the pointer phi `v` starts, when every other incoming value steps `v` itself
    (a loop cursor: cip = phi [data], [cip + 1]); else None."""
    st = _cursor_starts(defs, lay, v, pset)
    return st[0] if len(st) == 1 else None


def _web_starts(defs, lay, v, pset, limit=64):
    """The values a loop cursor phi `v` is (re)started from: following phis and the steps
    taken from them (cip + 1) through the web of phis `v` belongs to, the incoming values
    whose base is outside the web, where at least one step leads back into it
    (cip = phi [data], [saved ip], [cip + 1]). Empty for a phi that is no cursor."""
    web, todo, out, cyclic = set(), [v], [], False
    while todo and len(web) < limit:
        x = todo.pop()
        m = re.match(r'phi \S+ (.*)', re.sub(r',?\s*!dbg ![0-9]+', '', M._rhs(defs, x)))
        if m:
            if x in web:
                cyclic = True
                continue
            web.add(x)
            todo += [val.strip() for val in re.findall(r'\[\s*([^,\]]+),', m.group(1))]
            continue
        try:
            b = M.base_offset(defs, lay, x, pset)[0]
        except Exception:
            continue
        if b != x and re.match(r'phi ', M._rhs(defs, b)):
            todo.append(b)                       # a step from a phi of the web, or into another
        elif x not in out:
            out.append(x)
    return out if cyclic else []


def _module_functions(ssa):
    """name -> (params, defs, pointee types) of a function the module defines, read on demand."""
    cache = {}

    def get(name):
        if name not in cache:
            params, lines, types = S._function(ssa, name)
            cache[name] = None if lines is None else (params, M.defs_of(lines), _pointee_types(types),
                                                      lines)
        return cache[name]
    return get


# C library searches that return a pointer into their first argument (or null); a closure's
# prefixed stand-in (shim_strchr) is the same call
_SEARCH = re.compile(r'(?:^|_)(?:strstr|strcasestr|strchr|strrchr|strchrnul|strpbrk|memchr|memrchr|memmem|rawmemchr)$')


def _through_call(defs, lay, rhs, params_ssa, ptypes, depth, fns):
    """The chain of a pointer a module function returns, where it returns a pointer it derives
    from one of its arguments (pixGetData(pix) returning pix->data): the argument's chain in
    the caller, followed by the callee's own from that parameter. A C library search
    (strstr(s, ...)) returns a pointer into its first argument: s's chain at a moving index.
    None otherwise."""
    m = re.match(r'(?:tail )?call [^@]*@([\w.$-]+)\((.*)\)', rhs)
    if m and _SEARCH.search(m.group(1)):
        args = [S._value(a) for a in S._split_top(m.group(2))]
        if not args:
            return None
        root, hops, toff, ctype, dyn, dyn_ty = access_chain(defs, lay, args[0], params_ssa, ptypes,
                                                            depth + 1, fns)
        return root, hops, toff, ctype, list(dyn) + [m.group(1)], list(dyn_ty) + ["i8"]
    g = fns(m.group(1)) if (m and fns) else None
    if g is None:
        return None
    gparams, gdefs, gptypes, glines = g
    rets = [S._value(ln.strip()[4:].split(",")[0]) for ln in glines
            if ln.strip().startswith("ret ") and not ln.strip().startswith("ret void")]
    chains = []
    for r in rets:
        try:
            chains.append(access_chain(gdefs, lay, r, gparams, gptypes, depth + 1, fns))
        except (RuntimeError, ValueError, KeyError, IndexError):
            return None
    if not chains or any(c[:3] != chains[0][:3] for c in chains) or "param" not in chains[0][0]:
        return None
    groot, ghops, goff, gtype, gdyn, gdyn_ty = chains[0]
    args = [S._value(a) for a in S._split_top(m.group(2))]
    j = groot["param"]
    if j >= len(args):
        return None
    root, hops, toff, ctype, dyn, dyn_ty = access_chain(defs, lay, args[j], params_ssa, ptypes,
                                                        depth + 1, fns)
    if ghops:
        first = {"off": int(toff) + int(ghops[0]["off"]),
                 "size": max(int(ghops[0]["size"]), int(toff) + int(ghops[0]["off"]) + 8)}
        return root, hops + [first] + ghops[1:], goff, gtype, dyn + gdyn, dyn_ty + gdyn_ty
    return root, hops, int(toff) + int(goff), ctype, dyn + gdyn, dyn_ty + gdyn_ty


# set while path_chain runs: access_chain then follows a cursor restarted from several places
_WEB = [False]


def path_chain(*a, **k):
    """access_chain for the path rules (Steps 6 and 7): a cursor restarted from several places
    (a web of phis) resolves to the object its resolving starts agree on. The target rules keep
    access_chain's single-start reading."""
    _WEB[0] = True
    try:
        return access_chain(*a, **k)
    finally:
        _WEB[0] = False


def access_chain(defs, lay, v, params_ssa, ptypes=None, depth=0, fns=None, each=False):
    """The typed access path of pointer `v`, as (root, hops, term_off, cur_type, dyn, dyn_ty).

    Mirrors materialize.eval_location but emits the chain instead of resolving it.
    `root` is {param:k} or {global:name}; `hops[i]` = {off, size} says "at off in object i
    there is a pointer word, size bytes big enough to hold it, deref it for object i+1";
    `term_off` is the trailing constant offset into the terminal object; `cur_type` is the
    terminal object's IR type (or None); `dyn`/`dyn_ty` carry any dynamic index found.

    `ptypes[k]` is the IR pointee type of parameter k, used only for hop sizes; with no
    ptypes the sizes fall back to the floor (off+8), which resolution never reads.
    With `each`, a hop whose word is read at a dynamic index (A[i]->T) also carries the
    array's stride as "each", so the capture follows every element.
    """
    if depth > 16:
        raise RuntimeError("pointer chain deeper than 16 loads")
    pset = set(params_ssa)
    base, off, dyn, dyn_ty = M.base_offset(defs, lay, v, pset)
    if base in pset:
        k = params_ssa.index(base)
        ctype = (ptypes[k] if ptypes and k < len(ptypes) else None)
        return ({"param": k}, [], off, _accessed_type(defs, lay, v, base, _pointee_of_param(ctype)),
                list(dyn), list(dyn_ty))
    if base.startswith("@"):
        return {"global": base[1:]}, [], off, None, list(dyn), list(dyn_ty)
    m = _LOAD.match(M._rhs(defs, base))
    starts = _cursor_starts(defs, lay, base, pset) if not m else []
    if starts:
        # a loop cursor (cip = phi [start], [cip + 1]): the object it starts in, at a moving
        # index; a cursor reset to its array (entry = t) starts in the one object too
        got = []
        for st in starts:
            try:
                got.append(access_chain(defs, lay, st, params_ssa, ptypes, depth + 1, fns))
            except (RuntimeError, ValueError, KeyError, IndexError):
                if len(starts) == 1:
                    raise
                got = []
                break
        if got and all(g[:2] == got[0][:2] for g in got):
            root, hops, ioff, itype, idyn, idyn_ty = got[0]
            return root, hops, ioff + off, itype, list(idyn) + [base] + list(dyn), \
                list(idyn_ty) + ["i8"] + list(dyn_ty)
    if not m and _WEB[0]:
        # a cursor restarted from several places (a call/return stack saving cip): the object
        # every start that resolves to a parameter's chain agrees on; one that does not (a value
        # F kept in its own local) adds no object
        got = []
        for s in _web_starts(defs, lay, base, pset):
            try:
                got.append(access_chain(defs, lay, s, params_ssa, ptypes, depth + 1, fns))
            except (RuntimeError, ValueError, KeyError, IndexError):
                continue
        if got and all(g[:2] == got[0][:2] for g in got):
            root, hops, ioff, itype, idyn, idyn_ty = got[0]
            return root, hops, ioff + off, itype, list(idyn) + [base] + list(dyn), \
                list(idyn_ty) + ["i8"] + list(dyn_ty)
    if not m and not starts:
        same = _same_chain_phi(defs, lay, base, params_ssa, ptypes, depth, fns, each)
        if same is not None:
            root, hops, ioff, itype, idyn, idyn_ty = same
            return root, hops, ioff + off, itype, list(idyn) + list(dyn), list(idyn_ty) + list(dyn_ty)
    if not m:
        got = _through_call(defs, lay, M._rhs(defs, base), params_ssa, ptypes, depth, fns)
        im = re.match(r'(?:add|sub|xor|or|and)(?: nuw| nsw)* i\d+ (\S+), (\S+)', M._rhs(defs, base))
        if got is None and im and fns:
            # an address computed in integers (leptonica's GET_DATA_BYTE: (line + n) ^ 3):
            # the operand that is a pointer, the other an index into its object
            for a, b in ((im.group(1), im.group(2)), (im.group(2), im.group(1))):
                try:
                    r_, h_, o_, t_, d_, dt_ = access_chain(defs, lay, a, params_ssa, ptypes, depth + 1, fns)
                except (RuntimeError, ValueError, KeyError, IndexError):
                    continue
                got = (r_, h_, o_, t_, list(d_) + [b], list(dt_) + ["i8"])
                break
        if got is not None:
            root, hops, goff, gtype, gdyn, gdyn_ty = got
            return root, hops, int(goff) + off, gtype, list(gdyn) + list(dyn), list(gdyn_ty) + list(dyn_ty)
        raise ValueError("%s is neither a parameter nor a load (%s)"
                         % (base, M._rhs(defs, base)[:60]))
    loaded_ty, ptr = m.group(1), m.group(2)
    # -O0 keeps a parameter in a stack slot: a load from a slot whose one store is the
    # parameter is the parameter itself, not a pointer read out of memory
    held = _param_slot(defs, ptr, params_ssa)
    if held is not None:
        k = params_ssa.index(held)
        ctype = (ptypes[k] if ptypes and k < len(ptypes) else None)
        return {"param": k}, [], off, _pointee_of_param(ctype), list(dyn), list(dyn_ty)
    # a local pointer variable, set from a module function's result or a pointer computed
    # from one (data = pixGetData(pix); line = data + i * wpl): the values stored to it, where
    # every one reaches the same object
    vals = defs.get(("stores", ptr)) or []
    if fns and vals and M._rhs(defs, ptr).startswith("alloca"):
        # a value computed from the slot's own load (p += 2) moves p within the object it holds
        own = [s for s in vals if _LOAD.match(M._rhs(defs, M.base_offset(defs, lay, s, pset)[0]) or "")
               and _LOAD.match(M._rhs(defs, M.base_offset(defs, lay, s, pset)[0])).group(2) == ptr]
        try:
            got = [access_chain(defs, lay, s, params_ssa, ptypes, depth + 1, fns)
                   for s in vals if s not in own]
        except (RuntimeError, ValueError, KeyError, IndexError):
            got = []
        if got and own:
            got[0] = got[0][:4] + (list(got[0][4]) + [ptr], list(got[0][5]) + ["i8"])
        if got and all(g[:2] == got[0][:2] for g in got):
            root, hops, soff, stype, sdyn, sdyn_ty = got[0]
            for g in got[1:]:
                if g[2] != soff:                 # set at different offsets: an index into it
                    sdyn = list(sdyn) + [ptr]
                    sdyn_ty = list(sdyn_ty) + ["i8"]
                    break
            return root, hops, int(soff) + off, stype, list(sdyn) + list(dyn), list(sdyn_ty) + list(dyn_ty)
    root, hops, inner_off, inner_type, idyn, idyn_ty = access_chain(
        defs, lay, ptr, params_ssa, ptypes, depth + 1, fns, each)
    # the load reads a pointer word at inner_off within the inner terminal object, so that
    # object must be sized to hold the word; the deref lands on a new object of pointee type
    word_sz = _size_of(lay, inner_type)
    hop = {"off": int(inner_off), "size": max(word_sz or 0, int(inner_off) + 8)}
    # the word is read at a dynamic index (A[i]->T): every element of the array is followed
    _b, _o, wdyn, wdyn_ty = M.base_offset(defs, lay, ptr, pset) if each else (0, 0, [], [])
    if len(wdyn) == 1:
        hop["each"] = int(lay._round(*lay.size_align(wdyn_ty[0])))
    elif each and not wdyn and _cursor_starts(defs, lay, _b, pset):
        # read through a loop cursor (entry->name, entry stepping over t[]): the word in
        # every element of the array the cursor walks
        ety = _pointee(re.match(r'phi (\S+)', M._rhs(defs, _b)).group(1))
        try:
            stride = int(lay._round(*lay.size_align(ety))) if ety else 0
        except Exception:
            stride = 0
        if stride >= int(_o) + 8:
            hop["each"] = stride
    hops = hops + [hop]
    new_type = _accessed_type(defs, lay, v, base, _pointee(loaded_ty))
    return root, hops, off, new_type, list(idyn) + list(dyn), list(idyn_ty) + list(dyn_ty)


def _pointee_of_param(ptype):
    """A parameter's pointee type is the carve object 0; ptypes already holds it."""
    return ptype


def resolve_chain(root, hops, term_off, carve, lay=None):
    """Resolve a follow-rule chain against a finished carve to (region, offset).

    The shared resolver materialize.eval_location delegates to: the root is a carve
    argument, each hop reads the recorded pointer word at off in the current object, and
    the terminal is the last object plus term_off. A global root, a dynamic index or an
    unresolved word stops it with the reason.
    """
    if "global" in root:
        raise RuntimeError("%s is a global, not a carved argument" % root["global"])
    k = root["param"]
    a = carve.arg(k)
    if a is None or a.get("kind") != "ptr":
        raise RuntimeError("argument %d is not a carved pointer" % k)
    r, o = a["to_region"], int(a.get("to_off", 0))
    for hop in hops:
        loc = o + int(hop["off"])
        w = carve.pointer_at(r, loc)
        if w is None:
            u = carve.unresolved_at(r, loc)
            raise RuntimeError("the word at region %s offset %d is not a carved pointer%s"
                               % (r, loc, " (unresolved: %s)" % u["reason"] if u else ""))
        r, o = int(w["to_region"]), int(w["to_off"])
    return r, o + int(term_off)


# --------------------------------------------------------------------------- #
# Rule construction helpers.
# --------------------------------------------------------------------------- #

def _rule(root, hops, size, enclosing, array, role, why, term_off=0):
    r = {"root": root, "hops": [dict(h) for h in hops],
         "object": {"size": int(size), "enclosing": bool(enclosing), "array": array},
         "role": role, "why": why}
    if int(term_off or 0) < 0:
        # read below where the chain lands (cur[-1].type): the capture carves those bytes too
        r["object"]["lo"] = int(term_off)
    return r


def _key(rule):
    """Identity for de-duplication and a deterministic sort: the root, the hops,
    and the object's size and enclosing flag."""
    root = rule["root"]
    rk = ("param", root["param"]) if "param" in root else ("global", root["global"])
    hk = tuple((int(h["off"]), int(h["size"]), int(h.get("each") or 0)) for h in rule["hops"])
    return (rk, hk, int(rule["object"]["size"]), bool(rule["object"]["enclosing"]))


def dedup(rules):
    """De-duplicated and sorted, so one carve is deterministic. A target/enclosing rule
    wins over a plain one at the same key (it carves the whole allocation)."""
    best = {}
    for r in rules:
        k = _key(r)
        cur = best.get(k)
        lo = min(int(r["object"].get("lo") or 0), int((cur or r)["object"].get("lo") or 0))
        if cur is None or (r["role"] == "target" and cur["role"] != "target"):
            best[k] = r
        if lo < 0:                      # the merged rules' lowest read below the object
            best[k] = dict(best[k], object=dict(best[k]["object"], lo=lo))
    return [best[k] for k in sorted(best)]


def _pointee_types(ir_types):
    return [_pointee(t) for t in (ir_types or [])]


_GEP = re.compile(r'(%[\w.$-]+) = getelementptr (?:inbounds )?[^,]+, \S+\*? (%[\w.$-]+), \S+ (%[\w.$-]+|-?\d+)')


def _advanced(lines, param):
    """True when F steps `param` past its pointee (p++, p + i, p[i]): a gep whose first index
    is not 0 on a value derived from it, through casts, phis, selects and local slots."""
    d, slots = {param}, set()
    for _ in range(4):
        n = len(d) + len(slots)
        for ln in lines:
            t = ln.strip()
            g = _GEP.match(t)
            if g and g.group(2) in d:
                if g.group(3) != "0":
                    return True
                d.add(g.group(1))
                continue
            st = re.match(r'store (?:volatile )?\S+ (%[\w.$-]+), \S+\*? (%[\w.$-]+)', t)
            if st and st.group(1) in d:
                slots.add(st.group(2))
                continue
            m = re.match(r'(%[\w.$-]+) = (bitcast|phi|select|load)\b(.*)', t)
            if not m:
                continue
            ops = re.findall(r'%[\w.$-]+', m.group(3))
            if (ops[-1:] and ops[-1] in slots) if m.group(2) == "load" else any(v in d for v in ops):
                d.add(m.group(1))
        if len(d) + len(slots) == n:
            break
    return False


def _index_load_ptr(defs, lay, fault_ptr, pset):
    """The pointer the faulting access's index is loaded from, or None. Mirrors
    materialize.analyse's index branch."""
    _b, _o, fdyn, _dt = M.base_offset(defs, lay, fault_ptr, pset)
    if len(fdyn) != 1:
        return None
    idx_ssa = M._through_int_casts(defs, fdyn[0])
    m = _LOAD.match(M._rhs(defs, idx_ssa))
    return m.group(2) if m else None


def _loads_through_ptrs(sdefs, sblocks, lines, params_ssa, fault_ptr, acc_i):
    """Every pointer dereferenced to compute the faulting access's index, or taken in a
    guard on the path to it, as raw SSA pointer values. Mirrors slice.analyse's loads_through
    gathering (base_and_index over the index, backward over each index value and guard), so
    access_chain can rebuild the deref hops the slice's origin dict drops."""
    out = []
    try:
        _b, indices, _v = S.base_and_index(sdefs, params_ssa, fault_ptr)
        for x in indices:
            if re.match(r"-?\d+$", x):
                continue
            out += S.backward(sdefs, params_ssa, x)["loads"]
    except Exception:
        pass
    try:
        for c, _rhs, _taken in S.guards(sdefs, sblocks, lines, acc_i):
            out += S.backward(sdefs, params_ssa, c)["loads"]
    except Exception:
        pass
    return out


def _origin_rule(o, params_ssa, lay, ptypes, role, why):
    """A `length` origin dict (slice.origin) -> a follow-rule, or None.

    Used only for `length`, whose origins are plain param/global pointers. A non-pointer
    param (an integer length) is recorded by the probe by value, not carved, so it yields no
    rule (emitting one would cast the integer value to an address). The deref chains that
    loads_through and the forward slice need are built by access_chain from the IR, not from
    this dict, which does not carry the via field offsets. A call origin is dropped."""
    kind = o.get("kind")
    if kind == "field":
        return _origin_rule(o.get("of") or {}, params_ssa, lay, ptypes, role, why)
    if kind == "param":
        k = o.get("index")
        if k is None or not (0 <= k < len(params_ssa)):
            return None
        pt = ptypes[k] if k < len(ptypes) else None
        if pt is None:          # a non-pointer param (an integer length) is not carved
            return None
        return _rule({"param": k}, [], _size_of(lay, pt) or 8, False, None, role, why)
    if kind == "global":
        return _rule({"global": o["name"]}, [], 8, False, None, role, why)
    return None


def _dominating_lines(lines, acc_i):
    """The indices of the lines that run on every path from the entry to line acc_i: those
    of the blocks dominating its block, and those before it in its own block."""
    order, block_of, preds, cur = ["entry"], {}, {"entry": []}, "entry"
    for i, ln in enumerate(lines):
        m = re.match(r"^([\w.$-]+):\s*(?:; preds = (.*))?$", ln)
        if m:
            cur = m.group(1)
            order.append(cur)
            preds[cur] = [x.strip().lstrip("%") for x in (m.group(2) or "").split(",") if x.strip()]
            continue
        block_of[i] = cur
    named = set(order)
    # clang leaves the entry unlabeled; a predecessor no label names is the entry
    preds = {b: sorted({x if x in named else "entry" for x in ps}) for b, ps in preds.items()}
    dom = {b: set(order) for b in order}
    dom["entry"] = {"entry"}
    changed = True
    while changed:
        changed = False
        for b in order[1:]:
            ps = [dom[x] for x in preds[b] if x in dom]
            new = {b} | (set.intersection(*ps) if ps else set())
            if new != dom[b]:
                dom[b], changed = new, True
    target = block_of.get(acc_i)
    if target is None:
        return []
    return [i for i, b in sorted(block_of.items())
            if (b in dom[target] and b != target) or (b == target and i < acc_i)]


_SCAN_CALL = re.compile(r"call [^@]*@(?:shim_)?(?:str\w*|mem\w*|llvm\.mem\w*)\((.*)\)")


def _scanned_params(defs, lay, lines, params_ssa, ir_types):
    """The byte-pointer parameters F passes (at any offset) to a string or memory call."""
    pset, out = set(params_ssa), set()
    for ln in lines:
        m = _SCAN_CALL.search(re.sub(r",?\s*!dbg ![0-9]+", "", ln))
        if not m:
            continue
        for v in re.findall(r"i8\*[^,]*?(%[\w.$-]+)", m.group(1)):
            try:
                base = M.base_offset(defs, lay, v, pset)[0]
            except Exception:
                continue
            if base in pset:
                k = params_ssa.index(base)
                if k < len(ir_types or []) and _pointee(ir_types[k]) == "i8":
                    out.add(k)
    return out


def _reaching_lines(lines, acc_i):
    """The indices of the lines that may run before line acc_i: those of the blocks from which
    its block is reachable, and in its own block those before it (all of it in a loop)."""
    order, block_of, preds, cur = ["entry"], {}, {"entry": []}, "entry"
    for i, ln in enumerate(lines):
        m = re.match(r"^([\w.$-]+):\s*(?:; preds = (.*))?$", ln)
        if m:
            cur = m.group(1)
            order.append(cur)
            preds[cur] = [x.strip().lstrip("%") for x in (m.group(2) or "").split(",") if x.strip()]
            continue
        block_of[i] = cur
    named = set(order)
    preds = {b: {x if x in named else "entry" for x in ps} for b, ps in preds.items()}
    target = block_of.get(acc_i)
    if target is None:
        return []
    seen, todo = set(), list(preds.get(target, ()))
    while todo:
        b = todo.pop()
        if b in seen:
            continue
        seen.add(b)
        todo += list(preds.get(b, ()))
    return [i for i, b in sorted(block_of.items())
            if (b in seen and b != target) or (b == target and (i < acc_i or target in seen))]


_CALL_LINE = re.compile(r'(?:%[\w.$-]+ = )?(?:tail |musttail |notail )?call [^@]*@([\w.$-]+)\((.*)\)')
CALLEE_DEPTH, CALLEE_RULES, CALLEE_TOTAL = 3, 32, 64   # call levels below F, rules per callee, in all
# what the last Step 9 left out, by reason (never silent: the carve log and the synthesis record)
DROPPED = {}


def _drop(reason, n=1):
    if n > 0:
        DROPPED[reason] = DROPPED.get(reason, 0) + n
# a C library string/memory call, incl. the intrinsics' suffixed names (llvm.memcpy.p0i8.p0i8.i64)
_RANGE_CALL = re.compile(r"call [^@]*@(?:shim_)?(?:str\w*|mem\w*|llvm\.mem[\w.]*)\(")


def _compose_callee(rule, args, defs, lay, params_ssa, ptypes, fns):
    """A callee's rule (rooted at its parameter j) as the caller's: argument j's chain in the
    caller, the callee's first hop shifted by the argument's offset. None where the argument
    does not resolve or sits at a dynamic index. A global root passes through."""
    root, hops = rule["root"], rule["hops"]
    if "global" in root:
        return dict(rule, hops=[dict(h) for h in hops])
    j = root["param"]
    if j >= len(args) or not re.match(r"[%@][\w.$-]+$", args[j]):
        return None
    try:
        croot, chops, ctoff, _ct, cdyn, _cdt = access_chain(defs, lay, args[j], params_ssa, ptypes, fns=fns)
    except (RuntimeError, ValueError, KeyError, IndexError, AttributeError, TypeError):
        return None
    if cdyn:
        return None
    if not hops:
        # the callee reads its parameter's own object: the object the argument points into, at the argument's
        # offset (pdf_ps_obj_has_type(&s->cur[-1]) reads 16 bytes below s->cur)
        size, lo = int(rule["object"]["size"]), int(rule["object"].get("lo") or 0)
        obj = dict(rule["object"], size=max(size, int(ctoff) + size))
        obj.pop("lo", None)
        if int(ctoff) + lo < 0:
            obj["lo"] = int(ctoff) + lo
        return dict(rule, root=croot, hops=[dict(h) for h in chops], object=obj)
    first = dict(hops[0], off=int(ctoff) + int(hops[0]["off"]))
    first["size"] = max(int(hops[0]["size"]), first["off"] + 8)
    return dict(rule, root=croot, hops=[dict(h) for h in chops] + [first] + [dict(h) for h in hops[1:]],
                object=dict(rule["object"]))


def _call_args(text):
    return [S._value(a.strip()) for a in S._split_top(text)]


_PLOAD = re.compile(r"(%[\w.$-]+) = load (?:volatile )?(\S+\*|ptr), ")


def _compared_ptrs(lines):
    """The pointers a function loads from a pointer word and only does arithmetic on: their value, or a constant
    step from it, reaches a pointer difference (ptrtoint into sub) or a comparison with another, non-null pointer.
    {loaded value: the pointer the word is loaded from}."""
    loads, uses = {}, {}
    for ln in lines:
        t = re.sub(r",?\s*!dbg ![0-9]+", "", ln.strip())
        m = _PLOAD.match(t)
        if m:
            p = _mem_ptr(t)
            if p:
                loads[m.group(1)] = p
        d = re.match(r"(%[\w.$-]+) = (.*)$", t)
        if d:
            for v in re.findall(r"%[\w.$-]+", d.group(2)):
                uses.setdefault(v, []).append((d.group(1), d.group(2)))

    def gep_base(rhs):
        ops = S._split_top(re.sub(r"^getelementptr (?:inbounds )?", "", rhs))
        return S._value(ops[1].strip()) if len(ops) > 1 else None

    def reaches(v, depth=0):
        for res, rhs in uses.get(v, []):
            if rhs.startswith("getelementptr") and depth < 3 and gep_base(rhs) == v:
                if reaches(res, depth + 1):
                    return True
            elif rhs.startswith("ptrtoint") and any(r2.startswith("sub ") for _x, r2 in uses.get(res, [])):
                return True
            elif rhs.startswith("icmp") and " null" not in rhs and re.match(r"icmp \w+ (?:ptr|\S+\*) ", rhs):
                return True
        return False
    return {v: p for v, p in loads.items() if reaches(v)}


def _compared_rules(lines, defs, lay, params_ssa, ptypes, fns, why):
    """A pointer word whose value the function only subtracts or compares: the allocation it points into, whole, so it and the other pointer
    resolve into one carved region and their difference is the PoC's. Left unresolved, the word is symbolic and
    the difference is any value."""
    out = []
    for _v, p in _compared_ptrs(lines).items():
        try:
            root, hops, toff, _ct, dyn, _dt = path_chain(defs, lay, p, params_ssa, ptypes, fns=fns)
        except Exception:
            continue
        if dyn or "param" not in (root or {}) and "global" not in (root or {}):
            continue
        out.append(_rule(root, list(hops) + [{"off": int(toff), "size": int(toff) + 8}], 8, True, None, "path", why))
    return out


def _callee_reads(name, lay, fns, depth=1, stack=(), memo=None):
    """Follow-rules rooted at module function `name`'s own parameters (or globals): the objects
    behind a pointer word it reads or writes through, hands a C library string/memory call, or
    that a module function it calls does (composed onto its arguments), down to CALLEE_DEPTH."""
    memo = {} if memo is None else memo
    if (name, depth) in memo:
        return memo[(name, depth)]
    memo[(name, depth)] = []                       # a recursive call meets an empty answer
    g = fns(name)
    if g is None:
        return []
    gparams, gdefs, gptypes, glines = g
    gpset, out = set(gparams), _compared_rules(glines, gdefs, lay, gparams, gptypes, fns, "callee.reads")
    for ln in glines:
        t = re.sub(r",?\s*!dbg ![0-9]+", "", ln.strip())
        p = _mem_ptr(t)
        if p:
            try:
                root, hops, toff, ctype, dyn, _dt = path_chain(gdefs, lay, p, gparams, gptypes, fns=fns)
            except Exception:
                continue
            if hops:
                try:
                    tb, _o, tdyn, _t = M.base_offset(gdefs, lay, p, gpset)
                    moving = bool(tdyn) or bool(dyn) or _cursor_start(gdefs, lay, tb, gpset) is not None
                except Exception:
                    moving = bool(dyn)
                out.append(_rule(root, hops, _size_of(lay, ctype) or 8, moving, None, "path",
                                 "callee.reads", toff))
            elif "param" in (root or {}):
                # a read of the parameter's own object, a caller's object once composed onto an argument
                out.append(_rule(root, [], _size_of(lay, ctype) or 8, bool(dyn), None, "path", "callee.reads", toff))
            continue
        cm = _CALL_LINE.match(t)
        if not cm or cm.group(1).startswith(("llvm.dbg", "llvm.lifetime")):
            continue
        h, args = cm.group(1), _call_args(cm.group(2))
        if _RANGE_CALL.search(t):
            # a range read or written by a library call: the argument's whole allocation
            for a, v in zip(S._split_top(cm.group(2)), args):
                ty = a.strip().split()[0] if a.strip() else ""
                if not (_is_ptr(ty) and v.startswith("%")):
                    continue
                try:
                    root, hops, toff, ctype, _d, _dt = path_chain(gdefs, lay, v, gparams, gptypes, fns=fns)
                except Exception:
                    continue
                if hops:
                    out.append(_rule(root, hops, _size_of(lay, ctype) or 8, True, None, "path",
                                     "callee.reads", min(int(toff), 0)))
        elif depth >= CALLEE_DEPTH and h != name and h not in stack and fns(h) is not None:
            _drop("depth")                         # a module callee below the depth cap, not read
        elif depth < CALLEE_DEPTH and h != name and h not in stack and fns(h) is not None:
            for r in _callee_reads(h, lay, fns, depth + 1, stack + (name,), memo):
                c = _compose_callee(r, args, gdefs, lay, gparams, gptypes, fns)
                if c is not None:
                    out.append(c)
    out = dedup(out)
    _drop("per_callee", len(out) - CALLEE_RULES)
    out = out[:CALLEE_RULES]
    memo[(name, depth)] = out
    return out


def _callee_rules(fn, lines, defs, lay, params_ssa, ptypes, fns, reach=None):
    """Step 9: the reads on the interprocedural slice. F's calls to module functions at the
    lines in `reach` (all of F's lines when None), each callee's reads composed onto F's
    arguments: an object F reaches only through a callee (buf->data read by a getter) is
    carved, not left a null frontier the callee's body then reads through."""
    memo, out = {}, []
    for i in (range(len(lines)) if reach is None else reach):
        t = re.sub(r",?\s*!dbg ![0-9]+", "", lines[i].strip())
        cm = _CALL_LINE.match(t)
        if not cm or cm.group(1) == fn or fns(cm.group(1)) is None:
            continue
        args = _call_args(cm.group(2))
        for r in _callee_reads(cm.group(1), lay, fns, 1, (fn,), memo):
            c = _compose_callee(r, args, defs, lay, params_ssa, ptypes, fns)
            if c is not None and c["hops"]:     # with no hop it is F's own argument, carved as such
                out.append(c)
    out = dedup(out)
    _drop("total", len(out) - CALLEE_TOTAL)
    return out[:CALLEE_TOTAL]


def _step9(fn, lines, defs, lay, params_ssa, ptypes, fns, reach):
    DROPPED.clear()
    try:
        return _callee_rules(fn, lines, defs, lay, params_ssa, ptypes, fns, reach)
    except Exception as e:
        _drop("error: %s" % str(e)[:80])
        return []


OWN_TOTAL = 64                              # Step 10's rules in all
LATE_WHY = ("callee.reads", "own.reads")    # the rules Steps 9 and 10 add, carved after the rest


def _own_rules(lines, defs, lay, params_ssa, ptypes, fns):
    """Step 10: F's own derefs on every path, also after the access: each load or store whose
    pointer crosses a pointer word (session->hostkey->init called past the faulting line), sized
    by its pointee as Step 7 does. Left null, the word ends the path at a boundary there. Also the words F only
    subtracts or compares (_compared_rules)."""
    out = _compared_rules(lines, defs, lay, params_ssa, ptypes, fns, "own.reads")
    for ln in lines:
        p = _mem_ptr(re.sub(r",?\s*!dbg ![0-9]+", "", ln))
        if not p:
            continue
        try:
            root, hops, toff, ctype, _d, _dt = path_chain(defs, lay, p, params_ssa, ptypes, fns=fns)
        except Exception:
            continue
        if hops:
            out.append(_rule(root, hops, _size_of(lay, ctype) or 8, False, None, "path", "own.reads", toff))
    out = dedup(out)
    _drop("own_total", len(out) - OWN_TOTAL)
    return out[:OWN_TOTAL]


STEP10 = True          # Step 10 on/off: False leaves Steps 3-9 exactly as without it


def _step10(lines, defs, lay, params_ssa, ptypes, fns):
    if not STEP10:
        return []
    try:
        return _own_rules(lines, defs, lay, params_ssa, ptypes, fns)
    except Exception as e:
        _drop("error: %s" % str(e)[:80])
        return []


def _after(rules, extra):
    """Steps 3-8's rules, then Step 9's not already among them: the existing rules keep their
    order and so their priority in the carve's region and byte budget."""
    keys = {_key(r) for r in rules}
    return rules + [r for r in dedup(extra) if _key(r) not in keys]


def callee_criteria(module_ll, fn):
    """Steps 9 and 10 alone on a module (every call of F, as no faulting access is located there): the
    hook for a candidate's own carve, which takes vulnerable criteria + these
    (own_criteria). DROPPED holds what the caps left out."""
    ssa = S.ssa_form(module_ll)
    lay = M.Layout(M.parse_structs(ssa))
    params_ssa, lines, ir_types = S._function(ssa, fn)
    if lines is None:
        DROPPED.clear()
        return []
    defs, ptypes, fns = M.defs_of(lines), _pointee_types(ir_types), _module_functions(ssa)
    nine = _step9(fn, lines, defs, lay, params_ssa, ptypes, fns, None)
    return _after(nine, _step10(lines, defs, lay, params_ssa, ptypes, fns))


class _DocCarve:
    """carve.json read as resolve_chain reads a Carve: args, pointer words, unresolved words."""
    def __init__(self, doc):
        self.d, self.regions = doc, {r["id"]: r for r in doc.get("regions") or []}

    def arg(self, k):
        return next((a for a in self.d.get("args") or [] if a.get("index") == k), None)

    def pointer_at(self, rid, off):
        return next((p for p in (self.regions.get(rid) or {}).get("pointers") or [] if int(p["off"]) == off), None)

    def unresolved_at(self, rid, off):
        return next((p for p in (self.regions.get(rid) or {}).get("unresolved_pointers") or []
                     if int(p["off"]) == off), None)


def budget_dropped(doc):
    """How many of a finished carve's Step 9/10 rules the carver's region/byte budget left out: where
    the budget was reached, the callee.reads / own.reads rules whose chain does not resolve."""
    b, regs = doc.get("budget") or {}, doc.get("regions") or []
    full = (any(u.get("reason") == "budget" for r in regs for u in r.get("unresolved_pointers") or [])
            or len(regs) >= int(b.get("max_regions") or 1 << 30)
            or int(b.get("total_bytes_carved") or 0) + int(b.get("max_region_bytes") or 0)
            > int(b.get("max_total_bytes") or 1 << 62))
    if not full:
        return 0
    n, c = 0, _DocCarve(doc)
    for r in doc.get("criteria") or []:
        if r.get("why") not in LATE_WHY or "param" not in r["root"]:
            continue
        try:
            resolve_chain(r["root"], r["hops"], 0, c)
        except (RuntimeError, KeyError, TypeError, ValueError):
            n += 1
    return n


def own_criteria(criteria, module_ll, fn):
    """A candidate's own carve criteria: the vulnerable criteria unchanged and first (f and f_p
    compared on the same input locations), then the candidate module's Step 9 rules they lack."""
    return _after(list(criteria or []), callee_criteria(module_ll, fn))


# x86-64 va_list: {gp_offset, fp_offset, overflow_arg_area, reg_save_area}; the save area holds
# 6 general registers then 8 vector registers; the overflow area, the stack words, is read
# for at most this many bytes
VA_OVERFLOW_OFF, VA_SAVE_OFF = 8, 16
VA_SAVE_BYTES, VA_OVERFLOW_BYTES = 176, 64


def vulnerability_rules(module_ll, fn, fault_line, is_write, params, param_types, report,
                        sl=None, sink_arg=None):
    """The carving criteria of the vulnerability alone (phase 1, patch-blind).

    `module_ll` is the vulnerable module the caller already emitted. `params` is the C
    signature [[type,name]...]; `report` carries object_size. `sink_arg` is the parameter the
    bound is declared on (the target's), used as the enclosing target even when the faulting
    access reaches it through a field chain; it falls back to sink.origin.index. `sl` is the
    caller's slice, reused to avoid drift (recomputed when None). Returns a de-duplicated,
    sorted list of follow-rules. Best-effort: anything that cannot be read is skipped.
    """
    ssa = S.ssa_form(module_ll)
    lay = M.Layout(M.parse_structs(ssa))
    params_ssa, lines, ir_types = S._function(ssa, fn)
    if lines is None:
        return []
    defs = M.defs_of(lines)
    pset = set(params_ssa)
    ptypes = _pointee_types(ir_types)
    fns = _module_functions(ssa)
    param_names = [p[1] for p in params] if params and isinstance(params[0], (list, tuple)) \
        else list(params or [])
    if sl is None:
        try:
            sl = S.analyse(module_ll, fn, fault_line, is_write, param_names)
        except Exception:
            sl = None

    rules = []
    # The sink argument: the parameter the bound sits on. The target's declared sink_arg
    # takes precedence (the array can reach it through a field chain, so the slice origin is
    # a field, not a param); sink.origin.index is the fallback.
    sink_idx = sink_arg
    if sink_idx is None:
        o = (sl or {}).get("sink", {}).get("origin") or {}
        if o.get("kind") == "param":
            sink_idx = o.get("index")
    obj_size = (report or {}).get("object_size")

    scanned = _scanned_params(defs, lay, lines, params_ssa, ir_types)
    # Step 3: every pointer argument. The sink -> the enclosing ASan allocation (target);
    # a pointer F scans or steps through -> its whole allocation; every other -> its IR
    # pointee size. This alone reproduces the small-state carves.
    for k, ty in enumerate(ir_types or []):
        if not _is_ptr(ty):
            continue
        if k == sink_idx:
            sz = min(int(obj_size), MAX_REGION_BYTES) if obj_size else MAX_REGION_BYTES
            rules.append(_rule({"param": k}, [], sz, True, None, "target", "sink.origin"))
            # a pointer to the pointer F works through (gchar **p_txt): the heap object it
            # holds is carved too; the capture keeps as target the one the report's region names
            if _is_ptr(_pointee(ty)) and obj_size and (report or {}).get("heap"):
                rules.append(_rule({"param": k}, [{"off": 0, "size": 8}], sz, True, None,
                                   "target", "sink.deref"))
        elif k in scanned:
            # a byte pointer F hands to a string or memory call: its whole allocation, as
            # the scan reads to the terminator, not the pointee's one byte
            rules.append(_rule({"param": k}, [], MAX_REGION_BYTES, True, None, "arg", "sink.origin"))
        else:
            # one F steps through (a string it scans) is carved whole, else its pointee size
            sz = _size_of(lay, _pointee(ty)) or 8
            if k < len(params_ssa):
                # an opaque or narrower declared pointee (asymbol * cast to the closure's
                # struct pef_asymbol): as far as F reads or writes through it
                sz = max(sz, _param_extent(defs, lay, lines, params_ssa[k]))
            whole = k < len(params_ssa) and _advanced(lines, params_ssa[k])
            rules.append(_rule({"param": k}, [], sz, whole, None, "arg", "sink.origin"))

    # Step 3b: a va_list argument: va_arg reads the register save area and the overflow area it
    # points to, and the objects the saved words point to
    for k, ty in enumerate(ir_types or []):
        if ty.strip() == "%struct.__va_list_tag*":
            for off, size in ((VA_OVERFLOW_OFF, VA_OVERFLOW_BYTES), (VA_SAVE_OFF, VA_SAVE_BYTES)):
                rules.append(_rule({"param": k}, [{"off": off, "size": 24}], size, False, None,
                                   "path", "va_list"))
                rules.append(_rule({"param": k}, [{"off": off, "size": 24}, {"off": 0, "size": size, "each": 8}],
                                   8, False, None, "path", "va_list"))

    if not sl:
        extra = _step9(fn, lines, defs, lay, params_ssa, ptypes, fns, None)
        return _after(_after(dedup(rules), extra), _step10(lines, defs, lay, params_ssa, ptypes, fns))

    locs = {m.group(1): int(m.group(2)) for m in S.DBG_LINE.finditer(ssa)}
    acc = S.crash_access(lines, S._line_of(lines, locs), fault_line, is_write, S.cols_of(lines, ssa))
    # Step 9: the objects F's module callees on the way to the access read through a pointer word
    extra = _step9(fn, lines, defs, lay, params_ssa, ptypes, fns, _reaching_lines(lines, acc[0]) if acc else None)

    if acc:
        acc_i, _kind, fault_ptr, acc_type = acc
        # Step 4: the faulting access's own base pointer, walked to its array terminal.
        try:
            fbase, _foff, fdyn, fdyn_ty = M.base_offset(defs, lay, fault_ptr, pset)
            root, hops, toff, ctype, cdyn, cdyn_ty = access_chain(defs, lay, fbase, params_ssa, ptypes,
                                                                 fns=fns, each=True)
            if cdyn and not fdyn:              # the index sits in the local the pointer came from
                fdyn, fdyn_ty = cdyn, cdyn_ty
            array = None
            if fdyn:
                stride = lay._round(*lay.size_align(fdyn_ty[0]))
                count = ((int(obj_size) + _rz_max()) // stride + 1) if (obj_size and stride) else None
                array = {"stride": int(stride), "count": count}
            tsz = _size_of(lay, ctype) or (int(obj_size) if obj_size else 8)
            # an indexed object, or one a bulk call reads or writes a range of, is carved whole:
            # the access can reach any byte of its allocation, and the pointer F holds need not
            # be its start (ctx->text at offset 8 of its block)
            whole = array is not None or str(_kind).startswith("bulk")
            rules.append(_rule(root, hops, tsz, whole, array, "target", "index"))
            # the access's object sits behind a pointer field of the sink argument: that
            # argument's own object is not the one it leaves (a report may name a neighbour)
            if hops and root.get("param") is not None and root.get("param") == sink_idx:
                for r_ in rules:
                    if r_["why"] == "sink.origin" and r_["role"] == "target" and not r_["hops"] \
                            and r_["root"] == root:
                        r_["role"] = "arg"
        except Exception:
            pass

        # Step 4b: a compare reads both its operands, and the IR cannot tell which one ran off
        # its object: the other operand is a target too, the capture keeps the one whose region
        # the report's heap address names (memcmp(entry->name, name, len))
        cm = re.search(r"call [^@]*@([\w.$]*)\((.*)\)", lines[acc_i])
        if cm and re.search(r"cmp|memmem", cm.group(1)) and (report or {}).get("heap"):
            for a in S._split_top(cm.group(2))[:2]:
                a = S._value(a.strip())
                if a == fault_ptr or not a.startswith("%"):
                    continue
                try:
                    root, hops, _t, _c, _d, _dt = access_chain(defs, lay, a, params_ssa, ptypes,
                                                               fns=fns, each=True)
                except Exception:
                    continue
                rules.append(_rule(root, hops, int(obj_size) if obj_size else 8, True, None,
                                   "target", "operand"))

        # Step 5: the index load's own pointer.
        try:
            ip = _index_load_ptr(defs, lay, fault_ptr, pset)
            if ip:
                root, hops, toff, ctype, _d, _dt = access_chain(defs, lay, ip, params_ssa, ptypes)
                rules.append(_rule(root, hops, _size_of(lay, ctype) or 8, False, None,
                                   "path", "index", toff))
        except Exception:
            pass

        # Step 6: input.loads_through -- the objects dereferenced to compute the index or
        # taken in a guard. The slice's origin dict degrades a field origin to its base
        # object (it carries no via offsets), so walk the raw loaded pointers with
        # access_chain instead and keep the ones that cross a pointer field (a deref hop):
        # that is the object actually holding the index input, which the carve must hold.
        sdefs, sblocks = S._defs(lines)
        for p in _loads_through_ptrs(sdefs, sblocks, lines, params_ssa, fault_ptr, acc_i):
            try:
                root, hops, _toff, ctype, dyn, _dt = path_chain(defs, lay, p, params_ssa, ptypes,
                                                                  fns=fns)
            except Exception:
                continue
            if hops:                       # a genuine deref: a new object behind a field
                # read at a moving index (curin[len], a copy loop's source): the whole object,
                # like the indexed target, since the read can reach any byte of its allocation
                tb, _o, tdyn, _t = M.base_offset(defs, lay, p, pset)
                moving = bool(tdyn) or bool(dyn) or _cursor_start(defs, lay, tb, pset) is not None
                rules.append(_rule(root, hops, _size_of(lay, ctype) or 8, moving, None,
                                   "path", "loads_through", _toff))

        # Step 6b: a pointer a module function returns from a field of its argument and a
        # guard tests (leptonica's pixGetColormap(pixs) on the way to the access): the field
        # is carved, so the pointer is not left null
        seen = set()
        for c, _rhs, _taken in S.guards(sdefs, sblocks, lines, acc_i):
            S.backward(sdefs, params_ssa, c, seen)
        for v in sorted(seen):
            cm = re.match(r'(?:tail )?call [^@]*\*\s*(?:\([^)]*\)\s*)?@([\w.$-]+)\(',
                          (sdefs.get(v) or ("",))[0])
            if not cm or fns(cm.group(1)) is None:
                continue
            try:
                root, hops, _toff, ctype, _d, _dt = access_chain(defs, lay, v, params_ssa, ptypes,
                                                                  fns=fns)
            except Exception:
                continue
            if hops:
                rules.append(_rule(root, hops, _size_of(lay, ctype) or 8, False, None,
                                   "path", "guard"))

        # Step 7: the objects F dereferences on every path to the access (in a block that
        # dominates it): a word left null there faults before the report's line.
        for i in _dominating_lines(lines, acc_i):
            p = _mem_ptr(re.sub(r",?\s*!dbg ![0-9]+", "", lines[i]))
            if not p:
                continue
            try:
                root, hops, _toff, ctype, _d, _dt = path_chain(defs, lay, p, params_ssa, ptypes,
                                                                  fns=fns)
            except Exception:
                continue
            if hops:
                rules.append(_rule(root, hops, _size_of(lay, ctype) or 8, False, None,
                                   "path", "dominates", _toff))

        # Step 8: a pointer F hands a call below where its object's pointer lands
        # (pdf_ps_obj_has_type(&s->cur[-1], ..)): the callee reads those bytes, so the object
        # is carved down to there (object.lo); offsets at or above the base change nothing
        for ln in lines:
            cm = re.match(r'(?:%[\w.$-]+ = )?(?:tail )?call [^@]*@([\w.$-]+)\((.*)\)',
                          re.sub(r",?\s*!dbg ![0-9]+", "", ln.strip()))
            if not cm or cm.group(1).startswith("llvm."):
                continue
            for a in S._split_top(cm.group(2)):
                v = S._value(a.strip())
                ty = a.strip().split()[0] if a.strip() else ""
                if not v.startswith("%") or not ty.endswith("*"):
                    continue
                try:
                    root, hops, toff, ctype, _d, _dt = path_chain(defs, lay, v, params_ssa, ptypes,
                                                                    fns=fns)
                except Exception:
                    continue
                if hops and int(toff) < 0:
                    # sized as the object itself at least, so it merges with the other rules on it
                    sz = max(int(_size_of(lay, ty[:-1]) or 0) + int(toff), int(_size_of(lay, ctype) or 8))
                    rules.append(_rule(root, hops, sz, False, None, "path", "call_arg", toff))

        # Step 7b: a pointer word F tests against null where one arm turns away from the access:
        # left null by the carve, F turns away there (key_info->u.rsa.modulus == NULL). Its object is carved whole, as F may read any of it afterwards.
        for _c, rhs, excludes in S.guards(sdefs, sblocks, lines, acc_i):
            nm = re.match(r"icmp (?:eq|ne) (?:ptr|\S+\*) (?:(%[\w.$-]+), null|null, (%[\w.$-]+))$",
                          rhs.strip())
            if not excludes or not nm:
                continue
            v = nm.group(1) or nm.group(2)
            if not _LOAD.match(M._rhs(defs, v)):
                continue
            try:
                root, hops, _toff, ctype, _d, _dt = access_chain(defs, lay, v, params_ssa, ptypes,
                                                                  fns=fns)
            except Exception:
                continue
            if hops:
                rules.append(_rule(root, hops, _size_of(lay, ctype) or 8, True, None,
                                   "path", "nullcheck"))

        # Step 7c: the words a module function tests against null, where a guard of the access
        # takes its result and F hands it a carved pointer (g_strv_length(allowed_tags) counts
        # the array up to its null): left null, the count is not the PoC run's
        for v in sorted(seen):
            cm = re.match(r'(?:tail )?call [^@]*@([\w.$-]+)\((.*)\)', (sdefs.get(v) or ("",))[0])
            g = fns(cm.group(1)) if cm else None
            if g is None:
                continue
            gparams, gdefs, gptypes, glines = g
            args = [S._value(a) for a in S._split_top(cm.group(2))]
            for ln in glines:
                t = re.sub(r",?\s*!dbg ![0-9]+", "", ln.strip())
                nm = re.search(r"= icmp (?:eq|ne) (?:ptr|\S+\*) (?:(%[\w.$-]+), null|null, (%[\w.$-]+))$", t)
                x = nm and (nm.group(1) or nm.group(2))
                if not x or not _LOAD.match(M._rhs(gdefs, x)):
                    continue
                try:
                    groot, ghops, _goff, gtype, _gd, _gdt = access_chain(gdefs, lay, x, gparams, gptypes,
                                                                         fns=fns, each=True)
                    if "param" not in groot or not ghops or groot["param"] >= len(args):
                        continue
                    root, hops, toff, _ct, dyn, _dt = access_chain(defs, lay, args[groot["param"]],
                                                                   params_ssa, ptypes, fns=fns)
                except Exception:
                    continue
                if dyn:
                    continue
                first = dict(ghops[0], off=int(toff) + int(ghops[0]["off"]))
                first["size"] = max(int(ghops[0]["size"]), first["off"] + 8)
                rules.append(_rule(root, hops + [first] + ghops[1:], _size_of(lay, gtype) or 8, True,
                                   None, "path", "nullcheck"))

    # length origins are integer values the probe records by value; a pointer-typed length
    # (rare) still becomes a carve rule. _origin_rule skips non-pointer params.
    for o in sl.get("length") or []:
        r = _origin_rule(o, params_ssa, lay, ptypes, "path", "length")
        if r:
            rules.append(r)

    # Step 9's rules after all of Steps 3-8's, Step 10's after those
    return _after(_after(dedup(rules), extra), _step10(lines, defs, lay, params_ssa, ptypes, fns))


# --------------------------------------------------------------------------- #
# The patch-impact extension (phase 2, reads candidates, never the agent).
# --------------------------------------------------------------------------- #

def _needs_rule(name, params_ssa, lay, ir_types, defs, fn_struct_of):
    """A patchdeps `needs` name `param N.f.f` -> a follow-rule: root param N, one hop per
    field index via Layout.offsetof, dereferencing at pointer fields."""
    m = re.match(r"param (\d+)((?:\.\d+)*)$", name)
    if not m:
        return None
    k = int(m.group(1))
    if not (0 <= k < len(params_ssa)):
        return None
    path = [int(x) for x in m.group(2).split(".") if x != ""]
    cur = _pointee(ir_types[k]) if k < len(ir_types) else None
    hops, off, size = [], 0, _size_of(lay, cur) or 8
    for fi in path:
        if not cur or cur not in lay.structs:
            # cannot resolve the field chain in IR; the base object still gets carved
            break
        try:
            foff, ety = lay.offsetof(cur, fi)
        except Exception:
            break
        if _is_ptr(ety):
            # a pointer field: deref it, a new object begins
            hops.append({"off": int(off + foff),
                         "size": max(_size_of(lay, cur) or 0, int(off + foff) + 8)})
            off, cur = 0, _pointee(ety)
            size = _size_of(lay, cur) or 8
        else:
            off += foff
            cur = ety
            size = _size_of(lay, cur) or (int(off) + 8)
    return _rule({"param": k}, hops, size, False, None, "path", "patch.reads")


def impact_rules(vul_ll, cnd_ll, fn, sink_arg, needs, ir_types=None):
    """The objects a candidate's changed blocks read/write outside the declared domain
    (patch.reads), named as follow-rules. Computed by the engine from the candidate IR,
    never handed to a Proposer, so the contract stays patch-blind."""
    ssa = S.ssa_form(cnd_ll)
    lay = M.Layout(M.parse_structs(ssa))
    params_ssa, lines, irt = S._function(ssa, fn)
    if lines is None:
        return []
    defs = M.defs_of(lines)
    ir_types = ir_types or irt
    out = []
    for name in needs or []:
        r = _needs_rule(name, params_ssa, lay, ir_types, defs, None)
        if r:
            out.append(r)
    return dedup(out)


def _mem_ptr(body):
    """The pointer operand of a load or store IR line (metadata stripped), or None. Operands
    are split at the top level, so a function-pointer type (r->get_metrics, loaded as
    `i32 (%struct.r*, i32, ..)*`) does not hide the pointer."""
    m = re.match(r"\s*(?:%[\w.$-]+ = load|store) (?:volatile )?(.*)$", body)
    if not m:
        return None
    ops = [o.strip() for o in S._split_top(m.group(1)) if not o.strip().startswith("align")]
    v = S._value(ops[1]) if len(ops) > 1 else ""
    return v if re.fullmatch(r"[%@][\w.$-]+", v) else None


def _changed_ssa_lines(ll, fn, changed_blocks, ssa, ssa_lines):
    """The indices of the SSA lines whose source line a changed block touches.

    The engine diffs the raw clang -O0 IR, but access_chain resolves bases only after
    mem2reg, which renumbers both block labels and unnamed values. The stable bridge is the
    source line: the `!dbg` of each raw changed-block line names a source line, and the SSA
    lines at those source lines are the changed code in promoted form."""
    raw_locs = {m.group(1): int(m.group(2)) for m in S.DBG_LINE.finditer(ll)}
    changed_src = set()
    for blk in changed_blocks or []:
        for ln in blk:
            for md in re.findall(r"!dbg (![0-9]+)", ln):
                if md in raw_locs:
                    changed_src.add(raw_locs[md])
    if not changed_src:
        return set()
    ssa_locs = {m.group(1): int(m.group(2)) for m in S.DBG_LINE.finditer(ssa)}
    src_of = S._line_of(ssa_lines, ssa_locs)
    return {i for i in range(len(ssa_lines)) if src_of.get(i) in changed_src}


def forward_rules(ll, fn, changed_blocks, param_names=()):
    """The forward data dependence of the changed blocks: the objects the accesses in (or
    data-dependent on) the changed code go through, named with their deref hops (patch.forward).

    A change can alter the continuation (an early return, a new branch) so the two versions
    run into code the vulnerability slice never covered; carving the bases those accesses go
    through keeps the differential comparison sound. Run on each version's IR. Access bases
    are resolved with access_chain, so an object two derefs from a parameter (e.g. c->q->v
    in a one-sided continuation) is carved, not degraded to the parameter as slice.origin
    would. Best-effort: [] when nothing can be read.
    """
    ssa = S.ssa_form(ll)
    lay = M.Layout(M.parse_structs(ssa))
    params_ssa, lines, ir_types = S._function(ssa, fn)
    if lines is None:
        return []
    mdefs = M.defs_of(lines)                    # name -> rhs, for access_chain and _depends_on
    ptypes = _pointee_types(ir_types)
    changed = _changed_ssa_lines(ll, fn, changed_blocks, ssa, lines)
    if not changed:
        return []
    # the SSA values the changed code defines, for the forward (data-dependence) reach
    changed_defs = set()
    for i in changed:
        m = re.match(r"\s*(%[\w.$-]+) = ", lines[i])
        if m:
            changed_defs.add(m.group(1))
    out = []
    for i, ln in enumerate(lines):
        ptr = _mem_ptr(re.sub(r",?\s*!dbg ![0-9]+", "", ln))
        if not ptr:
            continue
        # an access in the changed code, or one whose pointer the changed code computes
        if i not in changed and not _depends_on(mdefs, ptr, changed_defs):
            continue
        try:
            root, hops, _toff, ctype, _dyn, _dt = access_chain(mdefs, lay, ptr, params_ssa, ptypes)
        except Exception:
            continue
        out.append(_rule(root, hops, _size_of(lay, ctype) or 8, False, None, "path", "patch.forward"))
    return dedup(out)


def _depends_on(defs, v, targets, seen=None, depth=0):
    """Whether SSA value `v` transitively uses any value in `targets` (defs is name -> rhs)."""
    if v in targets:
        return True
    if depth > 64 or v not in defs:
        return False
    seen = seen if seen is not None else set()
    if v in seen:
        return False
    seen.add(v)
    rhs = re.sub(r",?\s*!dbg ![0-9]+", "", defs.get(v, ""))
    for w in re.findall(r"%[\w.$-]+", rhs):
        if w in targets or _depends_on(defs, w, targets, seen, depth + 1):
            return True
    return False


def rule_covered(rule, criteria):
    """Whether a carve recorded under `criteria` already holds the object a rule names.

    The common case for patch.reads: the patch reads fields of an object already carved,
    so the rule's root and hop prefix match a criterion. A match on root plus the hop
    offsets (sizes may differ) means the object is present."""
    def sig(r):
        root = r["root"]
        rk = ("param", root["param"]) if "param" in root else ("global", root.get("global"))
        return (rk, tuple(int(h["off"]) for h in r["hops"]))
    rs = sig(rule)
    for c in criteria or []:
        cs = sig(c)
        # covered when the criterion reaches the same object (same root, same hop offsets)
        if cs[0] == rs[0] and cs[1] == rs[1]:
            return True
        # or when the rule's object is a prefix of a carved deeper chain through the same root
        if cs[0] == rs[0] and len(rs[1]) <= len(cs[1]) and cs[1][:len(rs[1])] == rs[1]:
            return True
    return False


# ------------------------------------------------------------------ the results' criteria
# What F reads of the blocks its recorded calls hand back (capture.call_sites' callees), the rule
# the criteria above apply to the entry state: capture.bound_records keeps a result's tree of
# copies only along these paths. A forward walk over the SSA form from each call's result: a place
# is (root, hops, off), root ("ret", callee) or ("out", callee, arg, off) for a block a call writes
# through a pointer to F's own local, hops the offsets of the pointer words crossed (None at a
# dynamic index). An access is (kind, hops, off, size, tag): "read" or "write" of size bytes at off
# (None: anywhere in the block), "exist" (the block must be there: handed to a call, compared, or
# freed; tag (callee, arg) where a replayed call writes through it), "whole" (a C library range
# call) or "tree" (the block and all it points to: copied, or handed to code the walk does not
# follow). A use the walk cannot follow (stored into memory F does not own, an integer turned back
# into a pointer, an aggregate) leaves the root "loose": its records are kept as recorded.
RESULT_DEPTH = 8              # hops below a result: the recorder's tree is VPC_RR_NEST_DEPTH deep
RESULT_OFFSETS = 4            # offsets of one path a phi merges before it is a moving cursor
RESULT_PLACES = 4096          # places in one function before every root it holds is loose
RESULT_ROUNDS = 64            # passes over a function before every root it holds is loose
_INERT = ("llvm.dbg.", "llvm.lifetime.", "llvm.assume", "llvm.experimental.noalias", "llvm.stacksave",
          "llvm.stackrestore", "llvm.prefetch", "llvm.invariant.", "llvm.objectsize.", "llvm.annotation",
          "llvm.var.annotation", "llvm.ptr.annotation", "llvm.dbg", "klee_", "vp_", "vp__")
_INT_OPS = {"add", "sub", "mul", "udiv", "sdiv", "urem", "srem", "and", "or", "xor", "shl", "lshr",
            "ashr", "trunc", "zext", "sext", "freeze"}
_QUIET = {"alloca", "br", "switch", "unreachable", "getelementptr", "bitcast", "addrspacecast",
          "fcmp", "fadd", "fsub", "fmul", "fdiv", "frem", "fneg", "fptrunc", "fpext", "fptoui",
          "fptosi", "uitofp", "sitofp", "resume", "fence"}


_RT = re.compile(r'(void|i\d+\**|half\**|float\**|double\**|x86_fp80\**|ptr|%[\w.$"-]+\**|[{\[<].*)$')


def _call_parts(rhs):
    """(callee token, [(type, value)] of the arguments, return type) of a call or invoke
    right-hand side, or None. The callee is @name, %value (through a pointer), or "asm"; a
    bitcast callee is its @name."""
    m = re.match(r'(?:(?:tail|musttail|notail) )?(?:call|invoke)\b(.*)$', rhs)
    if not m:
        return None
    s = m.group(1)
    c = re.search(r'(?<![\w.$-])(@[\w.$-]+|%[\w.$-]+)\s*\(', s)
    if " asm " in s[:c.start() if c else len(s)] or s.lstrip().startswith("asm"):
        return "asm", [], ""
    bc = re.search(r'bitcast \([^@]*(@[\w.$-]+) to [^)]*\)\s*\(', s)
    if bc and (not c or bc.start() < c.start()):
        callee, i, head = bc.group(1), bc.end() - 1, s[:bc.start()]
    elif c:
        callee, i, head = c.group(1), c.end() - 1, s[:c.start()]
    else:
        return None
    rt = next((w for w in head.split() if _RT.match(w)), "")
    depth, j = 0, i
    for j in range(i, len(s)):
        depth += (s[j] == "(") - (s[j] == ")")
        if depth == 0:
            break
    args = []
    for a in S._split_top(s[i + 1:j]):
        a = a.strip()
        if a:
            args.append((a.split()[0], S._value(a)))
    return callee, args, rt


def _size_exact(lay, ty):
    try:
        return int(lay.size_align(ty)[0]) or 1
    except Exception:
        return 8


def result_reads(module_ll, fn, sites):
    """{site: {root: [access], "loose": [root]}} for F's recorded callees (`sites`:
    capture.call_sites), from the walk above, or None where F cannot be read. A root is "ret"
    (the result) or "out:<arg>:<off>" (a block written through an argument at off; off "*" in
    "loose": every offset), an access [kind, hops, off, size, tag]."""
    import stubs
    ssa = S.ssa_form(module_ll)
    lay = M.Layout(M.parse_structs(ssa))
    params_ssa, lines, _types = S._function(ssa, fn)
    if lines is None:
        return None
    dloc = {k: (int(a), int(b)) for k, a, b in
            re.findall(r"^!(\d+) = !DILocation\(line: (\d+), column: (\d+)", ssa, re.M)}
    ctx = {"lay": lay, "fns": _module_functions(ssa), "sites": sites or {}, "dloc": dloc,
           "indirect": {(s.get("line"), s.get("col")): nm for nm, s in (sites or {}).items() if s.get("indirect")},
           "acc": {}, "loose": set(), "memo": {}, "stubs": stubs}
    _walk(fn, {}, ctx, 0, (), (params_ssa, M.defs_of(lines), lines))

    def key(root):
        return "ret" if root[0] == "ret" else "out:%d:%s" % (root[2], "*" if root[3] is None else root[3])
    out = {nm: {"loose": []} for nm in sites or {}}
    for root, accs in ctx["acc"].items():
        if root[1] in out:
            out[root[1]].setdefault(key(root), []).extend(
                [k, list(h), o, n, list(t) if t else None] for k, h, o, n, t in sorted(accs, key=repr))
    for root in sorted(ctx["loose"], key=repr):
        if root[1] in out:
            out[root[1]]["loose"].append(key(root))
    return out


def _walk(name, seeds, ctx, depth, stack, body=None):
    """Walk function `name` from `seeds` ({param: places}), F itself at depth 0 (its recorded
    calls' results are the roots); accesses and loose roots go into ctx. Returns the places its
    returns hand back."""
    lay, stubs = ctx["lay"], ctx["stubs"]
    if body is None:
        g = ctx["fns"](name)
        if g is None:
            return set()
        params, defs, _pt, lines = g
    else:
        params, defs, lines = body
    pset = set(params)
    known = {k for k in defs if isinstance(k, str)} | pset
    places = {p: set(v) for p, v in seeds.items()}
    ints, cells, outs, rets = {}, {}, {}, set()
    seen_roots = {r for v in seeds.values() for r, _h, _o in v}

    def acc(r, a):
        ctx["acc"].setdefault(r, set()).add(a)

    def loose(roots):
        ctx["loose"].update(roots)

    def base(v):
        try:
            b, o, dyn, _t = M.base_offset(defs, lay, v, pset)
            return b, (None if dyn else o)
        except Exception:
            return v, None

    def pl(v):
        if v not in known:
            return set()
        b, o = base(v)
        got = places.get(b)
        if not got:
            return set()
        if o == 0:
            return got
        return {(r, h, None if (o is None or off is None) else off + o) for r, h, off in got}

    def add(x, new):
        if not new:
            return
        cur = places.setdefault(x, set())
        cur |= new
        seen_roots.update(r for r, _h, _o in new)

    def widen(x):
        by = {}
        for r, h, o in places.get(x, ()):
            by.setdefault((r, h), set()).add(o)
        if any(len(os_) > RESULT_OFFSETS for os_ in by.values()):
            places[x] = {(r, h, o) for (r, h), os_ in by.items()
                         for o in ([None] if len(os_) > RESULT_OFFSETS else os_)}

    body_lines = []
    for ln in lines:
        dbg = re.search(r'!dbg !(\d+)', ln)
        t = re.sub(r',?\s*!(?:dbg|tbaa|range|nonnull|noundef|srcloc|heapallocsite) ![0-9]+', '', ln.strip())
        if t and not re.match(r'[\w.$"-]+:', t) and not t.startswith((";", "}")):
            body_lines.append((t, ctx["dloc"].get(dbg.group(1)) if dbg else None))

    for _round in range(RESULT_ROUNDS):
        size0 = (sum(map(len, places.values())), sum(map(len, ints.values())),
                 sum(map(len, cells.values())), sum(map(len, outs.values())), len(rets))
        for t, loc in body_lines:
            m = re.match(r'(%[\w.$-]+) = (.*)$', t)
            x, rhs = (m.group(1), m.group(2)) if m else (None, t)
            op = re.sub(r'^(?:tail |musttail |notail )', '', rhs).split(" ", 1)[0]
            if op == "load":
                parts = S._split_top(re.sub(r'^load (?:volatile )?', '', rhs))
                ty, ptr = parts[0].strip(), S._value(parts[1]) if len(parts) > 1 else ""
                new = set()
                for r, h, off in pl(ptr):
                    acc(r, ("read", h, off, _size_exact(lay, ty), None))
                    if _is_ptr(ty) and len(h) < RESULT_DEPTH:
                        new.add((r, h + (off,), 0))
                    elif not _is_ptr(ty) and ty.startswith(("%", "{", "[")):
                        loose({r})              # an aggregate: its pointer fields are not followed
                if _is_ptr(ty):
                    b, o = base(ptr)
                    new |= cells.get(b, set())
                    for site, k, wo in outs.get(b, ()):
                        if o is None or wo is None:
                            loose({("out", site, k, None)})
                        elif o - wo >= 0:
                            new.add((("out", site, k, o - wo), (), 0))
                add(x, new)
            elif op == "store":
                parts = S._split_top(re.sub(r'^store (?:volatile )?', '', rhs))
                if len(parts) < 2:
                    continue
                vty, val, ptr = parts[0].strip().split(" ")[0], S._value(parts[0]), S._value(parts[1])
                into = pl(ptr)
                for r, h, off in into:
                    acc(r, ("write", h, off, _size_exact(lay, vty), None))
                pv = pl(val)
                b, _o = base(ptr)
                held_in = cells.get(base(val)[0])
                if held_in:
                    loose({r for r, _h, _o2 in held_in})    # a local's address that holds one
                if pv:
                    if not into and b in defs and str(defs.get(b, "")).startswith("alloca"):
                        cells.setdefault(b, set()).update(pv)
                    else:
                        loose({r for r, _h, _o2 in pv})     # held where the walk does not look
                if ints.get(val):
                    loose(ints[val])
            elif op in ("call", "invoke"):
                cp = _call_parts(rhs)
                argp = [(ty, v, pl(v)) for ty, v in (cp[1] if cp else [])]
                held = {r for _t, _v, p in argp for r, _h, _o in p}
                if cp is None or cp[0] == "asm":
                    loose(held)
                    continue
                callee = cp[0]
                cname = callee[1:]
                bname = cname.split(".")[0]
                new = set()
                runs = (callee.startswith("%") or cname.startswith("llvm.mem")
                        or (not cname.startswith(("llvm.",) + _INERT)
                            and (stubs.engine_provided(cname) or cname in stubs._PURE
                                 or ctx["fns"](cname) is not None)))
                for _t, v, _p in argp:
                    held_in = cells.get(base(v)[0])
                    if runs and held_in:
                        loose({r for r, _h, _o2 in held_in})   # code that runs reads the local
                if callee.startswith("%"):
                    # through a function pointer: the dispatcher may run a module function
                    for _t, _v, p in argp:
                        for r, h, off in p:
                            acc(r, ("tree", h, None, 0, None))
                    site = ctx["indirect"].get(loc) if loc else None
                    if depth == 0 and site and x and _is_ptr(cp[2]):
                        new.add((("ret", site), (), 0))
                    add(x, new)
                    continue
                if cname.startswith(_INERT):
                    continue
                if cname.startswith(("llvm.memcpy", "llvm.memmove", "llvm.memset")):
                    for j, (_t, _v, p) in enumerate(argp):
                        for r, h, off in p:
                            acc(r, ("tree" if j == 1 else "whole", h, None, 0, None))
                    continue
                if cname.startswith("llvm."):
                    loose(held)
                    continue
                own = None if stubs.engine_provided(cname) else ctx["fns"](cname)
                recorded = depth == 0 and bname in ctx["sites"]
                if own is not None:
                    gparams = own[0]
                    seeds = {gparams[j]: frozenset(p) for j, (_t, _v, p) in enumerate(argp)
                             if p and j < len(gparams)}
                    if any(p for _t, _v, p in argp[len(gparams):]):
                        loose(held)
                    if seeds and (depth >= CALLEE_DEPTH or cname in stack or cname == name):
                        loose(held)
                    elif seeds:
                        key = (cname, frozenset(seeds.items()))
                        if key not in ctx["memo"]:
                            ctx["memo"][key] = set()
                            ctx["memo"][key] = _walk(cname, {k: set(v) for k, v in seeds.items()},
                                                     ctx, depth + 1, stack + (name,))
                        new |= ctx["memo"][key]
                if own is None and (stubs.engine_provided(cname) or cname in stubs._PURE):
                    # run in the harness itself: the allocator, an abort, a shim.h stand-in
                    for _t, _v, p in argp:
                        for r, h, off in p:
                            acc(r, ("exist", h, 0, 0, None) if bname == "free" else ("tree", h, None, 0, None))
                    if x and _SEARCH.search(bname):
                        new |= {(r, h, None) for r, h, _o in (argp[0][2] if argp else ())}
                elif own is None or recorded:
                    # replayed, or a stub: reads nothing, and a recorded write lands through it
                    for j, (_t, _v, p) in enumerate(argp):
                        for r, h, off in p:
                            acc(r, ("exist", h, off, 0, (bname, j)))
                if recorded:
                    if x and _is_ptr(cp[2]):
                        new.add((("ret", bname), (), 0))
                    for j, (ty, v, p) in enumerate(argp):
                        if not _is_ptr(ty):
                            continue
                        b, o = base(v)
                        if b in defs and str(defs.get(b, "")).startswith("alloca") and not p:
                            outs.setdefault(b, set()).add((bname, j, o))
                        else:
                            loose({("out", bname, j, None)})
                add(x, new)
                if x and cp[2] == "i64" and recorded:
                    ints.setdefault(x, set()).add(("ret", bname))     # an address held as an integer
            elif op == "phi":
                for v in re.findall(r'\[\s*([^,\]]+?)\s*,', rhs):
                    v = v.strip()
                    add(x, pl(v))
                    if ints.get(v):
                        ints.setdefault(x, set()).update(ints[v])
                widen(x)
            elif op == "select":
                parts = S._split_top(rhs[len("select "):])
                for a in parts[1:3]:
                    v = S._value(a)
                    add(x, pl(v))
                    if ints.get(v):
                        ints.setdefault(x, set()).update(ints[v])
            elif op == "icmp":
                parts = S._split_top(re.sub(r'^icmp \w+ ', '', rhs))
                vs = [S._value(a) for a in parts[:2]]
                if len(vs) == 2 and "null" not in vs:
                    for v in vs:
                        for r, h, off in pl(v):
                            acc(r, ("exist", h, off, 0, None))
            elif op == "ptrtoint":
                v = S._value(re.match(r'ptrtoint (.+?) to ', rhs).group(1)) if " to " in rhs else ""
                got = {r for r, _h, _o in pl(v)} | ints.get(v, set())
                if got:
                    ints.setdefault(x, set()).update(got)
            elif op == "inttoptr":
                v = S._value(re.match(r'inttoptr (.+?) to ', rhs).group(1)) if " to " in rhs else ""
                if ints.get(v):
                    loose(ints[v])
            elif op in _INT_OPS:
                got = set()
                for v in re.findall(r'%[\w.$-]+', rhs):
                    got |= ints.get(v, set())
                if got and x:
                    ints.setdefault(x, set()).update(got)
                    if op == "freeze":
                        add(x, pl(S._value(rhs[len("freeze "):])))
            elif op == "ret":
                v = S._value(rhs[4:]) if len(rhs) > 4 else ""
                rets |= pl(v)
            elif op not in _QUIET:
                for v in re.findall(r'%[\w.$-]+', rhs):
                    if v in known:
                        got = {r for r, _h, _o in pl(v)} | ints.get(v, set())
                        if got:
                            loose(got)
        if sum(map(len, places.values())) > RESULT_PLACES:
            loose(seen_roots)
            break
        if (sum(map(len, places.values())), sum(map(len, ints.values())),
                sum(map(len, cells.values())), sum(map(len, outs.values())), len(rets)) == size0:
            break
    else:
        loose(seen_roots)
    return rets
