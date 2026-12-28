"""patchdeps.py -- what a candidate's changed code reads and writes, per parameter and field.

Fields are told apart, so `ctx->size` is a different dependency from the buffer `ctx->text`
points at. The names outside the declared domain are what a harness must vary.
"""
from __future__ import annotations
import collections
import re

import slice as vp_slice
import regiondiff as _rd
import dinames

# At -O0 each parameter is spilled to an alloca in the entry block, so a later
# reference goes through the slot rather than the parameter.
_SPILL = re.compile(r"^\s*store [^,]+ (%[\w.$-]+), \S+\*+\s+(%[\w.$-]+)")
_LOAD = re.compile(r"^\s*%[\w.$-]+ = load (?:volatile )?[^,]+, \S+\*+\s+(%[\w.$-]+|@[\w.$-]+)")
_STORE = re.compile(r"^\s*store (?:volatile )?[^,]+ [^,]+, \S+\*+\s+(%[\w.$-]+|@[\w.$-]+)")
_CALL = re.compile(r"call [^@]*@([\w.$]+)\(")
_DBG = re.compile(r",?\s*!dbg ![0-9]+")
# what the engine and the sanitizer put there, which is not the patch's dependency
_OURS = ("__sanitizer_cov", "llvm.", "vp_", "vp__", "klee_")


def _origin(v, slot, params, defs, depth=0):
    """(parameter index, field path) a pointer walks from, or None where it is not
    reachable from a parameter: a local, or an index the walk cannot follow."""
    if v is None or depth > 8:
        return None
    if v in slot:
        return slot[v], []
    if v in params:
        return params.index(v), []
    d = defs.get(v)
    if not d:
        return None
    rhs = _DBG.sub("", d[0])
    m = re.match(r"getelementptr inbounds [^,]+, \S+\*+ (%[\w.$-]+)(.*)$", rhs)
    if m:
        o = _origin(m.group(1), slot, params, defs, depth + 1)
        # Constant indices of any width (clang indexes struct arrays with i64); a runtime subscript adds nothing.
        return (o[0], o[1] + re.findall(r"i\d+ (\d+)", m.group(2))) if o else None
    m = re.match(r"load \S+\*?, \S+\*+ (%[\w.$-]+|@[\w.$-]+)", rhs)
    if m:
        return _origin(m.group(1), slot, params, defs, depth + 1)
    m = re.match(r"bitcast \S+\*? (%[\w.$-]+) to", rhs)
    if m:
        return _origin(m.group(1), slot, params, defs, depth + 1)
    return None


def _name(ptr, slot, params, defs, sink_param):
    if ptr.startswith("@"):
        return f"global {ptr}"
    o = _origin(ptr, slot, params, defs)
    if o is None:
        return "local"
    i, path = o
    return f"param {i}" + "".join(f".{p}" for p in path)


def dependencies(vul_ll: str, cnd_ll: str, fn: str, sink_param: int, sink_field=(),
                 also_symbolic=()):
    """What the changed blocks of `fn` read and write, named per parameter and field.

    `sink_field` is the field path the declared domain already varies. `also_symbolic`
    names the other inputs the harness declared symbolic, as `param N.f.f`. Returns the
    counters and `needs`, the names outside the domain.
    """
    ssa_c = vp_slice.ssa_form(cnd_ll)
    changed = [b.raw for b in _rd.region(vp_slice.ssa_form(vul_ll), ssa_c, fn).R_p]
    params, lines, _ = vp_slice._function(ssa_c, fn)
    if lines is None:
        return None
    defs, _ = vp_slice._defs(lines)
    slot = {}
    for ln in lines:
        m = _SPILL.match(_DBG.sub("", ln))
        if m and m.group(1) in params:
            slot[m.group(2)] = params.index(m.group(1))

    reads, writes, calls = collections.Counter(), collections.Counter(), collections.Counter()
    for blk in changed:
        for ln in blk:
            body = _DBG.sub("", ln)
            for c in _CALL.findall(body):
                if not c.startswith(_OURS):
                    calls[c] += 1
            if any(k in body for k in _OURS):
                continue
            m = _SPILL.match(body)
            if m and m.group(1) in params:
                continue                 # the spill is the calling convention, not a dependency
            m = _LOAD.match(body)
            if m:
                reads[_name(m.group(1), slot, params, defs, sink_param)] += 1
            m = _STORE.match(body)
            if m:
                writes[_name(m.group(1), slot, params, defs, sink_param)] += 1

    covered = {"param %d%s" % (sink_param, "".join(f".{p}" for p in sink_field))}
    if not sink_field:
        covered.add(f"param {sink_param}")
    covered |= set(also_symbolic)
    needs = sorted({n for n in list(reads) + list(writes)
                    if n != "local" and n not in covered})
    # Structural names are the identity; source names are added where debug info settles them.
    pretty = dinames.render(cnd_ll, fn, needs)
    return {"blocks": len(changed), "params": len(params), "reads": reads,
            "writes": writes, "calls": calls, "needs": needs, "pretty": pretty}


def shown(d, n):
    """How one dependency is written in a report."""
    p = (d or {}).get("pretty") or {}
    return f"{p[n]} ({n})" if n in p else n


def summary(d):
    """One line, for a report."""
    if d is None:
        return "the changed code could not be read"
    if not d["needs"]:
        return f"{d['blocks']} changed block(s); nothing outside the declared domain"
    return (f"{d['blocks']} changed block(s); the change also depends on "
            + ", ".join(shown(d, n) for n in d["needs"])
            + ", which the domain holds concrete")
