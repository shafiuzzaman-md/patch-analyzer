"""pocreads.py -- where the loads of the PoC run read in the carved state, for placing a load the static walk
cannot place because its address has a dynamic index (materialize.access_leaves, extend.region_slice).

The recorder is census.py's: every load and store of the module gets a logging call (census.splice, through
contract._build_replay_sink's ll_hook), and the harness is the check copy, whose entry walker gives each carved
region's base. The harness is the carve's state-only draft (the carved state and arguments, no input placed), so
its native run is the PoC run from F's entry. A load site is keyed by its source location (file, line, column)
and width, which a load keeps in any build of the same source.

record(...) -> {(file, line, column, width): [(region, offset), ...]} in the order the PoC run made the loads:
those that read a carved region, up to the vulnerable access (the first access of the run that leaves the target
object, where `stop_at_fault`), else the whole run. Cached as pocreads_<digest>.json in `work`.
"""
from __future__ import annotations
import hashlib, json, os, re

_DILOC = re.compile(r"^(![0-9]+) = !DILocation\(line: (\d+), column: (\d+)", re.M)


def locations(ll):
    """{!dbg id: (file basename, line, column)} of a module."""
    import facts as F
    dbg = F.Dbg(ll)
    out = {}
    for did, line, col in _DILOC.findall(ll):
        f = (dbg.loc.get(did) or (None,))[0]
        out[did] = (os.path.basename(f) if f else None, int(line), int(col))
    return out


def key_of(locs, text, width):
    """The site key of an instruction line (its !dbg) and access width, or None."""
    m = re.search(r"!dbg (![0-9]+)", text or "")
    loc = locs.get(m.group(1)) if m else None
    return (loc[0], loc[1], loc[2], int(width)) if loc else None


def _signature(target):
    d = {}
    sf = getattr(target, "spec_file", "")
    if sf and os.path.exists(sf):
        try:
            d = json.load(open(sf))
        except ValueError:
            d = {}
    return {"ret": target.ret, "params": [[t, n] for t, n in target.params],
            "tags": (d.get("signature") or {}).get("tags") or [],
            "headers": list(getattr(target, "headers", None) or [])}


def _digest(carve, module_path):
    h = hashlib.sha256(json.dumps(carve.d, sort_keys=True, default=str).encode())
    for rid in sorted(carve.regions, key=str):
        h.update(carve.region_bytes(rid))
    if module_path and os.path.exists(module_path):
        h.update(open(module_path, "rb").read())
    return h.hexdigest()[:16]


def record(target, carve, n, work, module=None, stop_at_fault=True):
    """The PoC run's carved-state reads per load site (see the module doc). {} where the run cannot be made."""
    import materialize, census
    os.makedirs(work, exist_ok=True)
    src = module or target.path(target.vulnerable)
    cache = os.path.join(work, "pocreads_%s.json" % _digest(carve, src))
    if os.path.exists(cache):
        try:
            return {tuple(json.loads(k)): [tuple(x) for x in v] for k, v in json.load(open(cache)).items()}
        except (OSError, ValueError):
            pass
    plan = {"layout": "OWN", "n": int(n), "assume": None, "rz": materialize._vp_rz(), "callee_returns": {},
            "parts": [], "poc": [], "leaves": [], "determined_leaves": [], "unresolved_leaves": [],
            "decide_region": carve.target_region, "decide_off": 0, "decide_len": 0,
            "reason": "pocreads: the carved state, no input placed (the PoC run from F's entry)"}
    cpath = target.path("closure.h")
    closure = open(cpath, errors="replace").read() if os.path.exists(cpath) else ""
    blobs = os.path.abspath(os.path.join(work, "blobs"))
    text = materialize.emit_harness(carve, plan, closure, _signature(target), blob_dir=blobs)
    materialize.write_region_blobs(carve, blobs)
    m = census.measure(target, carve, text, int(n), bytes(int(n)), os.path.join(work, "census"), module=module)
    if not m["logs"] or m["logs"][0] is None:
        return {}
    ll = open(os.path.join(work, "census", "census_sites.ll"), errors="replace").read()
    locs = locations(ll)
    log, places = m["logs"][0], m["places"][0]
    tr = carve.target_region
    end = len(log)
    if stop_at_fault:
        tsize = int(carve.regions[tr]["size"]) if tr in carve.regions else None
        for j, (_site, _kind, addr, size, _v) in enumerate(log):
            obj, off, past = places.at(addr)
            # the first access that leaves the target object: one starting inside it may end past it
            if obj == tr and (past or (tsize is not None and off + int(size) > tsize)):
                end = j
                break
    out = {}
    for site, kind, addr, size, _v in log[:end]:
        if kind & 1:
            continue                                   # stores: what a load reads is the question
        obj, off, past = places.at(addr)
        if obj == "other" or past:
            continue
        _fn, did, _k = m["sites"].get(site) or (None, None, None)
        loc = locs.get(did) if did else None
        if not loc:
            continue
        out.setdefault((loc[0], loc[1], loc[2], int(size)), []).append((obj, int(off)))
    try:
        json.dump({json.dumps(list(k)): v for k, v in out.items()}, open(cache, "w"))
    except OSError:
        pass
    return out
