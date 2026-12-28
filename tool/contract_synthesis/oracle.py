"""oracle.py -- the checker and the domain, derived rather than declared.

The sanitizer report says which object the access went past, how large that object is,
what the access was and where. The backward slice (common/slice.py) says where the
function under test gets that object and what drives the index and the guards on the
way. Instantiating the checker at the reported access is then a function of the two,
computed once per target, in the report's own terms.

This is the engine's side of the division of labour. The agent writes the harness that
reaches the access, and nothing else: the symbolic pre-state, the stubs and the
closure. It does not declare the bound, and it does not choose the domain. The checker
and the domain are derived together, so the object the checker holds and the bytes the
domain counts over are never silently the same thing.

A fact that cannot be recovered is recorded as UNKNOWN with the reason, and no round is
run on it. An absent checker beats a checker on the wrong object.
"""
from __future__ import annotations
import re

READY, UNKNOWN = "READY", "UNKNOWN"

# The classes of the sanitizer's own vocabulary this models, and what each one checks.
SPATIAL = {"stack-buffer-overflow", "heap-buffer-overflow", "global-buffer-overflow",
           "stack-buffer-underflow", "heap-buffer-underflow", "global-buffer-underflow",
           "dynamic-stack-buffer-overflow", "container-overflow"}


def _unknown(reason, **rest):
    return dict(status=UNKNOWN, reason=reason, **rest)


def where_of(o):
    """Where the function gets the object, in the report's own words."""
    return {"param": lambda: f"argument {o.get('index')} ({o.get('name')})",
            "global": lambda: f"the global {o.get('name')}",
            "field": lambda: f"a field of {(o.get('of') or {}).get('name')}",
            "call": lambda: f"what {o.get('callee')} returns"}.get(o["kind"],
                                                                  lambda: o.get("name"))()


def sink(report, sl, measured=None):
    """The object the checker holds, as the engine can name it: where the function gets
    it, and its size. The size is the program's, from the report; the origin is the
    function's, from the slice."""
    obj = report.get("object") or {}
    kind = report.get("kind") or ""
    if not kind:
        # An unreadable error class is not assumed to be a spatial overflow.
        return _unknown("the report's error class could not be read, so the checker this "
                        "models cannot be said to apply")
    if kind not in SPATIAL:
        return _unknown(f"the report is {kind}, not a spatial overflow; this models bounds alone")
    if sl is None:
        return _unknown("the reported access was not found in the function's own code")
    origin_name = ((sl or {}).get("sink") or {}).get("origin", {}).get("name")
    # the extent of the object the access actually goes through, which the slice names
    seen = (measured or {}).get(origin_name)
    if not obj.get("size") and not seen:
        return _unknown("the report names no object the access went past, and none was "
                        "measured, so there is no end to check")
    origin = sl["sink"]["origin"]
    # the reported local, taken from the engine once local_rewrite.py has rewritten the module
    if (origin.get("kind") == "call" and origin.get("callee") in ("vp_sink_local", "vp_sink_local_push")
            and obj.get("kind") == "stack" and obj.get("name")):
        origin = {"kind": "local", "name": obj["name"]}
    # the reported global, taken from the engine once local_rewrite.rewrite_global has rewritten the module
    if (origin.get("kind") == "call" and origin.get("callee") == "vp_sink_global"
            and obj.get("kind") == "global" and obj.get("name")):
        origin = {"kind": "global", "name": obj["name"]}
    # A local of the reported frame reached through a param, global or callee is a different
    # access on that line (`blcount[bitlen[bits]]` taken at the `bitlen` load).
    if (obj.get("kind") == "stack" and obj.get("frame")
            and obj["frame"] == report.get("function") and origin["kind"] != "local"):
        return _unknown(f"the report names {obj.get('name')!r}, a local of {obj['frame']}, "
                        f"and the access the slice found goes through {where_of(origin)}, "
                        f"so the two do not describe the same object",
                        origin=origin, size=obj["size"])
    if origin["kind"] == "local":
        # a stack object of this very frame is the function's own local, and the report
        # names it; any other local is a value the slice could not follow back
        named = obj.get("kind") == "stack" and obj.get("name") and obj["name"] == origin.get("name")
        if not named:
            return _unknown(f"the access goes through {origin['name']}, which is neither a parameter, a "
                            f"global, a field nor a callee's result, and is not the "
                            f"{obj.get('kind')} object {obj.get('name')!r} the report names",
                            origin=origin, size=obj["size"])
    # A global origin named differently from the report's object is another object, so the
    # report's size is not this bound's. Globals only, since a parameter's name is the pointer's.
    if (origin["kind"] == "global" and obj.get("name") and origin.get("name")
            and obj["name"] != origin["name"]):
        return _unknown(f"the report sizes {obj['name']!r} and the access goes through "
                        f"{origin['name']!r}, which is a different object, so the "
                        f"{obj['size']}-byte size is not this bound's",
                        origin=origin, size=obj["size"])
    return {"status": READY, "origin": origin, "size": obj.get("size"), "object": obj,
            "measured": seen,
            "access": {"line": sl["access"]["line"], "kind": sl["access"]["kind"],
                       "write": sl["access"]["write"]}}


def checker(report, sl, sk=None, measured=None):
    """The assertion at the reported access: it stays inside [base, base + size).
    `measured` ends the bound where the report gives no size; the report decides where both exist."""
    sk = sk or sink(report, sl, measured)
    if sk["status"] != READY:
        return _unknown("no sink object: " + sk["reason"])
    o, s = sk["origin"], sk["size"]
    seen = sk.get("measured")
    from_measurement = not s and seen
    if from_measurement:
        s = seen
    where = where_of(o)
    return {"status": READY, "base": o, "size": s,
            "size_from": "the object measured while the PoC ran" if from_measurement
                         else "the report",
            "measured": seen,
            "agrees": None if not (seen and sk.get("size")) else seen == sk["size"],
            "predicate": f"0 <= off && off + {report.get('access', 'the access').split()[-1]} <= {s}",
            "statement": f"vp_bound_set(base, base + {s})",
            "reads": f"the bound is on {where}, {s} bytes, as the report has it",
            "class": report.get("kind", ""), "line": sk["access"]["line"]}


def origin_of(sl, ssa):
    """The parameter an SSA value is, as the slice named the function's parameters."""
    params = sl.get("params") or []
    names = sl.get("param_names") or []
    if ssa in params:
        k = params.index(ssa)
        return {"kind": "param", "index": k, "name": names[k] if k < len(names) else ssa, "ssa": ssa}
    return {"kind": "local", "ssa": ssa}


# The sizes of the scalar types an index is written in. The slice carries no C types,
# so they come from the target's own parameter list, already canonical.
_WIDTH = {"_Bool": 1, "char": 1, "signed char": 1, "unsigned char": 1,
          "short": 2, "short int": 2, "unsigned short": 2, "unsigned short int": 2,
          "int": 4, "unsigned": 4, "unsigned int": 4, "float": 4,
          "long": 8, "long int": 8, "unsigned long": 8, "unsigned long int": 8,
          "long long": 8, "long long int": 8, "unsigned long long": 8, "double": 8,
          "size_t": 8, "ssize_t": 8, "ptrdiff_t": 8, "intptr_t": 8, "uintptr_t": 8,
          "int8_t": 1, "uint8_t": 1, "int16_t": 2, "uint16_t": 2,
          "int32_t": 4, "uint32_t": 4, "int64_t": 8, "uint64_t": 8}

ASSUMED_WIDTH = 4

# Routines whose result is an offset into the object they are handed, fixed by the first
# terminator or match in it. An index taken from one of these is decided by where that
# byte sits, so a scan that must return zero needs one byte of the object and no more.
SCANS = {"strlen", "strnlen", "wcslen", "strchr", "strrchr", "strchrnul", "index", "rindex",
         "memchr", "memrchr", "strcspn", "strspn", "strpbrk", "strstr", "strcasestr"}


def _scan_on_index(sl):
    """The scan the index came through, if it came through one."""
    for c in sl["input"]["calls"] or []:
        bare = re.sub(r"^(?:shim_|__)+", "", c)
        bare = re.sub(r"(?:_chk|_sse\d*|_avx\d*)$", "", bare)
        if bare in SCANS:
            return bare
    return None


def _type_of(types, i):
    """Parameter i's type as the target recorded it, without its qualifiers."""
    t = types[i] if isinstance(i, int) and i < len(types) else ""
    return " ".join(re.sub(r"\b(const|volatile|restrict|__restrict)\b", " ", t or "").split())


def _is_pointer(types, i):
    return "*" in _type_of(types, i)


def _width_of(d, types=()):
    """How many bytes an argument the index depends on contributes to the domain, read
    from its type. None where the type is not one this can size, which the caller records
    rather than hides."""
    if not d or d.get("kind") != "param":
        return None
    return _WIDTH.get(_type_of(types, d.get("index")))


def _index_from_object(sl, origin):
    """Whether the index, or a guard on it, was computed from a value read out of the object
    the report names. Only then does that object's content decide where the access lands, so
    only then are its bytes the domain. The slice records this as a load through the same
    argument on the index's own dependence path; a read of the object elsewhere in the
    function does not count, and neither does the reported access itself."""
    i = (origin or {}).get("index")
    return any(o.get("index") == i for o in (sl["input"]["loads_through"] or []))


def _base_param(o):
    """The parameter an origin is reached through, a field's included; None for a local,
    a global or a callee's result."""
    while (o or {}).get("kind") == "field":
        o = o.get("of")
    return o.get("index") if (o or {}).get("kind") == "param" else None


def _same_origin(a, b):
    if (a or {}).get("kind") != (b or {}).get("kind"):
        return False
    if a["kind"] == "field":
        return _same_origin(a.get("of"), b.get("of"))
    if a["kind"] == "param":
        return a.get("index") == b.get("index")
    return a.get("name") == b.get("name")


def _object_drives(sl, origin, drivers, types):
    """Whether the object's own bytes decide where the access reads, rather than an
    argument's value. A pointer argument decides nothing by its value; the memory it
    addresses does, and that memory is the object only where the pointer is the one the
    object is reached through. `strlen(s)` and then `s[n - 1]` is the shape."""
    through = {d.get("index") for d in (sl["input"]["loads_through"] or []) if d}
    base = _base_param(origin)
    for d in drivers:
        if d.get("kind") != "param":
            continue
        i = d.get("index")
        if _is_pointer(types, i) and i == base:
            return True
        if i is not None and i == origin.get("index") and i in through:
            return True
    return False


def input_is_object(sl, obj=None, function=None):
    """Whether the bytes the function reads as its input are the reported object's, as
    the slice has it; None where it cannot say. They are only where the index or a guard
    is read through the object itself and no other parameter drives the index. A local of
    the function, or what a callee made inside the call, is not the input."""
    if sl is None:
        return None
    origin, loads = sl["sink"]["origin"], sl["input"]["loads_through"] or []
    if (obj or {}).get("kind") == "stack" and obj.get("frame") and obj["frame"] == function:
        return False
    if origin.get("kind") == "call":
        return False
    if origin.get("kind") == "local":
        # the access was not followed back to the object; a parameter read through may be it
        return None if any(_base_param(o) is not None for o in loads) else False
    base = _base_param(origin)
    drivers = [origin_of(sl, v) for v in sl["sink"]["index_params"]]
    if any(d.get("kind") == "param" and d.get("index") != base for d in drivers):
        return False
    return any(_same_origin(o, origin) for o in loads)


def _reaches(sl, size):
    """What the index of the reported access depends on, as the domain must drive it."""
    idx = sl["sink"]
    if idx["index_loop"]:
        return "loop", "the index is a loop variable, so the domain must drive the loop's trip count"
    if idx["index_params"]:
        return "param", "the index is derived from an argument"
    if size in idx["index_constants"]:
        return "constant", f"the index reaches {size} as a constant of the code"
    return "other", "the index is derived from values inside the function"


def domain(report, sl, sk=None, types=()):
    """How many bytes the domain holds and the rule it rests on, from the sink object and
    what drives the index; UNKNOWN where no rule applies."""
    sk = sk or sink(report, sl)
    if sk["status"] != READY:
        return _unknown("no sink object: " + sk["reason"])
    size, origin = sk["size"], sk["origin"]
    how, why = _reaches(sl, size)
    drivers = [origin_of(sl, v) for v in sl["sink"]["index_params"]]
    if how == "param" and _object_drives(sl, origin, drivers, types):
        how = "other"
        why = "the index is derived from the bytes the object holds, not from an argument's value"
    # A read through an object the report names is where the object itself can be the
    # input, but which bytes depends on what moves the index, so the two rules below are
    # kept apart.
    reads_it = (not sk["access"]["write"] and origin["kind"] == "param"
                and how in ("loop", "other"))
    if reads_it:
        # The domain is what the vulnerability needs, not the object's size. The report
        # says which side of the object the access landed on: one before it has to be
        # driven below the start, one past it has to be driven to the end. Where a scan
        # fixes the index, driving it below the start means making the scan return zero,
        # and one byte does that.
        at = (sk["object"] or {}).get("at") or {}
        scan = _scan_on_index(sl)
        if at.get("side") == "left" and scan and not sl["sink"]["index_loop"]:
            return {"status": READY, "n": 1,
                    "rule": "the bytes that put the reported access outside the object",
                    "reason": f"the report puts the access {at.get('bytes')} byte(s) before a {size}-byte "
                              f"object and the index is {scan}'s result; the scan returns zero as soon as "
                              f"the first byte terminates, so one byte is the whole of what the crash needs",
                    "sink_is_input": True, "index": how, "object_bytes": size}
        # The object's bytes are the domain only where they decide the index, not where an
        # argument fixes the trip count.
        if _index_from_object(sl, origin):
            return {"status": READY, "n": size, "rule": "the object read past is the input",
                    "reason": f"the access is a read through {origin.get('name')}, the object the report "
                              f"sizes at {size}, and {why}; the bytes it reads past its end are the "
                              f"domain's own",
                    "sink_is_input": True, "index": how, "object_bytes": size}
    # A length argument drives the index and nothing read out of the object does: that
    # argument is what varies, and its width is the domain.
    if sl["length"] and how in ("loop", "other", "param"):
        lens = sl["length"]
        named = ", ".join(d.get("name") or "?" for d in lens)
        widths = [_width_of(d, types) for d in lens]
        width = sum(w or ASSUMED_WIDTH for w in widths)
        return {"status": READY, "n": width,
                "rule": "the length argument that drives the index is the input",
                "reason": f"the access is a read through {origin.get('name')}, an object the report "
                          f"sizes at {size}, and {why}; nothing is read out of that object, so its "
                          f"bytes decide nothing and the domain is the {width} byte(s) of {named}",
                "sink_is_input": False, "index": how, "driven_by": lens[:2],
                "width_read": all(w for w in widths), "object_bytes": size}
    if how == "param" and drivers and any(_is_pointer(types, d.get("index")) for d in drivers):
        named = ", ".join(d.get("name") or d.get("ssa") or "?" for d in drivers if d)
        return _unknown(f"the index is read through {named}, memory apart from the {size}-byte object, "
                        f"and the slice does not say how many of its bytes the crash needs",
                        index=how, driven_by=drivers[:2], sink_is_input=False)
    if how == "param" and drivers:
        named = ", ".join(d.get("name") or d.get("ssa") or "?" for d in drivers if d)
        widths = [_width_of(d, types) for d in drivers]
        read = all(w for w in widths)
        width = sum(w or ASSUMED_WIDTH for w in widths)
        return {"status": READY, "n": width, "rule": "the argument that drives the index is the input",
                "reason": f"the access is a read through {origin.get('name')}, an object the report "
                          f"sizes at {size}, but {why} ({named}); the object's own bytes do not decide "
                          f"where it reads, so the domain is the {width} byte(s) of that argument",
                "sink_is_input": False, "index": how, "driven_by": drivers[:2],
                # whether the number was read from the arguments' types or assumed for one
                # whose type the target did not record
                "width_read": read}
    driver = [x for x in sl["length"]]
    inputs = sl["input"]["calls"]
    if how in ("loop", "param") and (driver or inputs):
        by = (f"the length argument {driver[0].get('name')}" if driver else
              f"what {inputs[0]} returns")
        return {"status": READY, "n": size, "rule": "the input drives the index to the object's end",
                "reason": f"the access is a {'write' if sk['access']['write'] else 'read'} into an object "
                          f"of {size} bytes, and {why}, driven by {by}; the domain is the {size} bytes "
                          f"that take it there",
                "sink_is_input": False, "index": how, "driven_by": driver[:1] or inputs[:1]}
    return _unknown(f"the object is {size} bytes and {why}, but nothing the slice found drives the index "
                    f"to its end, so the domain cannot be derived from the program",
                    n=size, index=how)


def environment(report, sl, types=(), measured=None):
    """The checker and the domain together, which is the whole of what the engine fixes
    before the agent is asked for a harness. READY only when both are. `types` are the
    function's parameter types, which the slice does not carry and the domain needs."""
    sk = sink(report, sl, measured)
    ck = checker(report, sl, sk, measured)
    dm = domain(report, sl, sk, types)
    is_object = input_is_object(sl, report.get("object"), report.get("function"))
    if dm["status"] != READY and dm.get("sink_is_input") is None and is_object is not None:
        dm["sink_is_input"] = is_object
    status = READY if ck["status"] == READY and dm["status"] == READY else UNKNOWN
    seen, why = set(), []
    for x in (ck, dm):
        if x["status"] != READY and x["reason"] not in seen:
            seen.add(x["reason"]); why.append(x["reason"])
    reason = "" if status == READY else "; ".join(why)
    return {"status": status, "reason": reason, "sink": sk, "checker": ck, "domain": dm,
            # Kept in the agent's terms, not the engine's: this is what the slice found
            # about the access, and the harness has to reach it.
            "access": None if sl is None else {
                "kind": sl["access"]["kind"], "line": sl["access"]["line"],
                "write": sl["access"]["write"],
                "through": sl["sink"]["origin"],
                "index_drivers": [origin_of(sl, v) for v in sl["sink"]["index_params"]],
                "index_is_loop": sl["sink"]["index_loop"],
                "index_constants": sl["sink"]["index_constants"][:8],
                "reads_through": sl["input"]["loads_through"][:4],
                "callees": sl["input"]["calls"][:6],
                "length_args": sl["length"][:3],
                "guards": [{"pred": g.get("pred"), "params": g.get("params"),
                            "constants": (g.get("constants") or [])[:4],
                            "excludes": g.get("taken")} for g in sl["guards"][:8]],
            },
            "slice": None if sl is None else {"guards": len(sl["guards"]),
                                              "calls": sl["input"]["calls"],
                                              "index_loop": sl["sink"]["index_loop"]}}


def summary(env):
    """One line a report can print."""
    if env["status"] != READY:
        return f"environment UNKNOWN: {env['reason']}"
    ck, dm = env["checker"], env["domain"]
    return (f"checker: {ck['reads']}, at line {ck['line']}; "
            f"domain: {dm['n']} bytes, {dm['rule']}")
