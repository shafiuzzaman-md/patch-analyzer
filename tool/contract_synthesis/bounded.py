"""bounded.py -- the bounded environment model's sizes: one scalar t per contract.

A size the PoC run computed (a carved value) that is too large for the solver is declared in the
harness and used wherever the harness writes or replays that size:

    #define VP_BOUND_REAL 16                    the t at which every bounded size has its PoC value
    size_t wpl = vp_bounded("wpl", 16, 1);      value(t) = real - per_t * (VP_BOUND_REAL - t)
    /* vp_bound_t: 4 */                         the t the agent explores at (the plan's check value)

The name "target" is the target object's size, which the engine allocates (VP_S at t). A build is
at a bound t while VP_BOUND_T is set (at() sets it for one build); otherwise every size is real.
"""
from __future__ import annotations
import contextlib
import os
import re

ENV = "VP_BOUND_T"
TARGET = "target"
# The largest target the plan explores at: at or below it the engine splits a symbolic offset
# over the object's offsets (VP_SPLIT_PTR), so no array goes to the solver.
BOUND_BYTES = int(os.environ.get("VP_BOUND_BYTES") or 4096)
FIT_POINTS = int(os.environ.get("VP_FIT_POINTS") or 3)
# The recommendation, from the census of each draft's PoC run: object bytes times the accesses whose
# offset moves with the input, above SYM_LIMIT; the census stops comparing at the first divergence, so
# these counts are lower bounds and bytes times all accesses above COST_LIMIT also recommends.
SIZE_LIMIT = 4096
SYM_LIMIT = 5 * 10 ** 5
COST_LIMIT = 10 ** 7

_COMMENTS = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
_REAL = re.compile(r"^[ \t]*#[ \t]*define[ \t]+VP_BOUND_REAL\b[ \t]*([^\n]*)$", re.M)
_CALL = re.compile(r"\bvp_bounded\s*\(")
_EXPLORE = re.compile(r"/\*\s*vp_bound_t:\s*(\d+)\s*\*/")
_INT = re.compile(r"^(0[xX][0-9a-fA-F]+|\d+)[uUlL]*$")
_STR = re.compile(r'^"([A-Za-z_][\w.\-]*)"$')


class Declaration(ValueError):
    """A bounded size the harness declares wrongly (check B0). Its text goes back to the agent."""


class Infeasible(ValueError):
    """No plan of t values fits between the lowest admissible t and the largest the solver takes."""


def _blank(m):
    """A comment replaced by blanks that keep its newlines, so line numbers stay true."""
    return re.sub(r"[^\n]", " ", m.group(0))


def _int(tok):
    m = _INT.match(tok.strip())
    if not m:
        return None
    v = m.group(1)
    return int(v, 16) if v[:2].lower() == "0x" else int(v)


def _args(text, start):
    """The argument list of the call whose '(' ends at `start`, split at top-level commas, and the
    index after its ')'."""
    depth, i, cur, out = 1, start, [], []
    while i < len(text) and depth:
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                break
        if c == "," and depth == 1:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return [a.strip() for a in out], i + 1


def parse(text):
    """The bounded sizes a harness declares: {"t_real", "sizes": {name: {"real", "per_t", "line"}},
    "explore_t"}, or None where it declares none. Raises Declaration for a malformed one."""
    if text is None:
        return None
    explore = _EXPLORE.findall(text)
    code = _COMMENTS.sub(_blank, text)
    calls = [m for m in _CALL.finditer(code)]
    if not calls:
        return None
    sizes, problems = {}, []
    for m in calls:
        args, _ = _args(code, m.end())
        line = code.count("\n", 0, m.start()) + 1
        if len(args) != 3:
            problems.append(f"line {line}: vp_bounded takes (name, real, per_t), not {len(args)} argument(s)")
            continue
        name = _STR.match(args[0])
        real, per_t = _int(args[1]), _int(args[2])
        if not name or real is None or per_t is None:
            problems.append(f"line {line}: vp_bounded({', '.join(args)}): the name must be a string "
                            f"literal and real and per_t integer literals")
            continue
        name = name.group(1)
        if real < 1 or per_t < 1:
            problems.append(f"line {line}: vp_bounded(\"{name}\", {real}, {per_t}): real and per_t "
                            f"must be at least 1")
            continue
        was = sizes.get(name)
        if was and (was["real"], was["per_t"]) != (real, per_t):
            problems.append(f"line {line}: \"{name}\" is declared as ({real}, {per_t}) here and as "
                            f"({was['real']}, {was['per_t']}) at line {was['line']}")
            continue
        sizes.setdefault(name, {"real": real, "per_t": per_t, "line": line})
    reals = _REAL.findall(code)
    t_real = _int(reals[0]) if len(reals) == 1 else None
    if len(reals) != 1 or t_real is None or t_real < 1:
        problems.append("the harness must define VP_BOUND_REAL once, as a positive integer literal: "
                        "the t at which every bounded size has its PoC value")
    if len(set(explore)) > 1:
        problems.append(f"vp_bound_t is declared {len(set(explore))} times with different values")
    if problems:
        raise Declaration("; ".join(problems))
    return {"t_real": t_real, "sizes": sizes, "explore_t": int(explore[0]) if explore else None}


_CACHE = {}


def parse_file(path):
    """parse() of the harness at `path`, cached on its modification time; None for no file."""
    if not path or not os.path.exists(path):
        return None
    key = (os.path.abspath(path), os.path.getmtime(path))
    if key not in _CACHE:
        with open(path, errors="replace") as fh:
            _CACHE[key] = parse(fh.read())
    return _CACHE[key]


def value(parsed, name, t):
    """The size `name` at bound t."""
    s = parsed["sizes"][name]
    return s["real"] - s["per_t"] * (parsed["t_real"] - t)


def current_t():
    """The bound in force for this process's builds, or None (the real size)."""
    v = (os.environ.get(ENV) or "").strip()
    return int(v) if v else None


@contextlib.contextmanager
def at(t):
    """Builds inside run at bound t; at(None) builds at the real size."""
    was = os.environ.get(ENV)
    if t is None:
        os.environ.pop(ENV, None)
    else:
        os.environ[ENV] = str(int(t))
    try:
        yield
    finally:
        if was is None:
            os.environ.pop(ENV, None)
        else:
            os.environ[ENV] = was


def suffix():
    """The path suffix of a run at the bound in force: `_t<t>`, nothing at the real size
    (vp_layout.bound_suffix)."""
    t = current_t()
    return "" if t is None else f"_t{t}"


def active(harness_c):
    """(parsed, t) when a bound is in force and the harness declares bounded sizes, else None."""
    t = current_t()
    if t is None:
        return None
    parsed = parse_file(harness_c)
    return (parsed, t) if parsed else None


def sink_bytes(target, N, harness_c=None):
    """The target object's size for this build: its bounded size at the t in force where the harness
    declares "target", else the size the engine reads for it (targetspec.sink_bytes)."""
    real = target.sink_bytes(N)
    act = active(harness_c)
    if act and TARGET in act[0]["sizes"]:
        return value(act[0], TARGET, act[1])
    return real


def defines(harness_c):
    """The defines a build at the t in force adds: VP_BOUND_T, only for a harness that bounds."""
    act = active(harness_c)
    return [f"VP_BOUND_T={act[1]}"] if act else []


def declarations(parsed, target=None, N=None, input_prefix=False):
    """Check B0 beyond parse(): "target" has the engine's real size. Returns failure sentences."""
    out = []
    if parsed and target is not None and TARGET in parsed["sizes"]:
        real = target.sink_bytes(N)
        if parsed["sizes"][TARGET]["real"] != real:
            out.append(f"vp_bounded(\"target\", {parsed['sizes'][TARGET]['real']}, ...) declares a real size "
                       f"other than the target object's {real} bytes")
    return out


def lowest_t(parsed, n_min=0):
    """The lowest t at which every bounded size is at least 1 byte (the map does not wrap), and the
    target at least `n_min` (an input that is the object's prefix)."""
    lo = 1
    for name, s in parsed["sizes"].items():
        need = max(1, n_min if name == TARGET else 1)
        # real - per_t * (t_real - t) >= need
        k = s["real"] - need
        lo = max(lo, parsed["t_real"] - k // s["per_t"])
    return lo


def plan(parsed, t_lo=1, bound_bytes=None, k=None, n_min=0):
    """The t values: K fit points below the check value, spaced by the largest power of two that
    fits above t_lo, every one congruent to t_real modulo that spacing. Raises Infeasible."""
    bound_bytes = BOUND_BYTES if bound_bytes is None else bound_bytes
    k = FIT_POINTS if k is None else k
    t_real = parsed["t_real"]
    t_lo = max(t_lo, lowest_t(parsed, n_min))
    if parsed.get("explore_t") is not None:
        t_hi, why = parsed["explore_t"], "vp_bound_t"
        if t_hi >= t_real:
            raise Infeasible(f"vp_bound_t {t_hi} is not below VP_BOUND_REAL {t_real}")
    elif TARGET in parsed["sizes"]:
        s = parsed["sizes"][TARGET]
        # real - per_t * (t_real - t) <= bound_bytes
        need = s["real"] - bound_bytes
        t_hi = t_real - (-(-need // s["per_t"])) if need > 0 else t_real - 1
        why = f"the largest t with a target of at most {bound_bytes} bytes"
    else:
        raise Infeasible("declare /* vp_bound_t: <t> */: no target size to plan the bound from")
    if t_hi - k < t_lo:
        raise Infeasible(f"between the lowest admissible t={t_lo} and t={t_hi} ({why}) there are fewer "
                         f"than {k + 1} values of t")
    d = 1
    while (t_hi - t_lo) // k >= 2 * d:
        d *= 2
    while d >= 1:
        t_c = t_hi - ((t_hi - t_real) % d)
        if t_c - k * d >= t_lo:
            break
        d //= 2
    fit = [t_c - i * d for i in range(k, 0, -1)]
    return {"fit": fit, "check": t_c, "delta": d, "t_lo": t_lo, "t_real": t_real, "t_hi": t_hi,
            "why": why, "values": {n: {t: value(parsed, n, t) for t in fit + [t_c]}
                                   for n in parsed["sizes"]}}


def recommend(obj, facts):
    """Whether to bound one object of I1's objects list (the census fields), and why: the target or a
    heap object (its size is computed at runtime), more than SIZE_LIMIT bytes, and bytes times its
    input-dependent accesses plus writes on the PoC run above SYM_LIMIT, or bytes times all its accesses
    plus writes above COST_LIMIT (the census's input-dependent counts are lower bounds). Returns
    (bool, sentence)."""
    carve = (facts or {}).get("carve") or {}
    rid = obj.get("region")
    reg = next((r for r in carve.get("regions") or []
                if isinstance(r, dict) and r.get("id", r.get("region")) == rid), {})
    target = bool(obj.get("target")) or obj.get("role") == "target" or (
        rid is not None and rid == carve.get("target_region"))
    kind = obj.get("alloc_kind") or reg.get("alloc_kind")
    size = int(obj.get("size") or reg.get("size") or 0)
    if not (target or kind == "heap"):
        return False, (f"region {rid} is a {kind or 'unknown'} object: its size is not computed at "
                       f"runtime, so it is not bounded")
    if size <= SIZE_LIMIT:
        return False, f"{size} bytes: the solver takes it at its real size"
    acc = obj.get("accesses_on_poc")
    sym = obj.get("symbolic_offset_accesses_on_poc")
    writes = int(obj.get("writes_on_poc") or 0)
    c_sym = size * (int(sym or 0) + writes) if sym is not None else None
    c_all = size * (int(acc or 0) + writes) if acc is not None else None
    said = (f"{size}-byte object, {acc if acc is not None else '?'} access(es) on the PoC run, "
            f"{sym if sym is not None else '?'} at an input-dependent offset, {writes} input-dependent "
            f"write(s): about {c_sym if c_sym is not None else 0:.1e} input-dependent and "
            f"{c_all if c_all is not None else 0:.1e} total byte-accesses")
    if (c_sym or 0) > SYM_LIMIT or (c_all or 0) > COST_LIMIT:
        return True, (f"{said}, above {SYM_LIMIT:.0e} or {COST_LIMIT:.0e}; KLEE sends the whole object to the "
                      f"solver on each symbolic-offset access. Bound it to {BOUND_BYTES} bytes or less")
    return False, f"{said}, at most {SYM_LIMIT:.0e} and {COST_LIMIT:.0e}; the solver takes it at its real size"
