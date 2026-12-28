"""calleefx.py -- evidence about a callee, for the agent's stub plan and its check.

static_effects  from the callee's definition in the program's tree: the values its returns can take (integer
                constants, and 0/1 for a comparison or logical value; a return the source cannot place is listed
                as open), and the locations it writes through its parameters and globals, or passes on to calls.
callee_effects  static_effects, and the forward influence of its calls in F (stubinfluence).
recorded        the calls to it that a run recorded: the PoC run's capture, and each candidate's own capture
                where one exists, with return values and the bytes written through arguments.
run_native      the callee's own code, run natively in the program's build from the state a harness restores:
                the harness calls it as F would and hands results to vp_obs_ret / vp_obs_bytes. Observations
                are kept per task (callee_obs.json) so the plan check can cite them.
supports        whether a stated set or range of values is borne out by evidence from a named source.
"""
from __future__ import annotations
import json
import os
import re

OBS_FILE = "callee_obs.json"
OBS_C = r'''
#include <stdio.h>
#include <stdlib.h>
static void vp_obs_line(const char *s) {
  const char *p = getenv("VP_OBS_FILE");
  FILE *f = p ? fopen(p, "a") : NULL;
  if (f) { fputs(s, f); fputc('\n', f); fclose(f); }
}
void vp_obs_ret(long long r) { char b[64]; snprintf(b, sizeof b, "ret %lld", r); vp_obs_line(b); }
void vp_obs_bytes(const char *name, const void *p, unsigned long n) {
  char b[2200]; int k = snprintf(b, sizeof b, "bytes %s ", name ? name : "?");
  const unsigned char *q = (const unsigned char *)p;
  for (unsigned long i = 0; p && i < n && k < (int)sizeof b - 3; i++) k += snprintf(b + k, sizeof b - k, "%02x", q[i]);
  vp_obs_line(b);
}
'''


def _hc():
    import harness_check as hc
    return hc


def _definition(target, nm):
    """(path, definition text) of nm in the program's tree, or None."""
    try:
        import boundary
        files = boundary._project_files(target)
        own = os.path.basename(getattr(target, "source_file", "") or "")
        hit = boundary._find(files, nm, own) or boundary._find_expanded(files, nm, own, target)
    except Exception:
        return None
    if not hit:
        return None
    return hit[0], hit[1][hit[2][0]:hit[2][1]]


def _value_of(expr):
    """The value set of one return expression: {int}, {0, 1} for a comparison or logical value, or None."""
    e = expr.strip()
    while e.startswith("(") and e.endswith(")") and e.count("(") == e.count(")"):
        e = e[1:-1].strip()
    e = re.sub(r"^\(\s*[\w\s\*]+\)\s*", "", e).strip()
    if e in ("NULL", "false"):
        return {0}
    if e == "true":
        return {1}
    m = re.fullmatch(r"(-?\s*(?:0x[0-9a-fA-F]+|\d+))[uUlL]*", e)
    if m:
        return {int(m.group(1).replace(" ", ""), 0)}
    m = re.fullmatch(r"'(\\?.)'", e)
    if m:
        return {ord(m.group(1)[-1])}
    if re.search(r"(==|!=|<=|>=|<|>|&&|\|\||^\s*!)", e) and not re.search(r"[-+*/%]|\?", e):
        return {0, 1}
    return None


def static_effects(target, nm):
    d = _definition(target, nm)
    if d is None:
        return {"callee": nm, "defined_in": None,
                "note": "no definition of this callee in the program's tree"}
    hc = _hc()
    path, text = d
    body = hc._strip_comments(text)
    head = body[:body.index("{")] if "{" in body else body
    params = [q for q in re.findall(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*(?=[,)])", head.split("(", 1)[-1]) if q != "void"]
    inner = body[body.index("{") + 1:] if "{" in body else body
    values, open_ = set(), []
    void = re.match(r"\s*(static\s+)?(inline\s+)?void\s+\w", body) is not None
    for r in re.findall(r"\breturn\b\s*([^;]*);", inner):
        if not r.strip():
            continue
        v = _value_of(r)
        if v is None:
            open_.append(hc._norm(r)[:80])
        else:
            values |= v
    locals_ = set(re.findall(r"\b(?:int|long|short|char|unsigned|signed|size_t|bool|float|double|void|struct\s+\w+|"
                             r"[A-Za-z_]\w*_t)\s*\**\s*([A-Za-z_]\w*)\s*(?:=|;|\[)", inner))
    writes = {}
    for q in params:
        e = re.escape(q)
        direct = bool(re.search(r"(?:\*\s*%s|\b%s\s*(?:->\s*\w+|\[[^\]]*\]))[^;=]*=(?!=)" % (e, e), inner)) or \
            bool(re.search(r"\b(?:memcpy|memmove|memset|strcpy|strncpy|sprintf|snprintf)\s*\(\s*\(?[^,]*\b%s\b" % e, inner))
        passed = sorted({m.group(1) for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(([^;]*)\)", inner)
                         if re.search(r"\b%s\b" % e, m.group(2)) and m.group(1) not in ("if", "while", "switch",
                                                                                          "return", "sizeof", "for")})
        if direct or passed:
            writes[q] = {"direct": direct, "passed_to": passed[:12]}
    globals_ = sorted({m.group(1) for m in re.finditer(r"(?<![\w.>])([A-Za-z_]\w*)\s*(?:\.\s*\w+|\[[^\]]*\])?\s*=(?!=)",
                                                       inner)
                       if m.group(1) not in params and m.group(1) not in locals_
                       and not m.group(1).isupper()})
    rng = [min(values), max(values)] if values and not open_ else None
    return {"callee": nm, "defined_in": path, "void": void, "params": params,
            "returns": {"values": sorted(values), "open": open_[:8], "range": rng,
                        "complete": bool(values) and not open_},
            "writes": writes, "globals_written": globals_[:12]}


def callee_effects(target, carve, work, nm):
    out = static_effects(target, nm)
    try:
        inf = _hc().influence_for(target, carve, work)(nm)
    except Exception as e:
        inf = {"class": "unknown", "evidence": [f"the influence could not be computed: {str(e)[:120]}"]}
    out["influence"] = inf
    return out


def _records(carve_d, nm):
    recs = ((carve_d.get("calls") or {}).get("records") or {}).get(nm) or []
    return [{"seq": r.get("seq"), "line": r.get("line"), "ret": r.get("ret"),
             # the arguments the result was recorded with (IR index: little-endian hex), and a heap result's size
             **({"args": r["args"]} if r.get("args") else {}),
             **({"block_size": (r.get("block") or {}).get("size")} if r.get("block") else {}),
             "writes": [{"arg": w.get("arg"), "off": w.get("off"), "hex": (w.get("hex") or "")[:64]}
                        for w in r.get("writes") or []]} for r in recs]


def recorded(target, carve, nm=None):
    """{"poc": [...], "candidates": {name: [...]}}: recorded calls to nm (all callees when nm is None)."""
    def pick(d):
        if nm is not None:
            return _records(d, nm)
        recs = ((d.get("calls") or {}).get("records") or {})
        return {k: _records(d, k) for k in sorted(recs)}
    out = {"poc": pick(carve.d if carve is not None else {}), "candidates": {}}
    base = getattr(target, "directory", None)
    if base and os.path.isdir(base):
        for root, _dirs, files in os.walk(base):
            for f in files:
                if f.endswith(".json") and f.startswith("carve") and os.path.join(root, f) != os.path.join(base, "carve.json"):
                    try:
                        with open(os.path.join(root, f)) as fh:
                            d = json.load(fh)
                    except (OSError, ValueError):
                        continue
                    label = os.path.relpath(os.path.join(root, f), base)
                    got = pick(d)
                    if got:
                        out["candidates"][label] = got
    return out


def recorded_values(target, carve, nm):
    vals = set()
    rec = recorded(target, carve, nm)
    for r in rec["poc"] + [x for v in rec["candidates"].values() for x in v]:
        if isinstance(r.get("ret"), int):
            vals.add(r["ret"])
    return vals


def obs_path(target):
    return target.path(OBS_FILE)


def observed_values(target, nm):
    try:
        with open(obs_path(target)) as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return set()
    return {int(v) for v in d.get(nm, {}).get("ret", [])}


def _keep_obs(target, nm, rets, writes):
    p = obs_path(target)
    try:
        with open(p) as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        d = {}
    e = d.setdefault(nm, {"ret": [], "writes": []})
    e["ret"] = sorted(set(e["ret"]) | set(rets))
    e["writes"] = (e["writes"] + writes)[-40:]
    with open(p + ".new", "w") as fh:
        json.dump(d, fh, indent=1)
    os.replace(p + ".new", p)


def run_native(target, carve, work, nm, harness, inputs, n, closure=None):
    """Build the program's own definition of nm into the module (own_boundary.extension) with the agent's harness,
    whose vp_harness_call calls nm as F would and passes results to vp_obs_ret(r) / vp_obs_bytes(name, p, n), and
    run it natively on each input (hex). Returns {"runs": [...], "built_with": ...} or {"error": ...}."""
    hc = _hc()
    import contract as contract_mod
    import own_boundary
    from engine import write_text
    if nm in hc.defined_functions(harness):
        return {"error": f"the harness defines {nm}; to run its own code, leave it to the program (no stub)"}
    ext = own_boundary.extension(target, [nm])
    if nm in (ext.get("missing") or []):
        return {"error": f"the program's tree gives no definition of {nm} that compiles with the module"}
    os.makedirs(work, exist_ok=True)
    with open(target.path(target.vulnerable), errors="replace") as fh:
        base = fh.read()
    mod = os.path.join(work, "module_obs.c")
    write_text(mod, base.rstrip("\n") + "\n" + (ext.get("text") or ""))
    hpath = os.path.join(work, "harness_obs.c")
    write_text(hpath, "void vp_obs_ret(long long r);\nvoid vp_obs_bytes(const char *name, const void *p, "
                      "unsigned long n);\n" + harness)
    obs_c = os.path.join(work, "vp_obs.c")
    write_text(obs_c, OBS_C)
    units = [u if isinstance(u, str) else u.get("path") for u in (ext.get("units") or [])]
    try:
        binary, _ = contract_mod._build_replay_sink(target, hpath, n, os.path.join(work, "build"),
                                                    extra_sources=tuple([obs_c] + [u for u in units if u]),
                                                    module=mod)
    except Exception as e:
        return {"error": f"the observation build failed: {str(e)[:400]}"}
    runs, rets, writes = [], set(), []
    old = os.environ.get("VP_OBS_FILE")
    for k, hx in enumerate(inputs[:5]):
        of = os.path.abspath(os.path.join(work, f"obs_{k}.txt"))
        if os.path.exists(of):
            os.remove(of)
        os.environ["VP_OBS_FILE"] = of
        err = None
        try:
            list(contract_mod._replay_lines(binary, [hx], os.path.join(work, f"run{k}"), full=True))
        except Exception as e:
            err = str(e)[:200]
        lines = open(of).read().splitlines() if os.path.exists(of) else []
        r = [int(x.split()[1]) for x in lines if x.startswith("ret ")]
        w = [x[6:] for x in lines if x.startswith("bytes ")]
        rets |= set(r)
        writes += w
        runs.append({"input": hx, "ret": r, "bytes": w[:8], **({"error": err} if err else {})})
    if old is None:
        os.environ.pop("VP_OBS_FILE", None)
    else:
        os.environ["VP_OBS_FILE"] = old
    if rets or writes:
        _keep_obs(target, nm, rets, writes)
    return {"callee": nm, "runs": runs, "built_with": {"appended": ext.get("added"), "units": units}}


def _stated(text):
    """A stated value set {a, b} or range [lo, hi] in a plan field, as a set of ints (range kept as bounds)."""
    m = re.search(r"\{([^}]*)\}", text or "")
    if m:
        vals = {int(x, 0) for x in re.findall(r"-?(?:0x[0-9a-fA-F]+|\d+)", m.group(1))}
        return ("set", vals)
    m = re.search(r"\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]", text or "")
    if m:
        return ("range", (int(m.group(1)), int(m.group(2))))
    return (None, None)


_CITES = re.compile(r"([\w./+-]+\.[ch](?:pp)?)\s*:\s*(\d+)(?:\s*-\s*(\d+))?")


def definition_cites(target, nm, constraint):
    """(ok, why, evidence) for `definition <file:l0-l1>, ...`: every cited range lies inside nm's definition; the
    evidence carries the cited lines and the project macros they use, which a summary's constraints are read off
    (harness_check.unsupported_tokens). (None, ...) where the constraint cites no lines."""
    cites = _CITES.findall(constraint or "")
    if not cites:
        return None, "", None
    hc = _hc()
    d = hc.definition_lines(target, nm)
    if d is None:
        return False, "the program's tree has no definition of it", None
    path, l0, l1, text = d
    got, lines = [], []
    for f_, a, b in cites:
        a, b = int(a), int(b or a)
        if os.path.basename(f_) != os.path.basename(path) or not (l0 <= a <= b <= l1):
            return False, (f"{f_}:{a}" + (f"-{b}" if b != a else "") + f" is not inside {nm}'s definition "
                           f"({os.path.basename(path)}:{l0}-{l1})"), None
        got.append(f"{os.path.basename(path)}:{a}" + (f"-{b}" if b != a else ""))
        lines += text.split("\n")[a - l0:b - l0 + 1]
    mac = hc.macro_definitions(target, "\n".join(lines))
    return True, "definition: " + ", ".join(got), {"source": "definition", "cites": got,
                                                  "text": "\n".join(lines + [m[2] for m in mac])}


def supports(target, carve, nm, constraint, bound=None):
    """(ok, why, evidence): a constraint field such as `definition {-1,0,1}` or `recorded [0,0]` is supported when
    its source's evidence exists and the stated values cover every value the evidence gives. `source <file:line>,
    ...` cites the callee's code that bounds an output, with the plan's bound=<output> <relation>: each cited line
    must exist in the program's tree and name the output (evidence.check_source_cites)."""
    c = (constraint or "").lower()
    if re.search(r"\bsource\b", c):
        import evidence as EV
        if not bound:
            return False, "constraint=source needs bound=<output> <relation> beside it", None
        name = (re.match(r"\s*([A-Za-z_][\w\.\->\[\]]*)", bound) or [None, ""])[1]
        ok, why, cites = EV.check_source_cites(target, EV._CITE.findall(constraint), name)
        return ok, why, ({"source": "source", "bound": bound, "cites": cites} if ok else None)
    src = next((s for s in ("definition", "type", "recorded", "observed") if s in c), None)
    kind, val = _stated(constraint)
    if src is None:
        return False, "no source named (definition, type, recorded or observed)", None
    if src == "type":
        return True, "the callee's type", {"source": "type"}
    if src == "definition":
        ok, why, ev = definition_cites(target, nm, constraint)      # a summary cites the lines it is read off
        if ok is not None:
            return ok, why, ev
        st = static_effects(target, nm)
        r = st.get("returns") or {}
        if not st.get("defined_in"):
            return False, "the program's tree has no definition of it", None
        if not r.get("complete"):
            return False, f"its definition returns values the source cannot place ({', '.join(r.get('open') or [])[:80]})", r
        ev = set(r["values"])
    elif src == "recorded":
        ev = recorded_values(target, carve, nm)
        if not ev:
            return False, "no recorded call returned a value", None
    else:
        ev = observed_values(target, nm)
        if not ev:
            return False, "no run_callee observation of it", None
    if kind is None:
        return False, f"the stated values are missing; write them as {{a, b}} or [lo, hi] after {src}", sorted(ev)
    if kind == "set" and not ev <= val:
        return False, f"the stated set leaves out {sorted(ev - val)}, which the {src} evidence gives", sorted(ev)
    if kind == "range" and not all(val[0] <= v <= val[1] for v in ev):
        return False, f"the stated range leaves out {sorted(v for v in ev if not val[0] <= v <= val[1])}", sorted(ev)
    return True, f"{src}: {sorted(ev)}", {"source": src, "values": sorted(ev), "stated": [kind, sorted(val) if kind == "set" else list(val)]}


_STATIC = {}


def static_effects_cached(target, nm):
    """static_effects, computed once per (task, callee)."""
    key = (getattr(target, "name", None), nm)
    if key not in _STATIC:
        _STATIC[key] = static_effects(target, nm)
    return _STATIC[key]
