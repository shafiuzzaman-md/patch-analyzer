#!/usr/bin/env python3
"""extend.py -- the one contract C = (F, A, E, M) every candidate is judged on.

The vulnerability part comes first and is patch-blind: C_vul, derived and validated from the
program, the PoC and the report alone (the deciding bytes, the checker M, the environment E),
and recorded before any candidate is read. This step then reads every candidate and adds to
A, once, the union over all candidates of the bytes that decide the observables each
candidate's changed region changes. Each operation a candidate adds or changes (branch
conditions, memory operations, calls) is sliced back to F's arguments, globals and the
captured state, as the vulnerable access is for C_vul, and each origin is named:
  - a byte of C_vul's domain (or a scan over its input object): nothing is added;
  - captured state: a pointer keeps its captured value; a count, length or bound whose value,
    or value times the element stride, is the measured extent of the object it describes (an entry
    count of 46 beside a 1840-byte array of 40-byte entries) is symbolic, assumed at most that extent; any other
    integer is held at its PoC value (HELD_RULE): no value is symbolic over its type, every
    symbolic location is constrained and the constraint is in each path's condition. The
    candidate-side agent may widen a held location toward the change (own_edit VP_REACH_PLAN:
    the values its guard needs and the guard's line, the PoC value kept). An integer argument
    follows the same rule against the object a pointer argument points into (length_bound);
  - a global a candidate introduces and reads before defining: kept as the candidate defines
    it (HELD_RULE). One a candidate defines first is an observable (recorded).
A is C_vul's deciding bytes times these values; M and the target object are C_vul's. Where
nothing is added, C is C_vul. No agent is asked.

Usage: extend.py N cand[,cand...]
One candidate gives that candidate's own contract (contract_<t>_N<n>_impact_<cand>.json); several
give the union over them (contract_<t>_N<n>_impact.json).
Exit status: 0 C admitted (or C is C_vul); 2 not admitted (recorded, the reason printed).
"""
from __future__ import annotations
import hashlib, json, os, re, shutil, subprocess, sys, time, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
import targetspec, engine, controldeps, regiondiff as rd                  # noqa: E402
import slice as vp_slice                                                 # noqa: E402
import contract as contract_mod, materialize, carvecrit                  # noqa: E402
from engine import read_text                                             # noqa: E402

# The parts of a contract that are its claim; C must carry C_vul's unchanged.
CLAIM = ("function", "specification", "object_extent")
SINK_CLAIM = ("rz", "sink_bytes", "E_is_object_end")
# Where the runner leaves a carve re-captured on the host along the impact criterion.
IMPACT_CARVE = "impact_carve"
# The rules under which a candidate's own contract makes a location the harness holds concrete
# symbolic (introduced_variables): an integer its changed code reads, over its type's width (a
# length, count or bound of an object, at most that extent); a pointer it compares, as base + k
# over the extent of the object it points into, where its length argument moves with it.
RULE_VALUE, RULE_POINTER, RULE_NULL = "candidate-read value", "pointer offset", "null or captured"
# A value no program fact bounds stays at its PoC value (the constrained-symbolic rule: a count left free over
# its type beside the 4-entry array it sized makes every candidate fail on counts no run reaches). The
# candidate-side agent may widen it with a constraint it justifies (VP_REACH_PLAN).
HELD_RULE = ("held at its PoC value: nothing in the program bounds it, and a value symbolic over its type admits "
             "states no run reaches (constrained-symbolic rule; the candidate-side agent may widen it toward the "
             "change with VP_REACH_PLAN)")


# A contract C recorded under another version of the rule is extended again (verify.impact_contract).
HELD_RULE_VERSION = 4
# Base + k alone admits a base moved off its length, or a structure moved to its object's end.
POINTER_HELD = ("held at its captured value: a pointer moved alone over its object's extent admits states no run "
                "reaches; it moves only with the length argument that describes the object (k + length <= size)")

# A location a call replayed at a recorded result that decides the vulnerability reads keeps its PoC value.
REPLAYED = "replayed"
REPLAYED_RULE = ("held at its PoC value: {callee} is replayed at a recorded result that decides the vulnerability and "
                 "reads it ({how}), and that result answers the call with the PoC value only (C2)")

# A location C_vul's harness reads before the impact extension's lines keeps the value that harness gives it.
DEPENDENT = "dependent"
DEPENDENT_RULE = ("held as C_vul's harness sets it: the harness reads it before the impact extension's lines, so state "
                  "was built from the value it was given (an object's fill or header that encodes a length), and a "
                  "delta added after would hand F a value that state was not built for")
# A location C_vul's harness assumes a bound on keeps the value that harness gives it.
ASSUMED_RULE = ("held as C_vul's harness sets it: the harness assumes a bound on it before the impact extension's "
                "lines, and a delta added after would leave that bound behind")


# The allocators whose summary the recording already carries. harness_check._FRESH keeps the same list for the
# stand-in check; this one is matched against recorded callee names, which carry the project's own wrappers.
ALLOC_NAMES = ("malloc", "calloc", "realloc", "reallocarray", "aligned_alloc", "memalign", "posix_memalign",
               "xmalloc", "xcalloc", "xzalloc", "g_malloc", "g_malloc0", "vp_malloc", "vp_calloc")


def alloc_bound(carve, val):
    """(bound, why) for an integer whose captured value sized an object the recording allocated, else None.

    A cut allocator's summary is already in the recording: the call carries its arguments and the size of the
    block it handed back. A value that sized such a block may range up to that value and no further, because
    the replayed object has the size the recording gave it, and beyond that the value would describe memory no
    run allocated. The bound is the environment's: it is read from the recording,
    never from the vulnerable region and never from the candidate's change.
    """
    if not isinstance(val, int) or val <= 0:
        return None
    recs = (getattr(carve, "d", None) or {}).get("calls") or {}
    for nm, rs in sorted((recs.get("records") or {}).items()):
        base = nm.rsplit("_", 1)[-1]
        if not any(a == nm or a == base or nm.endswith(a) for a in ALLOC_NAMES):
            continue
        for r in rs or []:
            b = (r or {}).get("block")
            size = b.get("size") if isinstance(b, dict) else None
            if not isinstance(size, int) or size <= 0 or size % val:
                continue
            for ai, hx in sorted((r.get("args") or {}).items()):
                try:
                    av = int.from_bytes(bytes.fromhex(hx or ""), "little")
                except ValueError:
                    continue
                if av == val:
                    return val, (f"{val} sized the {size}-byte object {nm} returned (argument {ai}); "
                                 f"the replayed object has that size, so a larger value describes "
                                 f"memory no run allocated")
    return None


def _pointer_held(p):
    """The held record of offset pointer `p`, in hold()'s shape; no "rule" key, so no reach plan is offered it."""
    where = {"index": p["arg"]} if "arg" in p else {"region": p["region"], "off": p["off"], "width": 8}
    t = ({"slice_rule": RULE_SLICE, **({"slice_line": p["line"]} if p.get("line") is not None else {})}
         if p.get("rule") == RULE_SLICE else {})
    return dict(where, captured=p["to_off"], to_region=p["to_region"], by=p.get("by"), kind="held",
                why=POINTER_HELD, **t)


def _at(x, p):
    """Whether held record `x` is at pointer `p`'s location."""
    return (x.get("index") == p["arg"] if "arg" in p else
            (x.get("region"), x.get("off")) == (p["region"], p["off"]) and "index" not in x)


def hold_unpaired(args, ptrs):
    """(ptrs, held): an offset pointer stays symbolic only with the length argument joined to it; one whose
    length is not symbolic (held since, or never read) keeps its captured value."""
    joint = {a["joint"]["pointer_arg"] for a in args if a.get("joint")}
    lone = [p for p in ptrs if p.get("kind") == "offset" and p.get("arg") not in joint and not p.get("joint_length")]
    return [p for p in ptrs if p not in lone], [_pointer_held(p) for p in lone]


def hold_unbounded(values, args):
    """(values, args, held): the bounded values and arguments stay symbolic; a free one (no extent or length bound)
    is held at its PoC value, recorded with its rule."""
    held = []
    for v in values:
        if v.get("kind") == "free":
            held.append({k: v[k] for k in ("region", "off", "width", "captured", "by", "rule", "line") if k in v}
                        | {"kind": "held", "why": HELD_RULE})
    for a in args:
        if a.get("kind") == "free":
            held.append({k: a[k] for k in ("index", "width", "captured", "by", "rule", "line") if k in a}
                        | {"kind": "held", "why": HELD_RULE})
    return ([v for v in values if v.get("kind") != "free"], [a for a in args if a.get("kind") != "free"], held)
_DBG = re.compile(r",?\s*!dbg ![0-9]+")


def _code(text):
    """C text with its comments blanked and its lines kept."""
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text or "", flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _function_body(code, head):
    """(start, end) of the braces of the function `head` opens in `code`, or None."""
    i = code.find(head)
    j = code.find("{", i) if i >= 0 else -1
    if j < 0:
        return None
    depth = 0
    for k in range(j, len(code)):
        depth += {"{": 1, "}": -1}.get(code[k], 0)
        if depth == 0:
            return j, k + 1
    return None


def _arg_read(setup, rest, i):
    """The first line of C_vul's harness that reads argument i after its setup assigns it, outside a klee_assume
    (a constraint on it, not state built from it), or that its replay or stubs read it; else None."""
    v = re.compile(r"\bvp_a%d\b" % i)
    assigned = False
    for line in setup.split("\n"):
        for m in v.finditer(line):
            if re.match(r"\s*=(?!=)", line[m.end():]):
                assigned = True
            elif assigned and not re.search(r"\bklee_assume\s*\(", line[:m.start()]):
                return line.strip()
    for line in rest.split("\n"):
        if v.search(re.sub(r"\b(?:static\s+)?void\s*\*\s*vp_a\d+\s*;", "", line)):   # declarations aside
            return line.strip()
    return None


def _arg_assumed(setup, i):
    """The first klee_assume of C_vul's harness setup that reads argument i after the setup assigns it; else None."""
    v = re.compile(r"\bvp_a%d\b" % i)
    assigned = False
    for line in setup.split("\n"):
        for m in v.finditer(line):
            if re.match(r"\s*=(?!=)", line[m.end():]):
                assigned = True
            elif assigned and re.search(r"\bklee_assume\s*\(", line[:m.start()]):
                return line.strip()
    return None


def domain_arguments(leaves):
    """{argument index: its bytes}: the arguments among C_vul's input locations (its leaves' parts of kind "arg")."""
    out = {}
    for p_ in (leaves or {}).get("parts") or []:
        if p_.get("kind") == "arg" and p_.get("index") is not None:
            out.setdefault(int(p_["index"]), []).append(int(p_.get("byte") or 0))
    return out


def _region_read(setup, var, off, w):
    """The first line of C_vul's harness setup that reads bytes [off, off + w) of `var` at a literal offset."""
    v = re.escape(var)
    cast = r"(?:\(\s*(?:const\s+)?(?:unsigned\s+)?char\s*\*\s*\)\s*)?"
    pats = [(re.compile(r"\b%s\s*\[\s*(\d+)\s*\](?!\s*=(?!=))" % v), lambda m: (int(m.group(1)), 1)),
            (re.compile(r"\*\s*\([^()]*\*\s*\)\s*\(\s*%s%s\s*\+\s*(\d+)\s*\)(?!\s*=(?!=))" % (cast, v)),
             lambda m: (int(m.group(1)), 8)),
            (re.compile(r"\bmemcpy\s*\([^,]+,\s*%s%s\s*(?:\+\s*(\d+)\s*)?,\s*(\d+)\s*\)" % (cast, v)),
             lambda m: (int(m.group(1) or 0), int(m.group(2))))]
    for line in setup.split("\n"):
        for rx, span in pats:
            for m in rx.finditer(line):
                a, n = span(m)
                if a < off + w and off < a + n:
                    return line.strip()
    return None


def replay_reads(target, carve, h_text, values, args, work):
    """harness_check.replay_reads over the values and arguments C would make symbolic; [] where it cannot run."""
    try:
        import harness_check
        locs = {(v["region"], int(v["off"]) + j) for v in values for j in range(int(v["width"]))}
        return harness_check.replay_reads(target, carve, h_text, locs, work, args={int(a["index"]) for a in args})
    except Exception:
        return []


def hold_replayed(values, args, reads):
    """(values, args, held): a value or argument a replayed call reads (replay_reads) keeps its PoC value, recorded
    under REPLAYED so no reach plan widens it either (own_edit.held_records offers "held" only)."""
    by = {}
    for key, callee, how in reads or ():
        by.setdefault(key, (callee, how))
    held, kv, ka = [], [], []
    for v in values:
        hit = next((by[(v["region"], int(v["off"]) + j)] for j in range(int(v["width"]))
                    if (v["region"], int(v["off"]) + j) in by), None)
        if hit:
            held.append({k: v[k] for k in ("region", "off", "width", "captured", "by", "rule", "line") if k in v}
                        | {"kind": REPLAYED, "why": REPLAYED_RULE.format(callee=hit[0], how=hit[1])})
        else:
            kv.append(v)
    for a in args:
        hit = by.get(("arg", int(a["index"])))
        if hit:
            held.append({k: a[k] for k in ("index", "width", "captured", "by", "rule", "line") if k in a}
                        | {"kind": REPLAYED, "why": REPLAYED_RULE.format(callee=hit[0], how=hit[1])})
        else:
            ka.append(a)
    return kv, ka, held


def hold_dependent(values, args, ptrs, h_text, target_region):
    """(values, args, ptrs, held): a location C_vul's harness reads before the impact tail stays as that harness sets
    it, recorded under DEPENDENT so no reach plan widens it either (own_edit.held_records offers "held" only)."""
    code = _code(h_text)
    span = _function_body(code, "void vp_harness_setup(void)")
    if span is None:
        return values, args, ptrs, []
    setup = code[span[0]:span[1]]
    cuts = sorted([span] + [c for c in [_function_body(code, "int vp_harness_call(void)")] if c])
    rest, at = "", 0
    for a, b in cuts:                          # the harness outside setup and the call to F
        rest, at = rest + code[at:a], max(at, b)
    rest += code[at:]
    held, kv, ka, kp = [], [], [], []
    for v in values:
        line = _region_read(setup, materialize._region_var(v["region"], target_region), int(v["off"]), int(v["width"]))
        if line:
            held.append({k: v[k] for k in ("region", "off", "width", "captured", "by", "rule", "line") if k in v}
                        | {"kind": DEPENDENT, "why": DEPENDENT_RULE, "read": line[:160]})
        else:
            kv.append(v)
    def arg_line(i):                            # (the line, its rule): state built from it, else a bound on it
        line = _arg_read(setup, rest, i)
        return (line, DEPENDENT_RULE) if line else (_arg_assumed(setup, i), ASSUMED_RULE)
    for a in args:
        line, why = arg_line(int(a["index"]))
        if line:
            held.append({k: a[k] for k in ("index", "width", "captured", "by", "rule", "line") if k in a}
                        | {"kind": DEPENDENT, "why": why, "read": line[:160]})
        else:
            ka.append(a)
    for p in ptrs:
        line, why = (arg_line(int(p["arg"])) if "arg" in p else
                     (_region_read(setup, materialize._region_var(p["region"], target_region), int(p["off"]), 8),
                      DEPENDENT_RULE))
        if line:
            where = {"index": p["arg"]} if "arg" in p else {"region": p["region"], "off": p["off"], "width": 8}
            held.append(dict(where, captured=p.get("to_off"), by=p.get("by"), kind=DEPENDENT, why=why,
                             read=line[:160]))
        else:
            kp.append(p)
    for p in kp:                                # a length the setup built state from does not move its pointer
        j = p.get("joint_length")
        if j and _arg_read(setup, rest, int(j["arg"])):
            del p["joint_length"]
    return kv, ka, kp, held


def _is_pointer_type(ty):
    ty = (ty or "").strip()
    return ty == "ptr" or ty.endswith("*")


def _int_width(ty):
    m = re.fullmatch(r"i(\d+)", (ty or "").strip())
    return max(1, int(m.group(1)) // 8) if m else 8


def _offset_width(extent):
    """Bytes of the symbolic k of a pointer offset in [0, extent]."""
    return next(w for w in (1, 2, 4, 8) if extent < 1 << (8 * w))


def sha16(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:16]


def emit_plain(target, src, out):
    """The module as materialize.analyse compiles it, so block positions agree with the slice."""
    import own_boundary                 # a candidate's extended boundary: the same definitions in both versions
    src, inc = own_boundary.source(src, os.path.dirname(os.path.abspath(out)))
    r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything",
                        *target.cflags, *inc, f"-I{engine.KINC}", src, "-o", out],
                       capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(next((ln for ln in r.stderr.splitlines() if "error" in ln),
                                r.stderr[-200:])[:200])
    own_boundary.link_units(target, out, ("-Wno-everything",))
    return read_text(out)


def candidate_impact(target, cands, work):
    """(vul_ll, {cand: record}): per candidate its digest, Δ in the vulnerable version, the
    impact rules, the introduced variables, and its IR, for every candidate that compiles."""
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    vul_ll = emit_plain(target, target.path(target.vulnerable), os.path.join(work, "vul.ll"))
    per = {}
    for c in cands:
        src = target.path(c + ext)
        if not os.path.exists(src):
            per[c] = {"error": f"{c}{ext} does not exist"}
            continue
        try:
            cnd_ll = emit_plain(target, src, os.path.join(work, f"cnd_{c}.ll"))
            diff = rd.region(vul_ll, cnd_ll, target.function)
            d = controldeps.delta_vul_blocks(vul_ll, cnd_ll, target.function)
        except (RuntimeError, ValueError) as e:
            per[c] = {"error": str(e)[:160]}
            continue
        pdeps = engine.changed_dependencies(target, vul_ll, cnd_ll)
        per[c] = {"digest": sha16(src), "delta_blocks": d,
                  "removed": controldeps.removed_blocks(vul_ll, cnd_ll, target.function),
                  "unchanged": not diff.R_v and not diff.R_p,
                  "rules": engine.impact_rules(target, vul_ll, cnd_ll, diff, pdeps),
                  "needs": (pdeps or {}).get("needs") or [],
                  "introduced": controldeps.introduced_variables(vul_ll, cnd_ll, target.function),
                  "ll": cnd_ll}
    return vul_ll, per


def excluded_bytes(carve, plan):
    """(region, off) pairs C keeps as captured or as C_vul has them: C_vul's deciding bytes, the
    index, and every pointer word (relocated in setup)."""
    out = set()
    n = int(plan.get("decide_len") if plan.get("decide_len") is not None else plan.get("n") or 0)
    out |= {(plan.get("decide_region"), plan.get("decide_off", 0) + k) for k in range(n)}
    ix = plan.get("index") or {}
    if ix:
        out |= {(ix["region"], ix["off"] + k) for k in range(ix["width"])}
    out |= {(p_["region"], p_["off"]) for p_ in plan.get("parts") or [] if p_["kind"] == "region"}
    w = int(carve.d.get("pointer_bytes") or 8)
    for rid, r in carve.regions.items():
        for p in (r.get("pointers") or []) + (r.get("unresolved_pointers") or []):
            out |= {(rid, int(p["off"]) + k) for k in range(w)}
    return out


def deciding_bytes(plan):
    """(region, off) pairs of C_vul's domain: its deciding bytes and the index."""
    out = set()
    n = int(plan.get("decide_len") if plan.get("decide_len") is not None else plan.get("n") or 0)
    out |= {(plan.get("decide_region"), plan.get("decide_off", 0) + k) for k in range(n)}
    ix = plan.get("index") or {}
    if ix:
        out |= {(ix["region"], ix["off"] + k) for k in range(ix["width"])}
    out |= {(p_["region"], p_["off"]) for p_ in plan.get("parts") or [] if p_["kind"] == "region"}
    return out


def slice_origins(ll, fn, idx, carve, plan, sink_arg, introduced, guards=False):
    """Where the operations of blocks `idx` of `ll` get their values: each branch condition,
    memory operation (its location, its stored value and its dynamic indices) and call argument
    is sliced back (controldeps.condition_loads, carvecrit access chains) to F's arguments,
    globals and the captured state. One record per origin:
      cvul        a byte of C_vul's domain, or a scan over its input object
      captured    a captured integer (region, off, width)
      introduced  a global the candidate introduces
      argument    an integer argument (index, captured value, width)
      pointer     a pointer value a condition compares (not a dereference base, not a null check)
                  that points into a captured object: an argument (arg) or a word (region, off),
                  with its target (to_region, to_off); the sink argument is C_vul's
      nullable    such a pointer a condition only compares with null: its captured value or null
      unresolved  why the location could not be placed"""
    ssa = vp_slice.ssa_form(ll)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    params_ssa, lines, ptypes = vp_slice._function(ssa, fn)
    bl = controldeps.blocks(lines)
    defs = materialize.defs_of(lines)
    pset = set(params_ssa)
    dom = deciding_bytes(plan)
    in_object = plan.get("index") is None          # object-is-input: the sink object is the input
    out = []

    def add(rec):
        out.append(rec)

    def locate(ty, ptr):
        if ptr.startswith("@") and ptr[1:] in introduced:
            add({"kind": "introduced", "name": ptr[1:]})
            return
        m = re.fullmatch(r"i(\d+)", ty)
        if not m:
            return                                     # a pointer word keeps its captured value
        w = max(1, int(m.group(1)) // 8)
        try:
            rid, off = materialize.eval_location(defs, lay, ptr, params_ssa, carve)
        except (RuntimeError, ValueError, KeyError) as e:
            roots = controldeps.pointer_params(defs, ptr, pset)
            if in_object and roots and all(params_ssa.index(r) == sink_arg for r in roots):
                add({"kind": "cvul", "why": "a scan over C_vul's input object"})
            else:
                # SSA names differ between the two versions; the reason is compared without them
                add({"kind": "unresolved", "why": re.sub(r"%[\w.$-]+", "%_", str(e))[:100]})
            return
        if any((rid, off + k) in dom for k in range(w)):
            add({"kind": "cvul", "why": "C_vul's deciding bytes"})
        else:
            add({"kind": "captured", "region": rid, "off": off, "width": w})

    def null_checked(v, x=None, loaded_from=None):
        """Condition `v` only compares with null the pointer `x`, or the one loaded from
        `loaded_from` (rule c: such a pointer keeps its captured value)."""
        rhs = _DBG.sub("", defs.get(v, "")).strip()
        m = re.match(r"icmp \w+ \S+ (%[\w.$-]+|null), (%[\w.$-]+|null)$", rhs)
        if not m or "null" not in m.groups():
            return False
        y = m.group(1) if m.group(2) == "null" else m.group(2)
        for _ in range(4):
            d = _DBG.sub("", defs.get(y, "")).strip()
            if y == x:
                return True
            ld = re.match(r"load [^,]+, \S+ (%[\w.$-]+|@[\w.$-]+)", d)
            if loaded_from is not None and ld and ld.group(1) == loaded_from:
                return True
            c = re.match(r"(?:bitcast|addrspacecast) \S+ (%[\w.$-]+) to", d)
            if not c:
                return False
            y = c.group(1)
        return False

    def pointer_word(ptr, v):
        """A pointer the condition reads from the captured state, compared as a value."""
        nul = null_checked(v, loaded_from=ptr)
        try:
            rid, off = materialize.eval_location(defs, lay, ptr, params_ssa, carve)
        except (RuntimeError, ValueError, KeyError):
            return
        w = carve.pointer_at(rid, off)
        if not w or w.get("to_region") is None or (rid, off) in dom:
            return
        add({"kind": "nullable" if nul else "pointer", "region": rid, "off": off,
             "to_region": int(w["to_region"]), "to_off": int(w["to_off"])})

    def value(v):
        loads, ps = controldeps.condition_loads(defs, v, pset)
        for ty, ptr in loads:
            if _is_pointer_type(ty):
                pointer_word(ptr, v)
            else:
                locate(ty, ptr)
        for p_ in ps:
            i = params_ssa.index(p_)
            a = carve.arg(i) or {}
            if a.get("kind") == "int":
                add({"kind": "argument", "index": i, "captured": a.get("value"),
                     "width": _int_width((ptypes or [])[i] if i < len(ptypes or []) else "i64")})
            elif a.get("kind") == "ptr" and i != sink_arg and a.get("to_region") is not None:
                add({"kind": "nullable" if null_checked(v, p_) else "pointer", "arg": i,
                     "to_region": int(a["to_region"]), "to_off": int(a.get("to_off") or 0)})

    def indices(ptr):
        try:
            _b, _o, dyn, _t = materialize.base_offset(defs, lay, ptr, pset)
        except Exception:
            return
        for d in dyn:
            value(d)

    for op in controldeps.delta_operations(bl, idx):
        if op[0] == "branch":
            value(op[1])
        elif op[0] == "load":
            locate(op[1], op[2])
            indices(op[2])
        elif op[0] == "store":
            if op[1].startswith("%"):
                value(op[1])
            indices(op[2])
        else:
            for a in op[2]:
                value(a)
    if guards:
        # the branches of unchanged blocks that enter a changed one: which way they go decides
        # whether the change runs, so the change depends on what they read
        succ = controldeps.successors(bl)
        for i, ss in enumerate(succ):
            if i in idx or len(ss) < 2 or not any(s in idx for s in ss):
                continue
            for op in controldeps.delta_operations(bl, [i]):
                if op[0] == "branch":
                    value(op[1])
    return out


RULE_SLICE = "changed-region slice"
_DILOC = re.compile(r"^(![0-9]+) = !DILocation\(line: (\d+)", re.M)
_DBGREF = re.compile(r"!dbg (![0-9]+)")


# the most distinct places a load at a dynamic index may take from the PoC run; past it the scan rule
POC_SLICE_MAX = 16


def region_slice(ll, fn, added, carve, plan, sink_arg, reads=None):
    """The backward slice of the candidate's changed region to F's entry state, over data and control
    dependence: every operation of the added blocks and every branch that decides whether (or what of)
    them runs (controldeps.deciding_branches), walked back through SSA values, phis (and the branches
    that choose their incoming value), locals (the stores into them), dynamic indices and call
    arguments, to the entry-state sources. One record per source, with the line it serves:
      captured / argument / pointer   as slice_origins has them
      scan        an object read at a moving index from (region, from): its bytes from there
      cvul        C_vul's deciding bytes, or a scan over C_vul's input object
      call        a call's result the slice reaches (name); its arguments are walked
      unresolved  why a source could not be placed
    A load whose address has a dynamic index the static walk cannot place is placed where the PoC run of this
    version read it (`reads`, pocreads.record over this module, or a callable giving it): each distinct place,
    as captured (poc=True), where they are at most POC_SLICE_MAX; else the scan rule."""
    import carvecrit
    ssa = vp_slice.ssa_form(ll)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    params_ssa, lines, ptypes = vp_slice._function(ssa, fn)
    if lines is None:
        return []
    bl = controldeps.blocks(lines)
    defs = materialize.defs_of(lines)
    pset = set(params_ssa)
    dbg = {k: int(v) for k, v in _DILOC.findall(ssa)}
    dom = deciding_bytes(plan)
    sink_a = carve.arg(sink_arg) or {}
    # a scan over the sink object is C_vul's only where C_vul's deciding bytes lie in that object
    in_object = (plan.get("index") is None and sink_a.get("to_region") is not None
                 and any(r == sink_a["to_region"] for r, _ in dom))
    block_of = {}
    label_ix = {lab: i for i, (lab, _b) in enumerate(bl)}
    for i, (_lab, body) in enumerate(bl):
        for ln in body:
            m = re.match(r"(%[\w.$-]+) = ", ln)
            if m:
                block_of[m.group(1)] = i
    out, seen, keys = [], set(), set()

    def add(rec, line):
        k = tuple(sorted(rec.items()))
        if k not in keys:
            keys.add(k)
            out.append(dict(rec, line=line))

    def line_of(ln):
        m = _DBGREF.search(ln)
        return dbg.get(m.group(1)) if m else None

    def follow_local(base, line, todo):
        """A local's bytes come from the stores into it."""
        for ln in lines:
            m = re.match(r"\s*store (?:volatile )?\S+ (%[\w.$-]+), \S+ (%[\w.$-]+)", _DBG.sub("", ln))
            if not m:
                continue
            try:
                b2 = materialize.base_offset(defs, lay, m.group(2), pset)[0]
            except Exception:
                continue
            if b2 == base:
                todo.append((m.group(1), False))

    locs = {}

    def poc_places(x, w):
        """The distinct carved places this version's PoC run read at load `x` (w bytes), or None."""
        nonlocal reads, locs
        if callable(reads):
            try:
                reads = reads() or {}
            except Exception:
                reads = {}
        if not reads or not x:
            return None
        import pocreads
        if not locs:
            locs = pocreads.locations(ssa)
        seen = []
        for at in reads.get(pocreads.key_of(locs, defs.get(x, ""), w)) or []:
            if tuple(at) not in seen:
                seen.append(tuple(at))
        return seen if 0 < len(seen) <= POC_SLICE_MAX else None

    def load(ty, ptr, line, todo, cmp=False, x=None):
        if _is_pointer_type(ty):
            if not cmp:
                return                        # a pointer only dereferenced or passed on keeps its value
            try:
                rid, off = materialize.eval_location(defs, lay, ptr, params_ssa, carve)
            except (RuntimeError, ValueError, KeyError):
                return
            w = carve.pointer_at(rid, off)
            if w and w.get("to_region") is not None and (rid, off) not in dom:
                add({"kind": "pointer", "region": rid, "off": off,
                     "to_region": int(w["to_region"]), "to_off": int(w["to_off"])}, line)
            return
        m = re.fullmatch(r"i(\d+)", ty.strip())
        if not m:
            return
        w = max(1, int(m.group(1)) // 8)
        try:
            b, _o, dyn, _t = materialize.base_offset(defs, lay, ptr, pset)
        except Exception:
            b, dyn = None, []
        todo += [(d, False) for d in dyn if d.startswith("%")]
        if b is not None and _DBG.sub("", defs.get(b, "")).startswith("alloca"):
            follow_local(b, line, todo)
            return
        try:
            rid, off = materialize.eval_location(defs, lay, ptr, params_ssa, carve)
        except (RuntimeError, ValueError, KeyError) as e:
            at = poc_places(x, w) if dyn else None
            if at:
                for rid, off in at:
                    if any((rid, off + k) in dom for k in range(w)):
                        add({"kind": "cvul", "why": "C_vul's deciding bytes"}, line)
                    else:
                        add({"kind": "captured", "region": rid, "off": off, "width": w, "poc": True}, line)
                return
            try:
                root, hops, term_off, _ct, dyn2, _dt = carvecrit.access_chain(defs, lay, ptr, params_ssa)
                rid, off = carvecrit.resolve_chain(root, hops, term_off, carve, lay)
            except Exception:
                add({"kind": "unresolved", "why": re.sub(r"%[\w.$-]+", "%_", str(e))[:100]}, line)
                return
            add({"kind": "scan", "region": rid, "from": off}, line)
            return
        if any((rid, off + k) in dom for k in range(w)):
            add({"kind": "cvul", "why": "C_vul's deciding bytes"}, line)
        else:
            add({"kind": "captured", "region": rid, "off": off, "width": w}, line)

    defined = set(re.findall(r"^define [^@]*@([\w.$]+)\(", ssa, re.M))

    def reach(t, line):
        """The object a pointer argument of a boundary callee points into, from where it points."""
        if t in pset:
            a = carve.arg(params_ssa.index(t)) or {}
            if a.get("kind") == "ptr" and a.get("to_region") is not None:
                add({"kind": "scan", "region": int(a["to_region"]), "from": int(a.get("to_off") or 0)}, line)
            return
        if _DBG.sub("", defs.get(t, "")).startswith("alloca"):
            return
        try:
            rid, off = materialize.eval_location(defs, lay, t, params_ssa, carve)
        except (RuntimeError, ValueError, KeyError):
            return
        if rid in carve.regions:
            add({"kind": "scan", "region": rid, "from": off}, line)

    def walk(v, line, cmp=False):
        """`cmp`: the value reaches a pointer comparison or pointer arithmetic, so a pointer source
        is compared as a value (rule b); elsewhere a pointer keeps its captured value (rule c)."""
        todo = [(v, cmp)]
        while todo:
            x, cmp = todo.pop()
            if not x.startswith("%") or (x, cmp) in seen:
                continue
            seen.add((x, cmp))
            if x in pset:
                i = params_ssa.index(x)
                a = carve.arg(i) or {}
                if a.get("kind") == "int":
                    add({"kind": "argument", "index": i, "captured": a.get("value"),
                         "width": _int_width((ptypes or [])[i] if i < len(ptypes or []) else "i64")}, line)
                elif cmp and a.get("kind") == "ptr" and a.get("to_region") is not None:
                    # the sink argument too: where it is compared it bounds what the change reads
                    add({"kind": "pointer", "arg": i, "to_region": int(a["to_region"]),
                         "to_off": int(a.get("to_off") or 0)}, line)
                continue
            rhs = _DBG.sub("", defs.get(x, "")).strip()
            if not rhs:
                continue
            c = re.match(r"(?:tail |musttail |notail )?call [^@]*@([\w.$]+)\((.*)\)", rhs)
            if c:
                name = c.group(1)
                if not name.startswith(("llvm.", "vp_", "klee_")):
                    add({"kind": "call", "name": name}, line)
                    if name in defined:
                        # a boundary callee: its result depends on its arguments and the memory they
                        # reach, the objects its pointer arguments point into (one level)
                        for t in _VAR_ALL.findall(c.group(2)):
                            reach(t, line)
                todo += [(t, False) for t in _VAR_ALL.findall(c.group(2)) if not t.startswith("%struct.")]
                continue
            m = re.match(r"load (?:volatile )?([^,]+), \S+ (%[\w.$-]+|@[\w.$-]+)", rhs)
            if m:
                load(m.group(1), m.group(2), line, todo, cmp, x)
                continue
            n = re.match(r"icmp \w+ (\S+) (%[\w.$-]+|null), (%[\w.$-]+|null)$", rhs)
            if n and "null" in n.groups()[1:]:
                continue                      # a null check: the pointer keeps its captured value
            ptr_op = bool(n and _is_pointer_type(n.group(1))) or rhs.startswith("ptrtoint ")
            nxt = cmp or ptr_op
            if rhs.startswith("phi "):
                pairs = re.findall(r"\[\s*([^,\]]+),\s*%([\w.$-]+)\s*\]", rhs)
                todo += [(t.strip(), nxt) for t, _l in pairs if t.strip().startswith("%")]
                if pairs:
                    # which incoming value a phi takes is decided by the branches of its incoming blocks
                    # and the branches those blocks depend on
                    inc = {label_ix.get(l, 0) for _t, l in pairs}
                    for j in inc | control_deps(bl, sorted(inc)):
                        term = next((ln for ln in reversed(bl[j][1]) if ln.startswith(("br ", "switch "))), "")
                        m2 = re.match(r"(?:br i1|switch \S+) (%[\w.$-]+),", _DBG.sub("", term))
                        if m2:
                            todo.append((m2.group(1), False))
                continue
            if rhs.startswith("getelementptr"):
                # the address arithmetic: its base is compared only where the result is
                todo += [(t, nxt) for t in _VAR_ALL.findall(rhs) if not t.startswith("%struct.")]
                continue
            todo += [(t, nxt) for t in _VAR_ALL.findall(rhs) if not t.startswith("%struct.")]

    starts = []
    for i in added:
        for ln in bl[i][1] if i < len(bl) else ():
            for op in controldeps.delta_operations([("b", [ln])], [0]):
                if op[0] == "branch":
                    starts.append((op[1], line_of(ln)))
                elif op[0] == "load":
                    d = re.match(r"\s*(%[\w.$-]+) = ", ln)
                    starts.append(("__load__", line_of(ln), op[1], op[2], d.group(1) if d else None))
                elif op[0] == "store":
                    if op[1].startswith("%"):
                        starts.append((op[1], line_of(ln)))
                    try:
                        starts += [(d, line_of(ln)) for d in materialize.base_offset(defs, lay, op[2], pset)[2]]
                    except Exception:
                        pass
                else:
                    starts += [(a, line_of(ln)) for a in op[2]]
    for i in sorted(control_deps(bl, added)):
        term = next((ln for ln in reversed(bl[i][1]) if ln.startswith(("br ", "switch "))), "")
        m = re.match(r"(?:br i1|switch \S+) (%[\w.$-]+),", _DBG.sub("", term))
        if m:
            starts.append((m.group(1), line_of(term)))
    for st in starts:
        if st[0] == "__load__":
            todo = []
            load(st[2], st[3], st[1], todo, False, st[4])
            for t, c in todo:
                walk(t, st[1], c)
        else:
            walk(st[0], st[1])
    return out


_VAR_ALL = re.compile(r"%[\w.$-]+")

def control_deps(bl, blocks):
    """The blocks whose branch decides whether any of `blocks` runs, transitively (control dependence:
    X decides B when B post-dominates a successor of X but does not strictly post-dominate X)."""
    succ = controldeps.successors(bl)
    n = len(bl)
    allb = set(range(n))
    pdom = [({b} if not succ[b] else set(allb)) for b in range(n)]
    changed = True
    while changed:
        changed = False
        for b in range(n):
            if not succ[b]:
                continue
            new = {b} | set.intersection(*[pdom[s] for s in succ[b]])
            if new != pdom[b]:
                pdom[b], changed = new, True
    out, todo = set(), list(blocks)
    seen = set()
    while todo:
        b = todo.pop()
        if b in seen:
            continue
        seen.add(b)
        for x in range(n):
            if len(succ[x]) < 2 or (b in pdom[x] and b != x):
                continue
            if any(b in pdom[s] for s in succ[x]):
                if x not in out:
                    out.add(x)
                    todo.append(x)
    return out



def changed_origins(cnd, vul):
    """The origins of the change: those the candidate's unaligned operations and the vulnerable
    version's unaligned operations use a different number of times. A block unaligned only for
    an added slot (a new return value at -O0) repeats the vulnerable version's operations, whose
    origins then cancel."""
    from collections import Counter
    key = lambda o: tuple(sorted(o.items()))
    a, b = Counter(map(key, cnd)), Counter(map(key, vul))
    return [dict(k) for k in sorted(set(a) | set(b), key=str) if a[k] != b[k]]


def determined(carve, plan, rid, off, w, bounds):
    """Why the captured state relates the value at (rid, off) to an object, or None (extent_bound)."""
    eb = extent_bound(carve, plan, rid, off, w, bounds)
    return eb and eb[1]


def extent_bound(carve, plan, rid, off, w, bounds):
    """(bound, why) for the value at (rid, off), or None: a count, length or bound whose captured
    value times the element stride, or which itself, is the measured extent of the object it
    describes; it stays symbolic, assumed at most that extent (in elements where the stride counts).
    The object is the target object for a bound the change compares against the deciding index,
    else the object a pointer word of the same region points to."""
    val = int.from_bytes(carve.region_bytes(rid)[off:off + w], "little")
    ix = plan.get("index") or {}
    stride = int(ix.get("stride") or 0)
    objs = []
    if (rid, off, w) in bounds:
        objs.append((carve.target_region,
                     materialize.object_size(carve) - int(ix.get("array_base_off") or 0)))
    for p_ in carve.regions[rid].get("pointers") or []:
        r2 = int(p_["to_region"])
        size = (materialize.object_size(carve) if r2 == carve.target_region
                else int(carve.regions[r2]["size"]))
        objs.append((r2, size - int(p_["to_off"])))
    for r2, extent in objs:
        if extent <= 0:
            continue
        if val == extent:
            return extent, f"{val} is the measured size of region {r2} in bytes"
        if stride and r2 == carve.target_region and val * stride == extent:
            return extent // stride, f"{val} x stride {stride} = {extent}, the measured extent of region {r2}"
    return None


def used_together(ll, fn, pidx, lidx):
    """Whether F uses pointer argument `pidx` and integer argument `lidx` as one object and its length: both
    reach the same call (memchr(data, '<', length)) or the integer indexes the pointer (data + length), through
    the slots, loads and casts that carry an argument at -O0."""
    if not ll:
        return False
    return (pidx, lidx) in set(materialize.arg_pairs(ll, fn))      # the pointer the length measures
    try:
        params, lines, _t = vp_slice._function(vp_slice.ssa_form(ll), fn)
    except Exception:
        return False
    if max(pidx, lidx) >= len(params):
        return False
    lines = [_DBG.sub("", ln).strip() for ln in lines]

    def derived(v0):
        d, slots = {v0}, set()
        for _ in range(8):
            n0 = len(d) + len(slots)
            for ln in lines:
                m = re.match(r"store [^,]+ (%[\w.$-]+), [^,]+ (%[\w.$-]+)", ln)
                if m and m.group(1) in d:
                    slots.add(m.group(2))
                m = re.match(r"(%[\w.$-]+) = load [^,]+, [^,]+ (%[\w.$-]+)", ln)
                if m and m.group(2) in slots:
                    d.add(m.group(1))
                m = re.match(r"(%[\w.$-]+) = (?:sext|zext|trunc|bitcast|ptrtoint|inttoptr) \S+ (%[\w.$-]+) to", ln)
                if m and m.group(2) in d:
                    d.add(m.group(1))
            if len(d) + len(slots) == n0:
                break
        return d
    dp, dl = derived(params[pidx]), derived(params[lidx])
    for ln in lines:
        ops = set(re.findall(r"%[\w.$-]+", ln.split("=", 1)[-1]))
        if (" call " in " " + ln or ln.startswith("call ")) and ops & dp and ops & dl:
            return True
        m = re.match(r"%[\w.$-]+ = getelementptr (?:inbounds )?[^,]+, \S+ (%[\w.$-]+), (.*)$", ln)
        if m and m.group(1) in dp and set(re.findall(r"%[\w.$-]+", m.group(2))) & dl:
            return True
    return False


def length_bound(carve, plan, idx, val, ll=None, fn=None, pointer=False):
    """(bound, why) for integer argument `idx` whose captured value, or that times the element
    stride, is the measured extent of the object a pointer argument points into: a length that
    stays symbolic, assumed at most that extent. A smaller captured
    value is a length too where F uses the two as one object and its length (used_together: a
    length of 256 beside a 261-byte buffer). With `pointer`, (bound, why, pointer argument, the object's size). Else None."""
    ix = plan.get("index") or {}
    stride = int(ix.get("stride") or 0)
    for a in carve.d.get("args") or []:
        if a.get("kind") != "ptr" or a["index"] == idx or a.get("to_region") is None:
            continue
        r2 = int(a["to_region"])
        if r2 not in carve.regions:
            continue
        size = (materialize.object_size(carve) if r2 == carve.target_region
                else int(carve.regions[r2]["size"]))
        extent = size - int(a.get("to_off") or 0)
        if extent <= 0:
            continue
        got = None
        if val == extent:
            got = extent, f"{val} is the measured extent of region {r2} from argument {a['index']}"
        elif stride and r2 == carve.target_region and val * stride == extent:
            got = extent // stride, (f"{val} x stride {stride} = {extent}, the measured extent of "
                                     f"region {r2} from argument {a['index']}")
        elif 0 <= val < extent and used_together(ll, fn, a["index"], idx):
            got = extent, (f"{val} is within the {extent}-byte extent of region {r2} from argument {a['index']}, "
                           f"which F uses with it as one object and its length")
        if got:
            return got + (a["index"], size) if pointer else got
    return None


_VA_LIST = re.compile(r"%struct\.__va_list(?:_tag)?\*")


def va_list_held(carve, vul_ll, fn):
    """({argument index}, {region}) a function taking a va_list keeps at the captured state: its
    integer arguments and the objects of its pointer arguments into memory the program does not own
    (the format string, the va_list itself), which decide how the va_list is read; varying them
    reads its arguments out of step. Empty when F takes no va_list."""
    m = re.search(r"^define [^\n]*@%s\(([^\n]*)\)[^\n]*\{" % re.escape(fn), vul_ll or "", re.M)
    if not m or not _VA_LIST.search(m.group(1)):
        return set(), set()
    held_args, held_regions = set(), set()
    for a in carve.d.get("args") or []:
        if a.get("kind") == "int":
            held_args.add(a["index"])
        elif a.get("kind") == "ptr" and a.get("to_region") is not None:
            r = carve.regions.get(int(a["to_region"])) or {}
            if not r.get("ownership"):
                held_args.add(a["index"])
                held_regions.add(int(a["to_region"]))
    return held_args, held_regions


def index_bounds(cnd_ll, fn, added, carve, plan):
    """[(region, off, width)] of the captured integers the candidate's added code compares
    against the deciding index; the index is the load the plan names (region, off)."""
    ix = plan.get("index") or {}
    if not ix:
        return []
    ssa = vp_slice.ssa_form(cnd_ll)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    params_ssa, lines, _ = vp_slice._function(ssa, fn)
    bl = controldeps.blocks(lines)
    defs = materialize.defs_of(lines)

    def places(v):
        out = []
        for ty, ptr in controldeps.condition_loads(defs, v, set(params_ssa))[0]:
            m = re.fullmatch(r"i(\d+)", ty)
            if not m:
                continue
            try:
                rid, off = materialize.eval_location(defs, lay, ptr, params_ssa, carve)
            except (RuntimeError, ValueError, KeyError):
                continue
            out.append((rid, off, max(1, int(m.group(1)) // 8)))
        return out

    got = []
    idx = (ix["region"], ix["off"])
    for a, b in controldeps.compares(bl, added):
        pa, pb = places(a), places(b)
        for one, other in ((pa, pb), (pb, pa)):
            if any((r, o) == idx for r, o, _ in one):
                got += [p for p in other if (p[0], p[1]) != idx and p not in got]
    return got


def candidate_reads(carve, plan, vul_ll, changed, fn, sink, deep=True, reads_for=None, domain_args=None):
    """(values, determined, arguments, pointers, origins): what the candidates' changed operations
    read that the harness holds concrete. A captured integer or an integer argument is symbolic over
    its type, or at most the extent of the object it describes where the captured state relates them
    (extent_bound, length_bound); a pointer a condition compares
    that points into a captured object is region base + k over that object's extent where a length argument
    read with it describes the object (the joint rule), and else keeps its captured value (POINTER_HELD). With `deep`,
    the backward slice of the changed region to the entry state (region_slice) adds its sources
    the same way, each under the rule "changed-region slice" with the line it serves; an object
    read at a moving index adds its bytes from there (to its terminator, which is kept, if a
    string), and a load at a dynamic index where the candidate's PoC run read it (`reads_for(c)`, region_slice).
    What decides how a va_list is read stays captured (va_list_held).
    An argument that is an input location of C_vul (`domain_args`) is left as that contract has it; a pointer whose
    length it is moves with it all the same (joint_length).
    The sources the slice cannot make symbolic (call results, unresolved) are origins."""
    values, kept, origins, args, ptrs = [], [], [], [], []
    dom = deciding_bytes(plan)
    excl = excluded_bytes(carve, plan)
    held_args, held_regions = va_list_held(carve, vul_ll, fn)
    va_why = "decides how F's va_list is read (va_list_held)"
    paired = set()                                  # pointer arguments a length argument read here describes
    dargs = set(domain_args or ())                  # arguments C_vul already varies
    dom_len = {}                                    # pointer argument -> the C_vul argument that is its length

    def hold(_tag=None, **k):
        # Where the changed-region slice is what reached this location, the held record says so, with the
        # line of the change it serves, also where va_list_held overrides a source the slice found.
        # Under their own keys, not "rule", so readers that filter determined records on "rule" see no change.
        if not any(all(x.get(n) == v for n, v in k.items()) for x in kept):
            t = ({f"slice_{n}": v for n, v in (_tag or {}).items() if n in ("rule", "line")}
                 if (_tag or {}).get("rule") == RULE_SLICE else {})
            kept.append(dict(k, kind="held", why=va_why, **t))

    def take(o, c, bounds, rule, line=None):
        tag = {"rule": rule, **({"line": line} if line is not None else {})}
        if o["kind"] == "argument":
            if o.get("captured") is None or any(a["index"] == o["index"] for a in args) or o["index"] in dargs:
                return
            if o["index"] in held_args:
                hold(_tag=tag, index=o["index"], captured=int(o["captured"]))
                return
            a = {"index": o["index"], "width": int(o.get("width") or 8),
                 "captured": int(o["captured"]), "by": c, "kind": "free", **tag}
            lb = length_bound(carve, plan, o["index"], int(o["captured"]), vul_ll, fn, pointer=True)
            if lb:
                a.update(kind="bounded", bound=lb[0], bound_why=lb[1], length_of=lb[2], object_size=lb[3])
            else:
                ab = alloc_bound(carve, int(o["captured"]))     # the recording's own allocator summary
                if ab:
                    a.update(kind="bounded", bound=ab[0], bound_why=ab[1])
            args.append(a)
            return
        if o["kind"] == "nullable":
            # the change tests the pointer against null (`if (!box)`), which the captured state
            # never is: its captured value or null, one symbolic byte assumed 0 or 1
            where = ({"arg": o["arg"]} if "arg" in o else {"region": o["region"], "off": o["off"]})
            if o.get("arg") in held_args or o.get("region") in held_regions:
                return
            if any(all(p.get(k) == x for k, x in where.items()) for p in ptrs):
                return
            ptrs.append(dict(where, to_region=o["to_region"], to_off=int(o["to_off"]), extent=1, width=1, by=c,
                             kind="nullable", **(tag if rule == RULE_SLICE else {"rule": RULE_NULL})))
            return
        if o["kind"] == "pointer":
            where = ({"arg": o["arg"]} if "arg" in o else {"region": o["region"], "off": o["off"]})
            if o.get("arg") in held_args or o.get("region") in held_regions or o["to_region"] in held_regions:
                hold(_tag=tag, **({"index": o["arg"]} if "arg" in o else where), captured=int(o["to_off"]))
                return
            if any(all(p.get(k) == x for k, x in where.items()) for p in ptrs):
                return
            r2 = o["to_region"]
            if r2 not in carve.regions:
                return
            ext = (materialize.object_size(carve) if r2 == carve.target_region
                   else int(carve.regions[r2]["size"]))
            ext = max(ext, int(o["to_off"]))
            p = dict(where, to_region=r2, to_off=int(o["to_off"]), extent=ext,
                     width=_offset_width(ext), by=c, kind="offset",
                     **(tag if rule == RULE_SLICE else {"rule": RULE_POINTER}))
            if o.get("arg") in paired:
                ptrs.append(p)
            elif not any(x.get("why") == POINTER_HELD and _at(x, p) for x in kept):
                kept.append(_pointer_held(p))
            return
        if o["kind"] == "scan":
            rid, start = o["region"], int(o["from"])
            if rid not in carve.regions:
                return
            if rid in held_regions:
                hold(_tag=tag, region=rid, off=start, width=0, captured=None)
                return
            if any(p["to_region"] == rid and p["to_off"] == start for p in ptrs):
                start = 0                       # the cursor's base pointer moves: it can start anywhere in it
            raw = carve.region_bytes(rid)
            end = len(raw)
            z = raw[start:].find(0)
            if z > 0 and all(32 <= b < 127 for b in raw[start:start + z]):
                end = start + z                             # a string: its terminator is kept
            for off in range(start, end):
                if (rid, off) in dom or (rid, off) in excl:
                    continue
                take({"kind": "captured", "region": rid, "off": off, "width": 1}, c, bounds, rule, line)
            return
        if o["kind"] != "captured":
            return
        rid, off, w = o["region"], o["off"], o["width"]
        if rid not in carve.regions or off + w > int(carve.regions[rid]["size"]):
            return
        if any((v.get("region"), v.get("off")) == (rid, off) for v in values + kept):
            return
        if rid in held_regions:
            hold(_tag=tag, region=rid, off=off, width=w,
                 captured=int.from_bytes(carve.region_bytes(rid)[off:off + w], "little"))
            return
        val = int.from_bytes(carve.region_bytes(rid)[off:off + w], "little")
        v = {"region": rid, "off": off, "width": w, "captured": val, "by": c}
        eb = extent_bound(carve, plan, rid, off, w, bounds) or alloc_bound(carve, val)
        if eb:
            values.append(dict(v, kind="bounded", bound=eb[0], bound_why=eb[1], **tag))
        else:
            values.append(dict(v, kind="free", **tag))

    todo = []
    for c, rec in changed.items():
        names = {v["name"] for v in rec["introduced"] if v["kind"] == "global"}
        added = controldeps.added_blocks(vul_ll, rec["ll"], fn)
        removed = controldeps.removed_blocks(vul_ll, rec["ll"], fn)
        bounds = set(index_bounds(rec["ll"], fn, added, carve, plan))
        got = changed_origins(slice_origins(rec["ll"], fn, added, carve, plan, sink, names),
                              slice_origins(vul_ll, fn, removed, carve, plan, sink, set()))
        cand_o = slice_origins(rec["ll"], fn, added, carve, plan, sink, names, guards=True)
        # what the candidate's changed code and the branches entering it read is its own dependency,
        # even where the vulnerable version's unaligned blocks read it as often (the counts cancel)
        got += [o for o in cand_o if o["kind"] in ("captured", "argument", "pointer", "nullable") and o not in got]
        todo += [(o, c, bounds, RULE_VALUE, None) for o in got]
        if not deep:
            continue
        # pointers first, so a scan over an object a moved pointer points into covers the object
        for o in sorted(region_slice(rec["ll"], fn, added, carve, plan, sink,
                                       reads=(lambda c=c: reads_for(c)) if reads_for else None), key=lambda o: o["kind"] != "pointer"):
            todo.append((o, c, bounds, RULE_SLICE, o.pop("line", None)))
    # Which pointer arguments have their length among the sources, known before any pointer is taken
    for o, c, bounds, rule, line in todo:
        if o["kind"] == "argument" and o.get("captured") is not None and o["index"] not in held_args:
            lb = length_bound(carve, plan, o["index"], int(o["captured"]), vul_ll, fn, pointer=True)
            if lb:
                paired.add(lb[2])
                if o["index"] in dargs:
                    dom_len.setdefault(lb[2], {"arg": int(o["index"]), "size": int(lb[3])})
    for o, c, bounds, rule, line in todo:
        if rule == RULE_VALUE:
            if o not in origins:
                origins.append(o)
        elif o not in origins and o["kind"] not in ("cvul",):
            origins.append(dict(o, rule=RULE_SLICE, line=line))
        take(o, c, bounds, rule, line)
    kept = [x for x in kept if x.get("why") != POINTER_HELD or not any(_at(x, p) for p in ptrs)]   # null or captured
    # A length whose pointer argument is itself made region base + k: the two describe one object only together, k + length <= its size.
    for a in args:
        p = next((p for p in ptrs if p.get("arg") == a.get("length_of") and p.get("kind") == "offset"), None)
        if p is not None and "object_size" in a:
            S = int(a["object_size"])
            a.update(bound=S, joint={"pointer_arg": p["arg"], "size": S},
                     bound_why=a["bound_why"] + f"; with argument {p['arg']}'s offset k, k + length <= {S}")
    for p in ptrs:
        if (p.get("kind") == "offset" and p.get("arg") in dom_len
                and not any((a.get("joint") or {}).get("pointer_arg") == p["arg"] for a in args)):
            p["joint_length"] = dict(dom_len[p["arg"]])
    return values, kept, args, ptrs, origins


def impact_proposer(target, N, carve_dir, changed, cvul_leaves=None):
    """C_vul's CarveProposer, without an agent, whose plan also names the bytes the candidates'
    changes add to A."""
    import synthesize

    class ImpactProposer(synthesize.CarveProposer):
        records_plan = False
        # C's input plan is C_vul's, so phase 1's width negotiation cannot move it.
        width_fixed = True

        def extend(self, carve, plan):
            plan = cvul_plan(plan, self.cvul_leaves, carve)
            vul_ll = read_text(os.path.join(self.work, "vul.ll"))
            fn, sink = target.function, target.sink_arg or 0
            intro_all = []
            for c, rec in changed.items():
                for v in rec["introduced"]:
                    have = next((x for x in intro_all if x["name"] == v["name"]), None)
                    if have:
                        have["by"].append(c)
                    else:
                        intro_all.append(dict(v, by=[c]))
            ext = os.path.splitext(target.vulnerable)[1] or ".c"

            def reads_for(c):
                # the candidate's PoC run from the carved state (pocreads, its own module), the whole run
                import pocreads
                return pocreads.record(target, carve, self.N or 2, os.path.join(target.directory, "pocreads_" + c),
                                       module=target.path(c + ext), stop_at_fault=False)
            dargs = domain_arguments(self.cvul_leaves)
            values, kept, args, ptrs, origins = candidate_reads(carve, plan, vul_ll, changed, fn, sink,
                                                                reads_for=reads_for, domain_args=dargs)
            # The static marking is the whole marking. Extending the environment for a candidate is the
            # candidate-side agent's work, and own_edit.held_text offers it exactly these held records.
            values, args, held = hold_unbounded(values, args)
            kept = kept + held
            if getattr(self, "cvul_harness", None):
                values, args, ptrs, dep = hold_dependent(values, args, ptrs, self.cvul_harness, carve.target_region)
                kept = kept + dep
                values, args, rep = hold_replayed(values, args, replay_reads(target, carve, self.cvul_harness, values,
                                                                             args, self.work))
                kept = kept + rep
            ptrs, lone = hold_unpaired(args, ptrs)
            kept = kept + lone
            first = next(iter(changed.values()))
            lay = materialize.Layout(materialize.parse_structs(first["ll"])) if intro_all else None
            symbolic = []
            for v in intro_all:
                if v["kind"] != "global" or not v.get("reads"):
                    continue
                v["used_before_defined"] = any(
                    controldeps.used_before_defined(changed[c]["ll"], fn, v["name"]) for c in v["by"])
                if not v["used_before_defined"]:
                    continue                           # defined by the patch first: an observable
                v["symbolic"] = False
                v["why"] = ("internal linkage: no definition outside the module can replace it"
                            if v["linkage"] != "external" else HELD_RULE)
            self.impact = {"values": values, "determined": kept, "origins": origins,
                           "arguments": args, "pointers": ptrs,
                           "contract_arguments": sorted({int(o["index"]) for o in origins
                                                         if o.get("kind") == "argument" and o.get("index") in dargs}),
                           "introduced_variables": introduced_variables(carve, values, args, ptrs),
                           "introduced": intro_all, "introduced_symbolic": symbolic,
                           "new_observables": [v["name"] for v in intro_all
                                               if v["kind"] == "global" and v.get("writes")]}
            return dict(plan, impact=self.impact)

    p = ImpactProposer(target, N, carve_dir)
    p.cvul_leaves = cvul_leaves
    return p


def cvul_plan(plan, leaves, carve):
    """The plan with C_vul's deciding bytes where C_vul's harness took them from the probe (its
    leaves are region bytes the analysis's plan does not name, such as fields of a buffer structure), so C's draft is the one C_vul's agent edit applies to and a location C_vul
    already varies is never added twice. Else the plan as analysed."""
    parts = (leaves or {}).get("parts") or []
    if not parts or any(p_.get("kind") != "region" for p_ in parts) or plan.get("parts") == parts:
        return plan
    pick = [(p_["region"], int(p_["off"])) for p_ in parts]
    import synthesize
    base = {k: v for k, v in plan.items()
            if k in ("layout", "oracle", "sink_local", "reads_through", "local_size", "global_bytes")}
    return synthesize.probed_plan(base, carve, pick, int(plan.get("n") or len(pick)))


def introduced_variables(carve, values, args, ptrs):
    """The extension record's account of the locations a candidate's contract makes symbolic,
    each with its rule, its range and the captured value the range keeps."""
    out = []
    for v in values:
        g = (carve.regions.get(v["region"]) or {}).get("global_name")
        out.append({"name": f"region {v['region']} offset {v['off']}" + (f" ({g})" if g else ""),
                    "rule": v.get("rule", RULE_VALUE), "width": v["width"], "captured": v["captured"], "by": v["by"],
                    **({"range": f"0..{v['bound']}", "assume": v["bound_why"]} if "bound" in v
                       else {"range": f"0..2^{8 * v['width']}-1"})})
    for a in args:
        nm = (carve.arg(a["index"]) or {}).get("name")
        out.append({"name": f"argument {a['index']}" + (f" ({nm})" if nm else ""), "rule": a.get("rule", RULE_VALUE),
                    "width": a["width"], "captured": a["captured"], "by": a["by"],
                    **({"range": f"0..{a['bound']}", "assume": a["bound_why"]} if "bound" in a
                       else {"range": f"0..2^{8 * a['width']}-1"})})
    for p in ptrs:
        if "arg" in p:
            nm = (carve.arg(p["arg"]) or {}).get("name")
            where = f"argument {p['arg']}" + (f" ({nm})" if nm else "")
        else:
            where = f"pointer word region {p['region']} offset {p['off']}"
        out.append({"name": where, "rule": p["rule"], "width": p["width"],
                    "range": (f"region {p['to_region']} + {p['to_off']} or null" if p.get("kind") == "nullable"
                              else f"region {p['to_region']} + k, k in 0..{p['extent']}"),
                    "captured": p["to_off"], "by": p["by"],
                    **({"assume": f"with argument {p['joint_length']['arg']}, an input location of C_vul, as its "
                                  f"length, k + length <= {p['joint_length']['size']}"}
                       if p.get("joint_length") else {})})
    for x, src in zip(out, list(values) + list(args) + list(ptrs)):
        if src.get("line") is not None:
            x["line"] = src["line"]
    return out


def carry_agent_parts(target, cvul, keep):
    """C's harness is the CarveProposer's draft with the impact values; the admitted C_vul harness can be the agent's
    edit of its own draft (harness_<t>_agent.diff, written by synthesize). That edit is applied to C's harness too,
    so every candidate is judged on H extended by its change, never on H rebuilt without the agent's parts.
    Returns (hunks applied, None) or (0, why it could not be applied)."""
    name = (cvul.get("harness") or {}).get("name") or ""
    d = os.path.join(L.WORK, f"harness_{target.name}_agent.diff")
    if not name.endswith("_agent.c") or not os.path.exists(d):
        return 0, None
    text = read_text(d)
    hunks = text.count("\n@@ ")
    if not hunks:
        return 0, None
    before = read_text(keep)
    # the impact tail is not in C_vul's draft: the edit applies without it, and it ends the edited setup
    plain, tail = materialize.split_impact_tail(before)
    if tail:
        from engine import write_text
        write_text(keep, plain)
    r = subprocess.run(["patch", "--dry-run", "--no-backup-if-mismatch", "-r", "-", "-s", keep, d],
                       capture_output=True, text=True)
    if r.returncode and header_hunks_restored(keep, text):
        print("[1] C: the draft's leading comment differs from the one C_vul's agent edit was made on; "
              "restored from the edit's own context so the edit applies")
    r = subprocess.run(["patch", "--no-backup-if-mismatch", "-r", "-", "-s", keep, d], capture_output=True, text=True)
    if r.returncode:
        return 0, (r.stdout + r.stderr).strip()[:300] or f"patch exit {r.returncode}"
    if tail:
        from engine import write_text
        write_text(keep, materialize.insert_impact_tail(read_text(keep), tail))
    CARRIED_STUBS[:] = recheck_carried_stubs(target, before, keep)
    return hunks, None


CARRIED_STUBS = []


def header_hunks_restored(keep, diff_text):
    """Where a hunk of C_vul's agent edit lies wholly in the harness's leading comment (the draft's
    reason line, worded by another version of the tool), that comment is put back as the edit saw it, so the hunk
    (the agent's notes and its vp_poc line) applies. True where something was restored."""
    lines = read_text(keep).split("\n")
    first = next((i for i, ln in enumerate(lines) if ln.strip() and not ln.lstrip().startswith(("/*", "*"))), None)
    if not first:
        return False
    end = first - 1                                    # the last line of the leading comment
    done = False
    for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@[^\n]*\n((?:[ +\\-][^\n]*\n?)*)", diff_text, re.M):
        start, n = int(m.group(1)) - 1, int(m.group(2) or 1)
        old = [ln[1:] for ln in m.group(3).split("\n") if ln[:1] in (" ", "-")]
        if start < 0 or start > end or len(old) != n or start + n > len(lines):
            continue
        # past the comment the hunk's context must already match: only the comment is put back
        if any(lines[start + i] != old[i] for i in range(n) if start + i > end):
            continue
        lines[start:start + n] = old
        done = True
    if done:
        from engine import write_text
        write_text(keep, "\n".join(lines))
    return done


def recheck_carried_stubs(target, before, keep):
    """The carried agent stubs under the plan-first C2 (harness_check.stub_plan_check; a missing plan entry is not
    held against a harness admitted before the plan existed): a stub that fixes or forces an influencing callee's
    value, or constrains it without evidence, is replaced by an unconstrained symbolic stub of the same prototype,
    so the value stays symbolic; what it fills is left to the candidate-side agent (ENVIRONMENT_INCOMPLETE)."""
    import harness_check as hc
    from engine import write_text
    text = read_text(keep)
    try:
        import materialize
        carve = materialize.Carve.load(target.directory)
    except Exception:
        carve = None
    rec = []
    fails = hc.stub_plan_check(target, before, text, hc.influence_for(target, carve, os.path.dirname(keep)),
                               record=rec, carve=carve)
    out = []
    for x in rec:
        nm = x["callee"]
        sub = [f for f in (x.get("failures") or []) if "no VP_STUB_PLAN entry" not in f]
        if not sub:
            continue
        body = hc.function_text(text, nm) or ""
        if "{" not in body:
            continue
        head = body[:body.index("{")]
        void = re.match(r"\s*(static\s+)?(inline\s+)?void\s+\w", hc._strip_comments(head)) is not None
        m = re.match(r"\s*((?:static\s+|inline\s+)*)(.*?)\b%s\s*\(" % re.escape(nm), hc._strip_comments(head), re.S)
        rtype = (m.group(2).strip() if m else "int") or "int"
        repl = head + ("{\n}\n" if void else
                       "{\n  /* plan-first C2: the carried stub was refused (%s); its value stays unconstrained symbolic */\n"
                       "  %s vp_r;\n  klee_make_symbolic(&vp_r, sizeof vp_r, \"vp_unconstrained_%s\");\n  return vp_r;\n}\n"
                       % (sub[0][:120].replace("*/", "* /"), rtype, nm))
        text = text.replace(body, repl, 1)
        out.append({"callee": nm, "refused": sub[0][:300], "replaced_by": "unconstrained symbolic"})
    if out:
        write_text(keep, text)
        for o in out:
            print(f"[1] C: the carried stub {o['callee']} was refused under the plan-first C2 and replaced by an "
                  f"unconstrained symbolic stub ({o['refused'][:160]})")
    return out


def claim_differs(c, cvul):
    """What of C_vul's claim C changes; empty when M and the target object are the same."""
    out = [k for k in CLAIM if c.get(k) != cvul.get(k)]
    so, sv = c.get("sink_object") or {}, cvul.get("sink_object") or {}
    out += [f"sink_object.{k}" for k in SINK_CLAIM if so.get(k) != sv.get(k)]
    return out


def carve_for(target, rules):
    """(carve dir, record): C_vul's carve where its criteria hold every impact rule, else the
    runner's host re-capture in <target>/impact_carve where its criteria do; else (None, the
    uncovered rules), since a byte the patches read is never left to a default."""
    cdir = materialize.carve_dir(target)
    criteria = json.loads(read_text(os.path.join(cdir, "carve.json"))).get("criteria")
    if criteria is None:
        return cdir, {"carve": "C_vul's", "why": "the carve is not criteria-directed"}
    missing = [r for r in rules if not carvecrit.rule_covered(r, criteria)]
    if not missing:
        return cdir, {"carve": "C_vul's", "why": "every impact rule is within C_vul's criteria"}
    idir = os.path.join(target.directory, IMPACT_CARVE)
    if os.path.exists(os.path.join(idir, "carve.json")):
        icrit = json.loads(read_text(os.path.join(idir, "carve.json"))).get("criteria") or []
        still = [r for r in missing if not carvecrit.rule_covered(r, icrit)]
        if not still:
            return idir, {"carve": IMPACT_CARVE, "rules_added": len(missing)}
        missing = still
    return None, {"carve": None, "uncovered_rules": missing}


def carve_carries_domain(target, cdir, N):
    """Whether C_vul's gated domain plan for width N (domain_gate.load_width) can be laid on the carve in `cdir`:
    (True, []) where it can or there is no such plan, else (False, the gate's D1 lines). The impact carve is a
    re-capture along the impact criteria and records no calls, so a plan naming a callee's return bytes does not
    fit it."""
    import domain_gate as DG
    gated = DG.load_width(target, N)
    if not gated:
        return True, []
    try:
        carve = materialize.Carve(json.loads(read_text(os.path.join(cdir, "carve.json"))), cdir)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return False, [f"the carve at {cdir} could not be read: {type(e).__name__}: {str(e)[:120]}"]
    bad = sorted(set(DG.d1(carve, [tuple(l) for l in gated["locs"]])))
    return not bad, bad


def main():
    N = int(sys.argv[1])
    cands = [c for c in sys.argv[2].split(",") if c]
    t0 = time.time()
    target = targetspec.TARGETS[targetspec.default_target()]
    cvul_path = contract_mod.contract_path(target, N)
    if not os.path.exists(cvul_path):
        sys.exit(f"no contract C_vul for N={N}; derive it first")
    cvul = json.loads(read_text(cvul_path))
    if not cvul.get("admitted"):
        sys.exit("C_vul was refused, so there is nothing to extend")
    own = cands[0] if len(cands) == 1 else None
    cpath = contract_mod.impact_contract_path(target, N, own)
    work = os.path.join(L.WORK, f"impact_{target.name}_N{N}" + (f"_{own}" if own else "")
                        + ("_sink" if engine.sink_mode() else ""))
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    record = {"extends": os.path.basename(cvul_path), "extends_digest": sha16(cvul_path),
              "candidates": {}, "held_rule": HELD_RULE_VERSION}

    def write(c, signal=None, detail=""):
        c = dict(c, impact_extension=record)
        if signal:
            c.update(admitted=False, refusal={"signal": signal, "detail": detail})
            print(f"[1] C: contract C not admitted: {signal}  ({detail[:300]})")
        contract_mod.write_contract(c, cpath)
        return 2 if signal else 0

    vul_ll, per = candidate_impact(target, cands, work)
    changed = {c: r for c, r in per.items() if "error" not in r and not r["unchanged"]}
    record["candidates"] = {c: {k: v for k, v in rec.items() if k not in ("ll", "rules")}
                            for c, rec in per.items()}
    for c, r in per.items():
        if r.get("unchanged"):
            print(f"[1] C: {c}: unchanged program")
    intro = {c: r["introduced"] for c, r in changed.items() if r["introduced"]}
    if intro:
        print(f"[1] C: variables the patches introduce, with no counterpart in the vulnerable "
              f"version: " + "; ".join(f"{c}: " + ", ".join(f"{v['kind']} {v['name']}" for v in vs)
                                       for c, vs in intro.items()))
    if not changed or materialize.carve_dir(target) is None:
        record["same_as_C_vul"] = True
        print("[1] C: " + ("no candidate changes the function" if not changed else
                           "C_vul was not derived from a carve") + ", so C is C_vul")
        return write(dict(cvul))
    rules = carvecrit.dedup([r for rec in changed.values() for r in rec["rules"]])
    cdir, record["carve"] = carve_for(target, rules)
    if cdir is None:
        # what lies outside the carve stays a null frontier; the values the changed code
        # reads inside it are still made symbolic (recorded, an open question)
        cdir = materialize.carve_dir(target)
        record["carve"]["carve"] = "C_vul's, impact rules uncovered"
    elif cdir != materialize.carve_dir(target):
        # C's domain is C_vul's; where the re-captured impact carve cannot hold its locations, C is built
        # on C_vul's carve, as when the impact rules are uncovered, and the record names the cause
        _ok, _why = carve_carries_domain(target, cdir, N)
        if not _ok:
            print(f"[1] C: the impact carve cannot carry C_vul's domain ({_why[0]}"
                  + (f"; {len(_why) - 1} more" if len(_why) > 1 else "") + "): C is built on C_vul's carve, the "
                  f"impact rules outside it uncovered")
            record["carve"] = {"carve": "C_vul's, the impact carve cannot carry the domain", "why": _why,
                               "impact_carve_rules_added": (record["carve"] or {}).get("rules_added")}
            cdir = materialize.carve_dir(target)
    prop = impact_proposer(target, N, cdir, changed, cvul.get("leaves"))
    prop.work = work
    hname = (cvul.get("harness") or {}).get("name")
    if hname and os.path.exists(os.path.join(L.WORK, hname)):
        prop.cvul_harness = read_text(os.path.join(L.WORK, hname))
    hdir = os.path.join(work, "harness")
    os.makedirs(hdir)
    try:
        h = prop.propose(0, None, None, hdir)
    except Exception as e:
        # The fault is named with its type and its innermost frame
        _tb = traceback.extract_tb(sys.exc_info()[2])[-1]
        return write(dict(cvul), "IMPACT_NOT_EXTENDED",
                     f"the harness could not be materialized: {type(e).__name__}: {str(e)[:160]} "
                     f"(at {os.path.basename(_tb.filename)}:{_tb.lineno})")
    if not os.path.exists(h):
        return write(dict(cvul), "IMPACT_NOT_EXTENDED", "the harness could not be materialized")
    record["impact"] = imp = prop.impact
    print(f"[1] C: carve: {record['carve']['carve']}; slicing {len(changed)} candidates' changed operations: "
          f"{len(imp['values'])} captured value(s) made symbolic, {len(imp['determined'])} held, "
          f"{len(imp['arguments'])} argument(s) and {len(imp['pointers'])} pointer offset(s) made symbolic")
    for v in imp["values"]:
        print(f"[1] C:   region {v['region']} offset {v['off']} ({v['width']} byte(s), captured {v['captured']}): "
              + (f"symbolic, assumed in [0, {v['bound']}] ({v['bound_why']})" if "bound" in v
                 else "symbolic over its type (a contract from before the constrained-symbolic rule)"))
    for a in imp["arguments"]:
        print(f"[1] C:   argument {a['index']} ({a['width']} byte(s), captured {a['captured']}): read by the "
              + (f"change, symbolic, assumed in [0, {a['bound']}] ({a['bound_why']})" if "bound" in a
                 else f"change, symbolic over its type (a contract from before the constrained-symbolic rule)"))
    for p in imp["pointers"]:
        print(f"[1] C:   " + (f"argument {p['arg']}" if "arg" in p else
                              f"pointer word region {p['region']} offset {p['off']}")
              + (f" (captured region {p['to_region']} + {p['to_off']}): tested against null by the change, "
                 f"its captured value or null ({RULE_NULL})" if p.get("kind") == "nullable" else
                 f" (captured region {p['to_region']} + {p['to_off']}): compared by the change, region "
                 f"{p['to_region']} + k, k in [0, {p['extent']}] ({RULE_POINTER})")
              + (f"; with argument {p['joint_length']['arg']}, an input location of C_vul, as its length, "
                 f"k + length <= {p['joint_length']['size']}" if p.get("joint_length") else ""))
    for i in imp.get("contract_arguments") or []:
        print(f"[1] C:   argument {i}: read by the change, an input location of C_vul; it stays as C_vul has it")
    for v in imp["determined"]:
        where = (f"argument {v['index']}" if "index" in v else
                 f"region {v['region']}" + (f" from offset {v['off']}" if not v.get("width") else f" offset {v['off']}"))
        # A hold that overrode a source the changed-region slice found is an assumption about this
        # candidate's change, not a fact about the vulnerability, so the line it serves is named.
        over = ((f"; the changed-region slice reached it"
                 + (f" for line {v['slice_line']}" if v.get("slice_line") is not None else "")
                 + ", so the change depends on it and this hold is an assumption of the functionality contract")
                if v.get("slice_rule") == RULE_SLICE else "")
        print(f"[1] C:   {where} stays " + ("captured" if v.get("captured") is None else str(v["captured"]))
              + f": {v['why']}{over}")
    for o in imp["origins"]:
        if o.get("rule") == RULE_SLICE and o["kind"] in ("call", "unresolved"):
            print(f"[1] C:   changed-region slice, line {o.get('line')}: "
                  + (f"the result of {o['name']} (a call result: its own value is not made symbolic; the objects its "
                     f"pointer arguments point into are, where it is defined in the module)" if o["kind"] == "call"
                     else f"unresolved: {o.get('why')}"))
            continue
        if o["kind"] == "argument" and (any(a["index"] == o.get("index") for a in imp["arguments"])
                                        or o.get("index") in (imp.get("contract_arguments") or [])):
            continue                                   # made symbolic above, or C_vul's own
        if o["kind"] in ("unresolved", "argument"):
            print(f"[1] C:   {o['kind']}: " + (o.get("why") or f"argument {o['index']} kept at "
                                               f"its captured value {o['captured']}"))
    for v in imp["introduced"]:
        print(f"[1] C:   introduced {v['kind']} {v['name']} ({v['type']})"
              + (": read, symbolic over its type" if v.get("symbolic") else
                 f": read, kept as defined ({v['why']})" if v.get("why") else "")
              + ("; written, a new observable" if v.get("writes") else ""))
    if not imp["values"] and not imp["introduced_symbolic"] and not imp["arguments"] and not imp["pointers"]:
        record["same_as_C_vul"] = True
        print("[1] C: no candidate's change adds a deciding byte, so C is C_vul")
        return write(dict(cvul))
    keep = contract_mod.impact_harness_path(target, own)
    shutil.copy(h, keep)
    n_agent, why = carry_agent_parts(target, cvul, keep)
    if why:
        return write(dict(cvul), "IMPACT_AGENT_PARTS_NOT_CARRIED",
                     f"the agent's edits of C_vul's harness do not apply to C's: {why}")
    if CARRIED_STUBS:
        record["carried_stubs_replaced"] = list(CARRIED_STUBS)
    if n_agent:
        record["agent_parts"] = n_agent
        print(f"[1] C: the agent's edits of C_vul's harness carried into C's ({n_agent} hunk(s))")
    values = 1
    for v in imp["values"]:
        values *= v["bound"] + 1 if "bound" in v else 1 << (8 * v["width"])
    for v in imp["introduced_symbolic"]:
        values *= 1 << (8 * v["size"])
    joint = {a["joint"]["pointer_arg"]: a for a in imp["arguments"] if a.get("joint")}
    for a in imp["arguments"]:
        if not a.get("joint"):
            values *= a["bound"] + 1 if "bound" in a else 1 << (8 * a["width"])   # a length: its assume
    for p in imp["pointers"]:
        if p.get("arg") in joint and p.get("kind") == "offset":
            S = int(joint[p["arg"]]["joint"]["size"])
            values *= (S + 1) * (S + 2) // 2       # k + length <= S over k, length >= 0
        else:
            values *= p["extent"] + 1              # k in [0, extent], its own assume reads only k
    from synthesize import diagnose_contract
    mt = int(os.environ.get("VP_MAX_TIME") or 900)
    spec = os.path.join(work, "spec")
    try:
        c, facts, paths, notes = contract_mod.derive(
            target, keep, N, spec, max_time=mt, base_admission=dict(cvul["domain"], extra_values=values))
        # a derivation its time or memory limit stopped undecided runs once more at the escalated budget
        budget = engine.budget(mt, facts)
        sig0 = None if c.get("admitted") else diagnose_contract(c)[0]
        esc = engine.escalation(facts, mt, sig0)
        if esc:
            lim = engine.escalated_limits(facts)
            _s = engine.escalated_search()         # phase 1 only; phase 2 keeps KLEE's order
            if _s:
                lim["search"] = _s
            print(f"[1] C: {sig0} stopped by {'/'.join(engine.stopped_by(facts))} at {mt}s; derived again at "
                  f"{esc}s, {lim['memory']} MB (the {mt}s run kept in spec_{mt}s)")
            budget.update(base_outcome=sig0)
            shutil.rmtree(f"{spec}_{mt}s", ignore_errors=True)
            os.replace(spec, f"{spec}_{mt}s")
            with engine.limits(lim):
                c, facts, paths, notes = contract_mod.derive(
                    target, keep, N, spec, max_time=esc, base_admission=dict(cvul["domain"], extra_values=values))
            engine.escalated_budget(budget, esc, facts)
    except engine.BuildError as e:
        return write(dict(cvul), "IMPACT_NOT_EXTENDED", f"the harness did not build: {str(e)[:200]}")
    c["exploration_budget"] = budget
    differs = claim_differs(c, cvul)
    if not c.get("admitted"):
        sig, why = diagnose_contract(c)
        return write(c, sig or "IMPACT_NOT_EXTENDED", why or "C was not admitted")
    if differs:
        return write(c, "IMPACT_CLAIM_CHANGED", "C changes " + ", ".join(differs))
    write(c)
    d = c["domain"]
    print(f"[1] C: contract C admitted: {d['paths']} paths, the crash reproduced on "
          f"{c['violation']['paths']} path(s), domain {d.get('inputs')} of {d.get('space')}; "
          f"M and the target object are C_vul's  ({time.time() - t0:.1f}s)")
    return 0






# ----------------------- a variable the change reads is a symbolic object of the harness, not a domain input
PATCH_VARS_ENV = "VP_PATCH_VARS"


def patch_vars_on(env=None):
    """The impacted variables are symbolic objects of the judging harness rather than inputs of the contract's
    domain. Off by default."""
    return (env if env is not None else os.environ).get(PATCH_VARS_ENV) == "1"


def _pv_name(i):
    import ktest
    return "%s%d" % (ktest.PATCH_VAR_PREFIX, int(i))


def patch_var_block(carve, items):
    """The C the judging harness carries for the variables a candidate's change reads: each is a symbolic object of
    its own, constrained as the analysis or the agent's translation bounds it, and written into the location it
    stands for. The objects are projected out of every count (count.input_arrays), so the domain is unchanged.

    `items` are the impact records: {"region", "off"} or {"index"}, with "width", "captured", "bound",
    "bound_why". Placed at the end of vp_harness_setup, where every region is still in scope and every argument is
    already set.

    One symbolic object holds every variable's DELTA, xored into its location, which is the shape the reach widening
    uses (own_edit.reach_code). It is named for replaygen's rule: an object called vp_impact or vp_intro_* is filled
    with zero on a concrete replay and means "the captured state" (replaygen), while
    any other unvalued symbolic object is filled with 0xAA and marks the run unvalued. So a native run xors zero and
    behaves exactly as the candidate's own PoC run did, a KLEE run explores the delta, and one harness text serves
    both with no conditional compilation. own_harness._IMPACT_OBJ counts the object, so impact_zeros extends the PoC
    line by its width. Each assume carries the captured value as an alternative, so the PoC stays in the domain.

    A variable the analysis or the agent could not bound gets no assume and is recorded with bound None, which the
    caller records as an assumption: no location is left symbolic over its whole type without that being stated.
    """
    import materialize, ktest
    tr = carve.d.get("target_region")
    placed = []
    for i, it in enumerate(items or []):
        where = ("arg", int(it["index"])) if "index" in it else \
                (("region", int(it["region"]), int(it["off"])) if "region" in it and "off" in it else None)
        if where is None:
            continue                                    # nothing to write it into
        placed.append((i, it, where, max(1, min(8, int(it.get("width") or 1)))))
    if not placed:
        return "", []
    n = sum(w for _i, _it, _wh, w in placed)
    head = ["", "/* the variables this candidate's change reads. Each is a symbolic object of the harness, not",
            " * an input of the contract's domain: a count projects it out, so the domain stays the vulnerability",
            " * contract's and an input is divergent where some value of these makes this candidate differ.",
            " * one object holding every variable's delta, xored in, as the reach widening does. Named for",
            " * replaygen's rule, a vp_intro_* object is zero on a concrete replay and means the captured state,",
            " * so a native run reproduces the candidate's own PoC run and one text serves both runs. */",
            "    {",
            "    static unsigned char vp_pv[%d];" % n,
            '    vp_make_symbolic(vp_pv, sizeof vp_pv, "%s");' % ktest.PATCH_VAR_PREFIX]
    body, wrote, k = [], [], 0
    for i, it, where, w in placed:
        nm = _pv_name(i)
        mask = (1 << (8 * w)) - 1
        cap = int(it.get("captured") or 0) & mask
        bound, why = it.get("bound"), str(it.get("bound_why") or "")[:110]
        if where[0] == "arg":
            # an integer argument lives in vp_aK as its value cast into the slot, so the delta is xored into the
            # value and the slot rebuilt from it, never memcpy'd over the pointer
            body += ["    { uint64_t vp_d = 0; memcpy(&vp_d, vp_pv + %d, %d);" % (k, w),
                     "      vp_a%d = (void *)(uintptr_t)((uint64_t)(uintptr_t)vp_a%d ^ vp_d);" % (where[1], where[1]),
                     "      uint64_t vp_v = (uint64_t)(uintptr_t)vp_a%d;" % where[1]]
            wrote.append({"name": nm, "argument": where[1], "width": w, "bound": bound, "captured": cap, "at": k})
        else:
            var = materialize._region_var(where[1], tr)
            body.append("    {")
            for j in range(w):
                body.append("      ((unsigned char *)%s)[%d] ^= vp_pv[%d];" % (var, where[2] + j, k + j))
            body.append("      uint64_t vp_v = 0; memcpy(&vp_v, (unsigned char *)%s + %d, %d);"
                        % (var, where[2], w))
            wrote.append({"name": nm, "region": where[1], "off": where[2], "width": w, "bound": bound,
                          "captured": cap, "at": k})
        if bound is None:
            # no bound: the delta is free over the location's width, and the record says so, so the caller states
            # it as an assumption rather than leaving it silent
            body.append("      (void)vp_v; }   /* %s: unbounded, recorded as an assumption */" % nm)
        else:
            # the captured value is an alternative, so the candidate's own PoC run stays inside the domain
            body.append("      klee_assume(((vp_v & %dULL) <= %dULL) | ((vp_v & %dULL) == %dULL)); }   /* %s */"
                        % (mask, int(bound) & mask, mask, cap, why or "the analysis's bound"))
        k += w
    return "\n".join(head + body + ["    }"]) + "\n", wrote


def with_patch_vars(harness_c, block):
    """`block` placed at the end of the harness's setup, after every region and argument is in place."""
    if not block:
        return harness_c
    import re as _re
    m = None
    for m in _re.finditer(r"^void vp_harness_setup\(void\)\s*\n\{", harness_c, _re.M):
        pass
    if m is None:
        raise RuntimeError("the harness has no vp_harness_setup to place the patch variables in")
    depth, i = 0, m.end() - 1
    while i < len(harness_c):
        if harness_c[i] == "{":
            depth += 1
        elif harness_c[i] == "}":
            depth -= 1
            if depth == 0:
                break
        i += 1
    if depth != 0:
        raise RuntimeError("vp_harness_setup's body does not close")
    return harness_c[:i] + block + harness_c[i:]


if __name__ == "__main__":
    sys.exit(main())
