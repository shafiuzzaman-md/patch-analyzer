#!/usr/bin/env python3
"""harness_check.py -- the checks an agent-edited harness passes before derivation.

The analysis writes the draft harness (CarveProposer); the agent may edit it. The PoC run gives the facts and
the checks: C1 the state at F's entry is the carved one except where the carve has none (frontier words), C2
the replayed calls return the recorded results on the PoC path, C3 F, M and the target object are the
analysis's (locked text), and the domain is never narrowed (no klee_assume added, no input location pinned).
C4 (the PoC reproduces natively under ASan, M fails, the PoC input is in the domain) is the derivation's own.
C1 and C2 run one native build of a check copy of the harness: a walker before F dumps the placed state over
the carve's pointer graph, and the replay's vp_rr_ret / vp_rr_out are wrapped to log what they hand back.
"""
from __future__ import annotations
import json
import os, re

HERE = os.path.dirname(os.path.abspath(__file__))

SIGNAL = "HARNESS_CHECK_FAILED"
MAX_ITEMS = 8
PTR = 8


class CheckError(Exception):
    pass


# ------------------------------------------------------------------ static checks (C3, domain lock)
def _strip_comments(text):
    return re.sub(r"/\*.*?\*/|//[^\n]*", " ", text or "", flags=re.S)


def function_text(text, name):
    """The whole definition of `name` (signature through its closing brace), or None."""
    m = re.search(r"(^|\n)([^\n;{}]*\b%s\s*\([^;{]*\)\s*\{)" % re.escape(name), text)
    if not m:
        return None
    k, depth = m.end(), 1
    while k < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[k], 0)
        k += 1
    return text[m.start(2):k]


def _norm(s):
    return " ".join((s or "").split())


_SYM_NAMED = re.compile(r'\b(?:klee|vp)_make_symbolic\s*\(\s*([A-Za-z_]\w*)[^;]*?"([^"]+)"\s*\)', re.S)
_IN_BYTE = re.compile(r"\bvp_in\s*\[\s*(\d+)\s*\]")


def _symbolic_kind(name):
    """Which kind of symbolic location a ktest object's name is."""
    import ktest
    if name in ("vp_input", "vp_sink"):
        return "domain"
    if name in ktest.RECORD_OBJECTS:
        return "carrier"
    if name.startswith(ktest.HAVOC_PREFIX) or name.startswith("vp_stub_"):
        return "stub"
    if name == "vp_impact" or name.startswith("vp_intro_"):
        return "introduced"
    return "other"


def symbolic_census(text, n=None):
    """Every symbolic location of a harness, by kind, and which of them carry a constraint.

    What a missing constraint means depends on the kind. A domain byte with no assume is the domain's extent, not a fault. A stub's output is
    unconstrained by design, since an unknown call result must not be narrowed. An introduced object (a reach
    widening, a patch variable) that carries no assume IS a value symbolic over its type with nothing recorded,
    and is named in "unrecorded".

    {"domain": {"bytes", "constrained", "free"}, "objects": [{"object", "name", "kind", "constrained"}],
     "by_kind": {kind: {"n", "constrained"}}, "unrecorded": [names], "assumes": count}

    The association is textual: an object is constrained where a klee_assume appears between its own
    make_symbolic call and the next one (or the end of the text), which is how all three emitters write it. It
    errs toward reporting, so a name in "unrecorded" is worth reading rather than proof of a defect.
    """
    body = _strip_comments(text or "")
    asm = assumes(text or "")
    idx = {int(m.group(1)) for a in asm for m in _IN_BYTE.finditer(a)}
    calls = list(_SYM_NAMED.finditer(body))
    objects, by_kind, unrecorded = [], {}, []
    for i, m in enumerate(calls):
        var, name = m.group(1), m.group(2)
        end = calls[i + 1].start() if i + 1 < len(calls) else len(body)
        window = body[m.end():end]
        kind = _symbolic_kind(name)
        constrained = ("klee_assume" in window) or (var in " ".join(asm))
        objects.append({"object": var, "name": name, "kind": kind, "constrained": bool(constrained)})
        k = by_kind.setdefault(kind, {"n": 0, "constrained": 0})
        k["n"] += 1
        k["constrained"] += 1 if constrained else 0
        if kind == "introduced" and not constrained:
            unrecorded.append(name)
    out = {"objects": objects, "by_kind": by_kind, "unrecorded": unrecorded, "assumes": len(asm),
           "domain": {"bytes": (int(n) if n else None), "constrained": len(idx),
                      "free": (max(0, int(n) - len(idx)) if n else None)}}
    return out


_DECLARATOR = re.compile(r"\b(?:void|int|_Bool|char|short|long|unsigned|signed|extern|static|inline)\s*\**\s*$")


def assumes(text):
    """The klee_assume statements of a harness, whitespace-normalised.

    A declaration of the intrinsic is not one of them: a match preceded by a type or storage specifier
    is a prototype, and no C call expression can carry one. ')' is not in the lookback, so the cast
    `(void)klee_assume(x)` and the `if (klee_assume) klee_assume(...)` guard keep their call."""
    body = _strip_comments(text)
    out, k = [], 0
    while True:
        m = re.compile(r"\bklee_assume\s*\(").search(body, k)
        if not m:
            return out
        j, depth = m.end(), 1
        while j < len(body) and depth:
            depth += {"(": 1, ")": -1}.get(body[j], 0)
            j += 1
        if not _DECLARATOR.search(body[max(0, m.start() - 48):m.start()]):
            out.append(_norm(body[m.start():j]))
        k = j


def defined_functions(text):
    """Names of the functions a C text defines (file scope)."""
    body = _strip_comments(text)
    return set(re.findall(r"^[ \t]*(?:static\s+|inline\s+|const\s+|unsigned\s+|signed\s+|struct\s+\w+\s*)*"
                          r"[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;{)]*\)\s*\{", body, re.M))


LOCKED_MACROS = ("VP_S", "VP_RZ", "VP_INPUT_LAYOUT", "VP_SINK_OBJECT", "VP_UNDER_KLEE",
                 "VP_BOUND_T", "vp_bounded")             # the bound t is the engine's (bounded.py)
RUNTIME = ("vp_sink_object", "vp_sink_request", "vp_sink_local", "vp_sink_local_push", "vp_sink_local_pop",
           "vp_sink_global", "vp_sink_own_extent", "vp_bound_set",
           "vp_input", "vp_input_size", "vp_track", "vp_untrack_all", "vp_dynamic_bound", "vp_make_symbolic",
           "vp_program_function", "vp_harness_call", "klee_assume", "klee_make_symbolic", "vp_bounded_at")
TARGET_LINE = re.compile(r"\bvp_obj\s*=\s*\(\s*unsigned\s+char\s*\*\s*\)\s*vp_sink_object\s*\(\s*\)\s*;")


_EXTENT_RULE = re.compile(r"vp_domain_rule:\s*(?:(?:length|count|cursor) bound|length within its object|"
                          r"count within its vector)\s*\*/")
_EXTENT_CALL = re.compile(r"\bvp_extent_(?:str|vec)\(vp_p\d*,")


def dropped_extent_bounds(draft_text, agent_text):
    """The draft's length and count bounds (materialize.extent_fields, count_bounds) the agent's harness lacks."""
    a, n = _norm(_strip_comments(agent_text)), _norm(_strip_comments(draft_text))
    lines = {_norm(_strip_comments(l)) for l in draft_text.split("\n") if _EXTENT_RULE.search(l)}
    out = [x for x in sorted(lines) if x and a.count(x) < n.count(x)]
    d = _strip_comments(draft_text)
    for call in sorted(set(_EXTENT_CALL.findall(d))):
        if _strip_comments(agent_text).count(call) < d.count(call):
            out.append("%s ...) in a length callee's leaf" % call)
    return out


TOOL_RULES = ("cursor_rules", "counter_rules", "extent_rules")


def carried_rules(carve):
    """The bounds the analysis recorded for the carve and carried (domain_gate.CARRIED): an offset into the target
    object, a counter that decides the faulting access, the target object's length or count; one per location."""
    import domain_gate
    try:
        rec = domain_gate.carried(carve)
    except Exception:
        return []
    out, seen = [], set()
    for k in TOOL_RULES:
        for r in rec.get(k) or []:
            key = (int(r["region"]), int(r["off"]))
            if key not in seen:
                seen.add(key)
                out.append(r)
    return out


def carried_arg_rules(carve):
    """The analysis's bounds on F's integer arguments that are offsets into a carved object (materialize.
    arg_offset_rules), carried."""
    import domain_gate
    try:
        return list(domain_gate.carried(carve).get("arg_offset_rules") or [])
    except Exception:
        return []


def _poc_value(carve, r):
    """The PoC run's value of a carried rule's location, or None where the carve does not give it."""
    import domain_gate
    rid, off, w = int(r["region"]), int(r["off"]), int(r["width"])
    try:
        return int.from_bytes(bytes(domain_gate.poc_byte(carve, (rid, off + i)) for i in range(w)), "little")
    except Exception:
        return None


def _extent_keys(carve):
    """The locations of the carried extent rules (a length or count of a measured object, the pair extent)."""
    import domain_gate
    try:
        return {(int(r["region"]), int(r["off"])) for r in domain_gate.carried(carve).get("extent_rules") or []}
    except Exception:
        return set()


def effective_rule(carve, r):
    """A carried extent rule at max(its bound, the PoC's own value), so the PoC stays in the domain: where the PoC's
    value is the overflowing length itself, the word is bounded there and not left free over its whole type.
    A cursor or counter rule the PoC's value breaks stays as it is and bounds nothing."""
    if (int(r["region"]), int(r["off"])) not in _extent_keys(carve):
        return r
    val = _poc_value(carve, r)
    if val is not None and val > int(r["max"]):
        return dict(r, max=val, rule="%s, raised to the PoC's value" % r.get("rule", "count"))
    return r


def _bound_lines(carve):
    """{the code of a carried rule's line: (the rule, the line)}, each rule at its effective bound."""
    import materialize
    tr = getattr(carve, "target_region", None)
    out = {}
    for r in carried_rules(carve):
        r = effective_rule(carve, r)
        line = materialize.count_bound_line(r, tr)
        out[_norm(_strip_comments(line))] = (r, line)
    return out


def _code_lines(text):
    return {_norm(_strip_comments(l)) for l in (text or "").split("\n")} - {""}


def without_tool_bounds(carve, draft_text, agent_text):
    """The harness without the carried rules' lines the tool placed (tool_bounds): those the draft does not hold."""
    own = set(_bound_lines(carve)) - _code_lines(draft_text)
    if not own:
        return agent_text
    return "\n".join(l for l in agent_text.split("\n") if _norm(_strip_comments(l)) not in own)


_PLUMB = re.compile(r"\{\s*(uint64_t vp_v|long vp_po)\s*=\s*([^;]*);(.*?)(vp_a(\d+)\s*=\s*\(void \*\)[^;]*;)\s*\}", re.S)


def plumbing_blocks(text):
    """{argument index: (opener, [statements], closer)} for each block that deals input bytes into one of F's integer
    or pointer-offset arguments, `{ uint64_t vp_v = (uint64_t)(<PoC>ULL); if (vp_input_size() > k) ((unsigned char *)
    &vp_v)[b] = vp_in[k]; ... vp_aI = (void *)(uintptr_t)vp_v; }` (materialize writes it; the vp_po form for a pointer
    whose offset the input decides). Comments stripped, statements whitespace-normalised."""
    out = {}
    for m in _PLUMB.finditer(_strip_comments(text or "")):
        stmts = [_norm(x) for x in m.group(3).split(";") if x.strip()]
        out[int(m.group(5))] = (_norm(m.group(1) + " = " + m.group(2)), stmts, _norm(m.group(4)))
    return out


def plumbing_check(draft_text, agent_text):
    """DOMAIN refusals for a draft input location narrowed inside its plumbing block (for example
    `vp_v = vp_v % 201ULL;` between the copies and `vp_a3 = (void *)(uintptr_t)vp_v;`). The block is locked text:
    a statement the draft's block does not hold, or an opener or closer that differs, narrows or moves the value the
    input bytes form by arithmetic, which no evidence check reads; a narrowing is admitted only as a
    klee_assume with its cited VP_RANGE_PLAN line. A block the agent removed is the domain lock's matter, not this."""
    out = []
    d, a = plumbing_blocks(draft_text), plumbing_blocks(agent_text)
    rule = ("a draft input location stays symbolic, and a value the program never gives it is excluded by a "
            "klee_assume with its cited VP_RANGE_PLAN line, not by arithmetic on the copied bytes; restore the block")
    for i in sorted(set(d) & set(a)):
        do, ds, dc = d[i]
        ao, as_, ac = a[i]
        extra = [x for x in as_ if x not in set(ds)]
        if extra:
            out.append(f"DOMAIN: argument {i}'s input bytes are narrowed by `{extra[0][:120]}` inside the lines that copy "
                       f"them (the block from `{do[:60]}` to `{dc[:60]}` is locked text): {rule}")
        elif ao != do or ac != dc:
            out.append(f"DOMAIN: the plumbing of argument {i} differs from the draft's (`{(ao if ao != do else ac)[:100]}` "
                       f"for the draft's `{(do if ao != do else dc)[:100]}`; the block is locked text): {rule}")
    return out


def unparsed_range_note(text):
    """What the range refusal adds when the harness holds a VP_RANGE_PLAN heading whose lines the checks did not read:
    the first such line, quoted, so the agent sees the form that failed rather than a missing block."""
    import evidence as EV
    if not re.search(r"\bVP_RANGE_PLAN\b", text or ""):
        return ""
    bad = EV.unparsed_range_lines(text)
    if not bad:
        return ""
    return (f". The harness has a VP_RANGE_PLAN block, and {len(bad)} of its line(s) start no entry of the three forms; "
            f"the first is `{bad[0][:160]}`: an entry is one line, `<name> (argument K): ...`, with its fields after "
            f"the colon separated by semicolons")


def unstated_ranges(carve, agent_text, locs):
    """F's integer parameters among `locs` (the locations that follow the input) with neither the tool's length
    bound (vp_pair_bound) nor a VP_RANGE_PLAN line."""
    import evidence as EV
    kinds = {int(a["index"]): a.get("kind") for a in (carve.d.get("args") or [])}
    paired = {int(k) for k in re.findall(r"\bvp_pair_bound\(vp_a\d+,[^;]*?\bvp_a(\d+)\)", _strip_comments(agent_text))}
    stated = set(EV.range_plan(agent_text))
    bounded = {int(r["index"]) for r in carried_arg_rules(carve)}       # the tool's own offset bound
    return sorted(x[1] for x in locs if x[0] == "arg" and kinds.get(x[1]) == "int"
                  and x[1] not in paired and x[1] not in stated and x[1] not in bounded)


def tool_bounds(carve, draft_text, locs, agent_text=None):
    """The carried rules that bound a location of `locs` (the bytes the harness makes symbolic) and that the harness
    does not hold: [rule + {"line"}]. The harness is the agent's when given, so a draft's bound the agent removed is
    placed back; each
    rule at its effective bound (effective_rule)."""
    if carve.d.get("split"):
        return []                              # the rules name the regions of the carve before its split
    have, out = _code_lines(agent_text if agent_text is not None else draft_text), []
    for code, (r, line) in sorted(_bound_lines(carve).items()):
        rid, off, w = int(r["region"]), int(r["off"]), int(r["width"])
        if code in have or not any((rid, off + i) in locs for i in range(w)):
            continue
        val = _poc_value(carve, r)
        if val is None or val > int(r["max"]):
            continue                           # a cursor or counter rule the PoC's value breaks
        out.append(dict(r, line=line))
    import materialize
    for r in carried_arg_rules(carve):             # an offset argument the harness makes symbolic
        line = materialize.arg_bound_line(r)
        if ("arg", int(r["index"])) in locs and _norm(_strip_comments(line)) not in have:
            out.append(dict(r, line=line))
    return out


def with_tool_bounds(text, bounds):
    """The harness with each bound's line as the last lines of vp_harness_setup, after every byte is placed."""
    import materialize
    have = _code_lines(text)
    lines = [b["line"] for b in bounds if _norm(_strip_comments(b["line"])) not in have]
    for l in lines:
        var = (re.search(r"\(char \*\)(\w+) \+", l) or re.search(r"\(uintptr_t\)(vp_a\d+)", l)).group(1)
        if not re.search(r"\b%s\b" % var, _strip_comments(text)):
            raise ValueError("the harness names no %s" % var)
    return materialize.insert_impact_tail(text, "\n".join(lines)) if lines else text


_DATA_ROW = re.compile(r"^(0x[0-9a-fA-F]{1,2}\s*,\s*)*(0x[0-9a-fA-F]{1,2}\s*,?)?\s*\}?\s*;?$")
_TABLE_LINE = re.compile(r"^(case\b|default\s*:|\}?\s*break\s*;)")
REWRITE_MIN = 40        # a draft with fewer structural lines is not read for a rewrite


def structural_lines(text):
    """The code lines of a harness that give it its shape: comments, blank lines, the data rows of the carved regions
    and the replay tables' case lines left out, each normalized."""
    out = set()
    for l in _strip_comments(text or "").split("\n"):
        s = _norm(l)
        if not s or _DATA_ROW.match(s) or _TABLE_LINE.match(s):
            continue
        out.add(s)
    return out


def rewrite_counts(draft_text, agent_text):
    """(removed, total): the draft's structural lines and how many the agent's harness no longer holds."""
    dl = structural_lines(draft_text)
    return len(dl - structural_lines(agent_text)), len(dl)


def locked_check(draft_text, agent_text, fn, f_idents=(), draft_closure="", agent_closure=None,
                 after_patches=True, allowed_assume=None, shown=None):
    """C3 and the static domain lock: [failure sentence]; [] passes. `f_idents` are the identifiers of F's
    body (a closure may not redefine them as macros). `after_patches` forbids any added
    klee_assume; removing a draft assume relaxes the domain and is allowed."""
    out = []
    d, a = _strip_comments(draft_text), _strip_comments(agent_text)
    removed, total = rewrite_counts(draft_text, agent_text)
    if total >= REWRITE_MIN and removed * 2 > total:
        out.append(f"C3: the edit removes {removed} of the draft's {total} code lines (the replay tables' cases and the "
                   f"data rows not counted); edit the draft, do not rewrite it, so start from the draft's text and "
                   f"change what the feedback names")
    proto = next((l for l in draft_text.split("\n") if re.match(r"[^#/ ].*\b%s\s*\(.*\)\s*;\s*$" % re.escape(fn), l)), None)
    if proto and _norm(proto) not in {_norm(l) for l in agent_text.split("\n")}:
        out.append(f"C3: the prototype of {fn} differs from the draft's (F is locked)")
    dc, ac = function_text(draft_text, "vp_harness_call"), function_text(agent_text, "vp_harness_call")
    if ac is None:
        out.append("C3: vp_harness_call is missing (the call of F is locked)")
    elif dc is not None and _norm(_strip_comments(dc)) != _norm(_strip_comments(ac)):
        out.append("C3: vp_harness_call differs from the draft's (the call of F is locked)")
    dp, ap = function_text(draft_text, "vp_pair_bound"), function_text(agent_text, "vp_pair_bound")
    if dp is not None and (ap is None or _norm(_strip_comments(dp)) != _norm(_strip_comments(ap))):
        out.append("C3: vp_pair_bound %s; keep the draft's definition verbatim, as THE LOCKED TEXT shows it, since a "
                   "no-op or a missing definition drops the bound that holds a length at most what is left of the "
                   "object its pointer points into; the draft's text is `%s`"
                   % ("is missing" if ap is None else "differs from the draft's", _norm(_strip_comments(dp))))
    for x in dropped_extent_bounds(draft_text, agent_text):
        out.append("C3: the draft's bound `%s` is missing or changed; a length or count holds at most the extent "
                   "of the object it describes, so restore the line" % x[:160])
    # the pre-state of the module's own globals the carve holds goes into the module's storage (vp_bind_global)
    for x in sorted(set(re.findall(r"vp_bind_global\([^;]*\);", d)) - set(re.findall(r"vp_bind_global\([^;]*\);", a))):
        out.append("C3: the draft's `%s` is missing or changed; it writes a carved module global's pre-state into the "
                   "module's own storage, so restore the line" % x[:160])
    # the mark that names a callee called past its recording (vp_rr_past_c) stays in the replay table's fallback
    dr, ar = function_text(d, "vp_rr_ret"), function_text(a, "vp_rr_ret")
    if dr is not None and ar is not None and "vp_rr_past" in dr and "vp_rr_past" not in ar:
        out.append("C3: the past-recording mark is dropped from vp_rr_ret; keep the fallback's call `if (vp_rr_past_c) "
                   "vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();` as the draft has it (it names the callee a run "
                   "calls past its recording)")
    behind = rr_cases_behind(d, a, shown)
    for nm, have, total, missing in dropped_rr_cases(d, a):
        out.append(f"C3: the replay table of {nm} holds {have} of the draft's {total} recorded results (calls "
                   f"{missing} missing): a call past its recording returns a stub's zero and F may return before the "
                   f"reported access; keep every recorded case (a shown line left out is a line removed) or replace "
                   f"the replay by a summary, as the VP_STUB_PLAN asks"
                   + (f"; calls {behind[nm]} lie in the part of the draft the line /* vp_elided S1 ... */ stands for, "
                      f"so keep that line as the last line of your harness and the tool puts them back"
                      if nm in behind else ""))
    if fn in defined_functions(agent_text) or (agent_closure and fn in defined_functions(agent_closure)):
        out.append(f"C3: the harness defines {fn} (F is the program's)")
    n_sink = len(re.findall(r"\bvp_sink_object\s*\(", a))
    d_sink = len(re.findall(r"\bvp_sink_object\s*\(", d))
    if n_sink != d_sink:
        out.append(f"C3: vp_sink_object is called {n_sink} time(s), the draft {d_sink} "
                   f"(the target object is locked)")
    if TARGET_LINE.search(d) and not TARGET_LINE.search(a):
        out.append("C3: the target object line `vp_obj = (unsigned char *)vp_sink_object();` was changed")
    for t, label in ((a, "harness"), (_strip_comments(agent_closure or ""), "closure")):
        for m in re.finditer(r"^\s*#\s*(define|undef)\s+([A-Za-z_]\w*)", t, re.M):
            nm = m.group(2)
            if nm in LOCKED_MACROS or nm == fn or nm.startswith("klee_") or nm in RUNTIME:
                if not (label == "harness" and re.search(r"^\s*#\s*%s\s+%s\b" % (m.group(1), nm), d, re.M)):
                    out.append(f"C3: the {label} #{m.group(1)}s {nm}, which is locked")
    defs = defined_functions(agent_text) | defined_functions(agent_closure or "")
    for nm in sorted(defs & (set(RUNTIME) - {"vp_harness_call"})):
        out.append(f"C3: the harness defines the runtime's {nm}")
    if agent_closure is not None and f_idents:
        dmac = {_norm(m.group(0)) for m in re.finditer(r"^\s*#\s*(?:define|undef)\s+[A-Za-z_]\w*[^\n]*",
                                                       _strip_comments(draft_closure or ""), re.M)}
        for m in re.finditer(r"^\s*#\s*(define|undef)\s+([A-Za-z_]\w*)[^\n]*", _strip_comments(agent_closure), re.M):
            nm = m.group(2)
            if nm in f_idents and _norm(m.group(0)) not in dmac:
                out.append(f"C3: the closure #{m.group(1)}s {nm}, which {fn}'s body uses (F is locked)")
    out += plumbing_check(d, a)                     # the input copies into vp_aK are locked text
    if after_patches:
        extra = [x for x in assumes(agent_text) if x not in set(assumes(draft_text))
                 and not (allowed_assume and allowed_assume(x))]
        if extra:
            out.append("DOMAIN: klee_assume with no evidence from the vulnerable version ("
                       + ", ".join(x[:120] for x in extra[:3])
                       + "); a constraint is admitted only in one of the checked forms: inside the stub that produces "
                       "the value, with its VP_STUB_PLAN entry constraint=<definition|recorded|observed|source> stating "
                       "the values; a VP_RANGE_PLAN over one of F's parameters citing every caller; after a violation away from the reported access, a VP_RANGE_PLAN bound on an input location, <field> (input bytes K-L): assume=<expression over vp_in>; source=<file:line>, ..., with klee_assume(<the same expression>); a relation between two input locations, <fieldA>, <fieldB> (input bytes K-L, P-Q): assume=<expression over those bytes>; source=<file:line>, ..., each field named on a cited line, or between two of F's parameters, <nameA>, <nameB> (arguments I, J): assume=<expression over vp_aI, vp_aJ>; source=<file:line>, ...; a replayed "
                       "result's bound citing the callee's code; or, for a callee whose result is a leaf, an assume "
                       "over that result inside its leaf vprr__<callee> with the leaf's VP_STUB_PLAN entry "
                       "<callee>: constraint=source <file:line>, ...; bound=<name> <relation>, each cited line naming "
                       "<name> (an assume over vp_in bytes elsewhere, as in vp_rr_ret, is not one of these). Each is "
                       "checked against the vulnerable program; the patches may suggest a constraint, never justify one")
    out += [x for x in stub_check(draft_text, agent_text) if x.startswith("C2: the replay")]
    out += m_replay_check(draft_text, agent_text)
    out += calltime_symbolic_check(draft_text, agent_text)
    out += replay_formula_check(draft_text, agent_text)
    out += replay_arg_check(draft_text, agent_text)
    return out


# ---- an allocator stand-in returns a fresh object of the size asked for ----
_ALLOC_NAME = re.compile(r"(?i)(?:alloc|xmalloc|zmalloc|_new|new_)")
# `\)?` admits a call through a parenthesized designator, `(realloc)(p, n)`, which is the only
# spelling available where a macro shadows the name, and is what the generated closure itself uses.
# Without it the tool's own draft fails this check.
_FRESH = re.compile(r"\b(?:malloc|calloc|realloc|reallocarray|aligned_alloc|vp_malloc|vp_calloc|klee_malloc|"
                    r"xmalloc|xcalloc|xzalloc|g_malloc0?|memalign|posix_memalign)\s*\)?\s*\(")
# A name that builds or grows an object and hands it back, beside _ALLOC_NAME's allocators: the string duplicators
# and concatenators, and the grow-in-place family. Kept separate from _ALLOC_NAME, which gates
# alloc_standin_check: that check passes stand-ins these words would make it refuse.
_BUILDER_NAME = re.compile(r"(?i)(?:strdup|strndup|memdup|dynstr|strcat|sdscat|_dup\b|dup_|increase|_grow|grow_|"
                           r"_create|create_|_clone|clone_|_copy|copy_|asprintf|sdsnew)")


def _stood_in(name, texts):
    """The harness or the closure defines `name`, or renames it to a function of its own."""
    for t in texts:
        body = _strip_comments(t or "")
        if name in defined_functions(body) or re.search(r"^[ \t]*#[ \t]*define[ \t]+%s\b" % re.escape(name),
                                                        body, re.M):
            return True
    return False


def stub_builder_check(stubs, ret_is_pointer=True, texts=()):
    """C2: the entry function returns a pointer, and a function that builds or grows an object is left to the
    automatic zero-returning stub. stubs/ir_stubs gives a pointer return `ret ptr null`, so neither version
    allocates and the two returns are in neither window's block list: vp_ret_pair cannot compare them and the run
    ends in RETURN_NOT_OBSERVED. Such a callee decides an observable output, so the agent defines it in
    closure.h, returning a fresh object, as closure_head() already describes. A name the harness or
    the closure (`texts`) defines or renames is its stand-in's, not the stub's."""
    if not ret_is_pointer:
        return []                                  # nothing is returned that a stub could have built
    named = list(dict.fromkeys(                    # a name declared twice is named once
        n for n in (stubs or [])
        if (_BUILDER_NAME.search(n) or _ALLOC_NAME.search(n))
        and n not in RUNTIME and not n.startswith("vp_") and not _stood_in(n, texts)))
    if not named:
        return []
    return ["ADVICE: the function under test returns a pointer, and " + ", ".join(sorted(named)[:6])
            + (" ..." if len(named) > 6 else "")
            + " build or grow an object and are left to a zero-returning stub, so neither version allocates one "
              "and the two returns cannot be compared (RETURN_NOT_OBSERVED). Define the ones whose result the "
              "function returns in closure.h, as a static function returning a fresh object of the size the "
              "program asks for, and nothing more."]


def dead_leaf_advice(*texts):
    """A function the harness or its closure defines under `vprr_<name>` with ONE underscore that nothing in
    them calls. The module's calls to a recorded callee go to its leaf vprr__<callee> (two underscores), and a call
    through a pointer goes to the dispatcher (vp_rr_ret / vp_rr_out), so such a function is never reached and what
    it sets has no effect. Advice, never a failure."""
    body = "\n".join(_strip_comments(t or "") for t in texts)
    dead = []
    for nm in sorted(defined_functions(body)):
        if not nm.startswith("vprr_") or nm.startswith("vprr__"):
            continue
        if len(re.findall(r"\b%s\b" % re.escape(nm), body)) <= 1:      # its own definition and nothing else
            dead.append(nm)
    if not dead:
        return []
    return ["ADVICE: " + ", ".join(dead[:6]) + (" ..." if len(dead) > 6 else "")
            + (" is" if len(dead) == 1 else " are") + " defined and never called, so nothing "
            + ("it sets" if len(dead) == 1 else "they set") + " reaches the run. The module's calls to a recorded "
              "callee go to its leaf vprr__<callee> (two underscores, the callee's own name after them), and a call "
              "through a function pointer is answered by vp_rr_ret and vp_rr_out's case for that site. To change "
              "what a replayed call hands back, edit that leaf or that case; a function under another name is dead code."]


def alloc_standin_check(*texts):
    """C2: a stand-in for an allocator (its name says so and it returns a pointer) returns a fresh object of the
    size asked for, from the allocator itself or another; memory carved out of a fixed object is a smaller object
    than the program allocates."""
    out = []
    # Each text is read on its own, so a fresh allocation in one cannot satisfy a stand-in defined in
    # the other. The message therefore names the file it read: the caller passes the harness
    # first and the closure second.
    where = ("the harness", "the closure")
    for i, t in enumerate(texts):
        body_all = _strip_comments(t or "")
        for nm in sorted(defined_functions(body_all)):
            if not _ALLOC_NAME.search(nm) or nm in RUNTIME or nm.startswith("vp_"):
                continue
            f = function_text(body_all, nm) or ""
            head = f[:f.index("{")] if "{" in f else f
            if not re.search(r"\*\s*%s\s*\(" % re.escape(nm), head):
                continue                                   # not one that returns a pointer
            if _FRESH.search(f):
                continue
            rets = [r.strip() for r in re.findall(r"\breturn\s+([^;]*);", f)]
            # the return that fires the check, not rets[0]: a null return is allowed by the condition
            # itself
            bad = next((r for r in rets if r and r not in ("0", "NULL", "(void *)0")), None)
            if bad is not None:
                out.append(f"C2: the stand-in {nm} in {where[i] if i < len(where) else 'this file'} returns "
                           f"{_norm(bad)[:60]}, memory carved out of an object the "
                           f"harness fixed, not a fresh object of the size asked for; allocate it (malloc of the "
                           f"size) in that same file, so an access past what the program asked for is checked as "
                           f"the program would be")
    return out


# ---- a replayed call's result is its recorded one, a domain byte as it is, or a symbolic value ----
_DOMAIN_SRC = re.compile(r"\bvp_in\b|\bvp_input\s*\(|\bvp_imp\b")


def _tainted(text):
    """The names the harness derives from the domain's bytes (vp_in, vp_input(), vp_imp), to a fixpoint, and the
    pattern that finds any of them."""
    body = _strip_comments(text or "")
    names, pat = set(), _DOMAIN_SRC
    for _ in range(6):
        new = set()
        for m in re.finditer(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*=(?!=)\s*([^;]*);", body):
            if m.group(1) not in names and pat.search(m.group(2)):
                new.add(m.group(1))
        if not new:
            break
        names |= new
        pat = re.compile(_DOMAIN_SRC.pattern + "|" + "|".join(r"\b%s\b" % re.escape(n) for n in sorted(names)))
    return names, pat


def replay_cases(text):
    """{callee: {vp_rr_ret / vp_rr_out: its case body}}, by the callee's index in vp_rr_names."""
    names = (re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', text or "") or [None, ""])[1].split(",")
    out = {}
    for fn in ("vp_rr_ret", "vp_rr_out"):
        b = _strip_comments(function_text(text or "", fn) or "")
        for m in re.finditer(r"\bcase\s+(\d+)\s*:\s*switch\s*\(\s*k\s*\)\s*\{", b):
            depth, j = 1, m.end()
            while j < len(b) and depth:
                depth += {"{": 1, "}": -1}.get(b[j], 0)
                j += 1
            i = int(m.group(1))
            nm = names[i] if i < len(names) and names[i] else f"replayed call {i}"
            out.setdefault(nm, {})[fn] = b[m.end():j - 1]
    return out


def _outer_cases(body):
    """([(label, text)] of the top-level arms of the first `switch (c)` in `body`, the text outside that switch), or
    ([], body) without one. A label is the arm's number or "default"."""
    m = re.search(r"\bswitch\s*\(\s*c\s*\)\s*\{", body)
    if not m:
        return [], body
    depth, j = 1, m.end()
    while j < len(body) and depth:
        depth += {"{": 1, "}": -1}.get(body[j], 0)
        j += 1
    inner, arms, depth, cur, start = body[m.end():j - 1], [], 0, None, 0
    for t in re.finditer(r"[{}]|\bcase\s+(\d+)\s*:|\bdefault\s*:", inner):
        if t.group(0) in "{}":
            depth += 1 if t.group(0) == "{" else -1
        elif depth == 0:
            if cur is not None:
                arms.append((cur, inner[start:t.start()]))
            cur, start = (t.group(1) if t.group(1) is not None else "default"), t.end()
    if cur is not None:
        arms.append((cur, inner[start:]))
    return arms, body[:m.start()] + body[j:]


def arg_check_cases(text):
    """({callee: its vp_rr_arg arm}, the function outside its switch over callees, H's vp_rr_names), by the callee's
    index in vp_rr_names; ({}, None, names) where H defines no vp_rr_arg."""
    names = (re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', text or "") or [None, ""])[1].split(",")
    fn = function_text(text or "", "vp_rr_arg")
    if fn is None:
        return {}, None, names
    arms, rest = _outer_cases(_strip_comments(fn))
    out = {}
    for lbl, body in arms:
        if lbl == "default":
            rest += " default: " + body
        else:
            i = int(lbl)
            out[names[i] if i < len(names) and names[i] else f"replayed call {i}"] = body
    return out, rest, names


def replay_arg_check(draft_text, agent_text):
    """C2: the argument check of a call the edited H still replays is the draft's. A replayed result answers
    only the call whose arguments it was recorded with; an edit that removes or changes the check
    (`case 0: return;`) hands F that result for other arguments, unmarked."""
    dcase, dskel, _dn = arg_check_cases(draft_text)
    acase, askel, anames = arg_check_cases(agent_text)
    still = [nm for nm in dcase if nm in anames]
    if not still:
        return []                              # nothing the draft checks is replayed any more
    out = []
    if re.search(r"\bvp_rr_mismatch\s*\(\s*(?:void)?\s*\)\s*\{", _strip_comments(agent_text)):
        out.append("C2: the harness defines vp_rr_mismatch, the runtime's mark of a replayed call given other "
                   "arguments, so no such call would be marked; remove the definition")
    how = ("A replayed result answers only the arguments it was recorded with. Where F calls {nm} with other "
           "arguments, do not hand it the recording: where the module defines {nm} or it is the allocator, drop {nm} "
           "from vp_rr_names (with its cases) so F runs {nm}'s own code; otherwise keep it in vp_rr_names and make "
           "its replay a stub that returns symbolic outputs under a VP_STUB_PLAN entry. A path on which a replayed {nm} still gets other arguments is reported unexplored, not judged")
    for nm in still:
        body = dcase[nm]
        if nm not in acase:
            out.append(f"C2: vp_rr_arg no longer checks the arguments of the replayed call {nm}; restore its case "
                       f"as the draft has it. " + how.format(nm=nm))
        elif _norm(acase[nm]) != _norm(body):
            out.append(f"C2: vp_rr_arg's check of the replayed call {nm} differs from the draft's "
                       f"(`{_norm(acase[nm])[:60]}`); restore it. " + how.format(nm=nm))
    if askel is not None and _norm(askel) != _norm(dskel):
        out.append("C2: vp_rr_arg compares a replayed call's arguments otherwise than the draft does; the comparison "
                   "and its vp_rr_mismatch call are the tool's, so restore them")
    return out


def changed_replays(draft_text, agent_text):
    """{callee: the agent's case text} where the agent's replay of the callee differs from the draft's."""
    d, a = replay_cases(draft_text), replay_cases(agent_text)
    return {nm: "\n".join(v.values()) for nm, v in a.items()
            if any(_norm(v.get(f) or "") != _norm((d.get(nm) or {}).get(f) or "") for f in v)}


_CAST_TYPE = (r"(?:(?:unsigned|signed|char|short|int|long|void|const|volatile|u?int\d+_t|s?size_t|u?intptr_t"
              r"|struct\s+\w+|\*)\s*)+")


def replay_formula_check(draft_text, agent_text):
    """C2: where the agent changes a replayed call's result, it may be the recorded value, a domain byte copied
    as it is (the callee-return rule), or a symbolic value; a result computed from the domain's bytes (arithmetic,
    a branch on them) is a relation the callee does not have."""
    out = []
    _names, pat = _tainted(agent_text)
    plain = re.compile(r"^\s*(?:return\s+|[\w\[\]\.>\-\*\s()]+=\s*)(?:\(\s*[\w\s\*]+\)\s*)*"
                       r"(?:%s)(?:\s*\[[^\]]*\])?\s*$" % pat.pattern)
    paren = re.compile(r"^\s*(?:return\s+|[\w\[\]\.>\-\*\s()]+=\s*)(?:\(\s*%s\)\s*|[(\s])*"
                       r"(?:%s)(?:\s*\[[^\]]*\])?[)\s]*$" % (_CAST_TYPE, pat.pattern))
    copy = re.compile(r"^\s*(?:memcpy|memmove)\s*\([^,]+,\s*\(?[^,]*(?:%s)[^,]*,\s*[^,]+\)\s*$" % pat.pattern)
    for nm, body in sorted(changed_replays(draft_text, agent_text).items()):
        conds = re.findall(r"\b(?:if|while|switch)\s*\(([^)]*)\)", body) + re.findall(r"([^;?{}]*)\?", body)
        bad = [c for c in conds if pat.search(c)]
        if not bad:
            stmts = [s for s in re.split(r"[;{}]", re.sub(r"\b(?:if|while|switch)\s*\([^)]*\)", "", body))
                     if pat.search(s) and not re.search(r"\b(?:klee_make_symbolic|vp_make_symbolic)\s*\(", s)]
            bad = [s for s in stmts if not plain.match(s) and not paren.match(s) and not copy.match(s)]
        if bad:
            out.append(f"C2: the replay of {nm} computes its result from the domain's bytes ({_norm(bad[0])[:80]}); "
                       f"a replayed call returns its recorded result, a domain byte as it is, or a symbolic value. "
                       f"To bound a symbolic result, cite the callee's code that bounds it: a VP_STUB_PLAN entry "
                       f"constraint=source <file:line>, ...; bound=<output> <= <expression> (see read_source)")
    return out


def replay_bound_check(target, draft_text, agent_text, plan):
    """(failures, records, {callee}): a klee_assume in a replayed call's changed case bounds its result, allowed
    where the plan cites the callee's code that bounds it (evidence.check_source_cites)."""
    import evidence as EV
    fails, recs, ok = [], [], set()
    for nm, body in sorted(changed_replays(draft_text, agent_text).items()):
        if not assumes(body):
            continue
        e = plan.get(nm) or {}
        cons, bound = e.get("constraint") or "", e.get("bound") or ""
        if "source" not in cons.lower() or not bound:
            fails.append(f"C2: the replay of {nm} bounds its result with klee_assume; state the callee's code that "
                         f"bounds it in its VP_STUB_PLAN entry as constraint=source <file:line>, ...; "
                         f"bound=<output> <relation> (see read_source)")
            continue
        name = (re.match(r"\s*([A-Za-z_][\w\.\->\[\]]*)", bound) or [None, ""])[1]
        good, why, cites = EV.check_source_cites(target, EV._CITE.findall(cons), name) if target is not None \
            else (False, "no task to read the program from", [])
        recs.append({"callee": nm, "bound": bound, "ok": good, "why": why, "cites": cites})
        if good:
            ok.add(nm)
        else:
            fails.append(f"C2: the replay of {nm} bounds {bound}, but its citation does not hold ({why})")
    return fails, recs, ok


def leaf_bound_check(target, draft_text, agent_text, plan):
    """(failures, records, {assume}): an assume over a return leaf's result inside its leaf vprr__<callee>, beyond the
    draft's own, admitted where the leaf's VP_STUB_PLAN entry cites the program's code that bounds it:
    constraint=source <file:line>, ...; bound=<name> <relation>, each cited line naming <name> (evidence.py), as a
    replayed result's bound is (replay_bound_check). An assume over vp_in bytes anywhere else stays refused."""
    import evidence as EV
    import stubs as _st
    fails, recs, ok = [], [], set()
    for m in re.finditer(r"\b" + _st.RR_DEFINED + r"([A-Za-z_]\w*)\s*\([^)]*\)\s*\{", _strip_comments(agent_text or "")):
        g = m.group(1)
        mine = assumes(function_text(agent_text, _st.RR_DEFINED + g) or "")
        have = set(assumes(function_text(draft_text or "", _st.RR_DEFINED + g) or ""))
        added = [x for x in mine if x not in have]
        if not added:
            continue
        e = plan.get(g) or plan.get(_st.RR_DEFINED + g) or {}
        cons, bound = e.get("constraint") or "", e.get("bound") or ""
        if "source" not in cons.lower() or not bound:
            fails.append(f"DOMAIN: the leaf {g} bounds its result with klee_assume; state the code that bounds it in "
                         f"its VP_STUB_PLAN entry as {g}: constraint=source <file:line>, ...; bound=<name> <relation>")
            continue
        name = (re.match(r"\s*([A-Za-z_][\w\.\->\[\]]*)", bound) or [None, ""])[1]
        good, why, cites = EV.check_source_cites(target, EV._CITE.findall(cons), name) if target is not None \
            else (False, "no task to read the program from", [])
        if not good and target is not None:
            # a bound on the callee's result cited at its return statements
            g2, w2, c2 = EV.check_return_cites(target, EV._CITE.findall(cons), g, bound)
            if g2 or " is not a return of " not in w2:
                good, why, cites = g2, w2, c2
        recs.append({"callee": g, "bound": bound, "ok": good, "why": why, "cites": cites, "leaf": True})
        if good:
            ok |= set(added)
        else:
            fails.append(f"DOMAIN: the leaf {g} bounds {bound}, but its citation does not hold ({why})")
    return fails, recs, ok


def dead_input_reads(text, n):
    """DOMAIN failures for input code the run never executes: a guard `vp_input_size() > k` (or >= k+1) with k >= n,
    or vp_input()[k] with k >= n. The input is the task's n bytes whatever VP_N the harness defines."""
    body, out = _strip_comments(text), []
    for m in re.finditer(r"\bvp_input_size\s*\(\s*\)\s*(>=|>)\s*(\d+)", body):
        k = int(m.group(2)) - (1 if m.group(1) == ">=" else 0)
        if k >= n:
            out.append(m.group(0))
    out += [m.group(0) for m in re.finditer(r"\bvp_input\s*\(\s*\)\s*\[\s*(\d+)\s*\]", body)
            if int(m.group(1)) >= n]
    if not out:
        return []
    return [f"DOMAIN: the input is {n} byte(s), the task's N: vp_input_size() returns {n} whatever VP_N the harness "
            f"defines, so code under `{out[0]}` never runs and what it would make symbolic keeps its PoC value"
            + (f" ({len(out)} such place(s))" if len(out) > 1 else "")]


def stub_assumes(agent_text, plan_rec):
    """The assumes inside the stubs whose stated constraint the evidence of the vulnerable version supports
    (stub_plan_check's constraint_evidence: the callee's definition, its recorded or observed results, its source):
    the constraint is the program's, so the domain lock admits it (the vulnerability domain is the
    vulnerable version's; a patch may suggest a constraint, the vulnerable version decides it)."""
    out = set()
    for rec in plan_rec or []:
        ce = rec.get("constraint_evidence") or {}
        if rec.get("kind") != "stub" or not ce.get("ok") or rec.get("failures"):
            continue
        body = function_text(agent_text, rec["callee"]) or ""
        out |= set(assumes(body))
    return out


def evidence_allows(rng_ok, rep_assumes, state=()):
    """The predicate locked_check asks of an added assume: one in a replayed call's case whose bound is cited, one in a
    stub whose constraint the vulnerable version's evidence supports (stub_assumes), or one over a single argument vp_aK
    whose range plan holds, every literal in it among the stated values. `state`: the expressions of the accepted
    bounds on input locations (evidence.check_state_plan); klee_assume(<expression>) is let through as written."""
    import evidence as EV
    bare = lambda s: re.sub(r"\s+", "", s)
    st = {bare(f"klee_assume({e})") for e in state}

    def allowed(x):
        if x in rep_assumes or bare(x) in st:
            return True
        refs = set(re.findall(r"\bvp_a(\d+)\b", x))
        if len(refs) != 1 or re.search(r"\bvp_(?!a\d)\w+", x.replace("klee_assume", "")):
            return False
        k = int(next(iter(refs)))
        if k not in rng_ok:
            return False
        kind, val = rng_ok[k]
        body = re.sub(r"\bvp_a\d+\b", "", x)
        lits = [EV.literal(v) for v in re.findall(r"'(?:\\.|[^'\\])'|0x[0-9a-fA-F]+|(?<![\w.])\d+(?![\w.])", body)]
        return bool(lits) and all(v is not None and (v in val if kind == "set" else val[0] <= v <= val[1])
                                  for v in lits)
    return allowed


M_PROBES = ("vp_rr_fits", "vp_write_check", "vp_replay_dropped")
_WRITE = re.compile(r"\bmemcpy\s*\(|\bvp_rr_put\s*\(|\(\s*\(\s*char\s*\*\s*\)\s*p\s*\)\s*\[")


def _if_statements(body):
    """[(start, end, text)] of the if statements of a C body (condition and its block or statement)."""
    out, k = [], 0
    while True:
        m = re.compile(r"\bif\s*\(").search(body, k)
        if not m:
            return out
        j, depth = m.end(), 1
        while j < len(body) and depth:
            depth += {"(": 1, ")": -1}.get(body[j], 0)
            j += 1
        while j < len(body) and body[j].isspace():
            j += 1
        if j < len(body) and body[j] == "{":
            depth, j = 1, j + 1
            while j < len(body) and depth:
                depth += {"{": 1, "}": -1}.get(body[j], 0)
                j += 1
        else:
            j = body.find(";", j) + 1 or len(body)
        out.append((m.start(), j, body[m.start():j]))
        k = j


def m_replay_check(draft_text, agent_text):
    """M's coverage of replayed writes is not the agent's to edit: while the edited H's vp_rr_out still writes
    recorded bytes, vp_rr_fits (M's check, vp_write_check and vp_replay_dropped) must be the draft's, byte for
    byte modulo whitespace, and every write must sit under a vp_rr_fits condition or be one of the draft's own
    statements (the draft's unchecked owned-value writes); an H that replays no write may drop it."""
    d, a = _strip_comments(draft_text), _strip_comments(agent_text)
    dfit = function_text(d, "vp_rr_fits")
    if dfit is None:
        return []                                   # a draft without the check (no replayed writes): nothing locked
    aout = function_text(a, "vp_rr_out")
    body = aout[aout.index("{") + 1:] if aout else ""
    writes = [m.start() for m in _WRITE.finditer(body)]
    if not writes:
        return []                                   # H replays no recorded write: the check has nothing to guard
    out = []
    for nm in M_PROBES:
        if re.search(r"^\s*#\s*(define|undef)\s+%s\b" % nm, a, re.M):
            out.append(f"C3: the harness #defines {nm}, M's check on replayed writes, while H still replays "
                       f"recorded writes")
    afit = function_text(a, "vp_rr_fits")
    if afit is None:
        out.append("C3: the edit removes M's check on replayed writes (vp_rr_fits) while H still replays recorded writes")
    elif _norm(afit) != _norm(dfit):
        out.append("C3: the edit changes M's check on replayed writes (vp_rr_fits differs from the draft's) "
                   "while H still replays recorded writes")
    dout = function_text(d, "vp_rr_out") or ""
    dstmts = {_norm(s) for _a, _b, s in _if_statements(dout[dout.index("{") + 1:] if "{" in dout else "")}
    stmts = _if_statements(body)
    for w in writes:
        st = next((s for s0, s1, s in stmts if s0 <= w < s1), None)
        cond = st[:st.index(")") + 1] if st else ""
        if st is None or not (re.search(r"\bvp_rr_fits\s*\(", st.split("{", 1)[0]) or _norm(st) in dstmts):
            out.append("C3: a replayed write in vp_rr_out is not under M's check (vp_rr_fits) as the draft's are"
                       + (f" ({_norm(st)[:100]})" if st else ""))
            break
    return out


_SYM_CALL = re.compile(r"\b(?:klee_make_symbolic|vp_make_symbolic)\s*\(")


def _sym_calls_outside_setup(text):
    """[(function, normalised statement)] of the symbolic-object calls in every function but vp_harness_setup."""
    t = _strip_comments(text)
    out = []
    for nm in sorted(defined_functions(t) - {"vp_harness_setup"}):
        body = function_text(t, nm) or ""
        for m in _SYM_CALL.finditer(body):
            j, depth = body.index("(", m.start()) + 1, 1
            while j < len(body) and depth:
                depth += {"(": 1, ")": -1}.get(body[j], 0)
                j += 1
            out.append((nm, _norm(body[m.start():j])))
    return out


def calltime_symbolic_check(draft_text, agent_text):
    """An agent's klee_make_symbolic outside vp_harness_setup (a stub making its result at call time):
    refused with VP_LOCK_CALLTIME_SYMBOLIC=1; the draft's own such calls (tool text) are not the agent's and pass.
    Off by default: the loop's prompt and C2 still ask a stub for symbolic outputs through klee_make_symbolic, and
    the synthesis side has no other route for a callee the PoC run never called (the havoc stubs model only a
    replayed callee past its recording; an unrecorded one is the zero stub). The differential build pairs such
    values between the versions as the havoc stubs' outputs (vp_havoc.c, vp_hv_harness_symbolic) either way."""
    if os.environ.get("VP_LOCK_CALLTIME_SYMBOLIC") != "1":
        return []
    have = list(_sym_calls_outside_setup(draft_text))
    out = []
    for nm, st in _sym_calls_outside_setup(agent_text):
        if (nm, st) in have:
            have.remove((nm, st))
            continue
        out.append(f"C2: {nm} calls klee_make_symbolic outside vp_harness_setup ({st[:80]}): a value made at call "
                   f"time is the tool's havoc stubs' job. Keep the callee replayed (do not stub it): past the "
                   f"recording the tool's havoc stub models its return value and the pointees of its pointer "
                   f"arguments, paired between the two versions; make a symbolic object only in vp_harness_setup")
    return out


def stub_check(draft_text, agent_text, changed_too=False):
    """A function the agent adds, and a changed past-the-recording return of vp_rr_ret, must
    over-approximate: outputs from a symbolic source, no constant return, no klee_assume inside."""
    out = []
    added = defined_functions(agent_text) - defined_functions(draft_text) - {"vp_harness_setup"}
    if changed_too:     # a closure: a stand-in the agent rewrote is a stub it wrote
        added |= {nm for nm in defined_functions(agent_text) & defined_functions(draft_text)
                  if _norm(_strip_comments(function_text(agent_text, nm) or "")) !=
                  _norm(_strip_comments(function_text(draft_text, nm) or ""))}
    sym = re.compile(r"\b(klee_make_symbolic|vp_make_symbolic|vp_hv_\w+)\s*\(")
    const = re.compile(r"\s*\(?\s*(\(\s*[\w\s\*]+\)\s*)?[-+]?(0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)?\s*|\s*NULL\s*")
    for nm in sorted(added):
        b = _strip_comments(function_text(agent_text, nm) or "")
        if assumes(b):
            out.append(f"C2: the stub {nm} narrows its outputs with klee_assume; a stub may not narrow them")
        void = re.match(r"\s*(static\s+)?(inline\s+)?void\s+\w", b) is not None
        rets = re.findall(r"\breturn\s+([^;]*);", b)
        if any(const.fullmatch(r) for r in rets) or (not void and not sym.search(b)):
            out.append(f"C2: the stub {nm} returns a concrete value; a stub past the recording or at the "
                       f"frontier must make its outputs symbolic (klee_make_symbolic)")
    dr, ar = function_text(draft_text, "vp_rr_ret"), function_text(agent_text, "vp_rr_ret")
    last = lambda t: (re.findall(r"\breturn\s+([^;]*);", _strip_comments(t)) or [""])[-1]
    if dr and ar and _norm(last(dr)) != _norm(last(ar)) and const.fullmatch(last(ar)):
        out.append("C2: the replay's past-the-recording return was changed to a concrete value; make it symbolic")
    return out


_RANGE = re.compile(r"VP_STUB_RANGE:\s*return\s+in\s+\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]\s*:\s*([^*]+)\*/")
_BOOL = re.compile(r"(==|!=|<=|>=|<|>|&&|\|\||^\s*!)")


def _plain(expr, symvars):
    """Whether an output expression is one of the stub's symbolic variables as it is (a cast allowed)."""
    e = _norm(expr).strip()
    while e.startswith("(") and e.endswith(")") and e.count("(") == e.count(")"):
        inner = e[1:-1].strip()
        if re.fullmatch(r"[\w\s\*]+", inner):        # a bare cast's parenthesis, not the whole expression's
            break
        e = inner
    e = re.sub(r"^\(\s*[\w\s\*]+\)\s*", "", e).strip()
    return e in symvars


def _callee_returns(target, nm):
    """The return expressions of the program's own definition of nm (boundary's lookup in the tree), or None."""
    try:
        import boundary
        files = boundary._project_files(target)
        own = os.path.basename(getattr(target, "source_file", "") or "")
        hit = boundary._find(files, nm, own) or boundary._find_expanded(files, nm, own, target)
    except Exception:
        return None
    if not hit:
        return None
    text = _strip_comments(hit[1][hit[2][0]:hit[2][1]])
    return [r.strip() for r in re.findall(r"\breturn\b\s*([^;]*);", text)]


def _range_holds(returns, lo, hi):
    """(True, "") when every return of the real callee lies in [lo, hi]: an integer constant inside it, or a
    comparison/logical value where [lo, hi] holds 0 and 1; else (False, the return it cannot place)."""
    for r in returns:
        r0 = r.strip()
        m = re.fullmatch(r"\(?\s*(-?\s*(?:0x[0-9a-fA-F]+|\d+))[uUlL]*\s*\)?", r0)
        if m:
            v = int(m.group(1).replace(" ", ""), 0)
            if not lo <= v <= hi:
                return False, f"return {r0} lies outside [{lo}, {hi}]"
            continue
        if lo <= 0 and hi >= 1 and _BOOL.search(r0) and not re.search(r"[-+*/%]|\?", r0):
            continue
        return False, f"return {r0[:60]} cannot be placed in [{lo}, {hi}] from the source"
    return True, ""


def stub_constraint_check(target, draft_text, agent_text, changed_too=False):
    """C2: a stub for a call the PoC run never made may not constrain its outputs. No forcing
    by a call's arguments; an output that is not one of the stub's symbolic variables as it is (a mask, a ternary,
    arithmetic) is a constraint, allowed only for the return value with a range that holds for every return of
    the real callee, stated as /* VP_STUB_RANGE: return in [lo, hi]: <why> */ and checked against the callee's
    definition in the program's tree; otherwise refused. Feedback: model the call's effect instead."""
    out = []
    added = defined_functions(agent_text) - defined_functions(draft_text) - {"vp_harness_setup", "vp_harness_call"}
    if changed_too:
        added |= {nm for nm in defined_functions(agent_text) & defined_functions(draft_text)
                  if _norm(_strip_comments(function_text(agent_text, nm) or "")) !=
                  _norm(_strip_comments(function_text(draft_text, nm) or ""))}
    model = ("; a call the PoC run never made has unconstrained outputs, and a forced value hides behaviour: model "
             "the call's effect instead (a call that fills a location writes a symbolic object there, such as an "
             "operand it pushes), or state a range that holds for every return of the real callee as "
             "/* VP_STUB_RANGE: return in [lo, hi]: <why> */")
    for nm in sorted(added):
        raw = function_text(agent_text, nm) or ""
        b = _strip_comments(raw)
        if not _SYM_CALL.search(b):
            continue                                 # not a symbolic stub: stub_check speaks for it
        head = b[:b.index("{")] if "{" in b else b
        params = [p for p in re.findall(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*(?=[,)])", head.split("(", 1)[-1])
                  if p not in ("void",)]
        symvars = set(re.findall(r"(?:klee_make_symbolic|vp_make_symbolic)\s*\(\s*&?\s*([A-Za-z_]\w*)", b))
        body = b[b.index("{") + 1:] if "{" in b else b
        conds = re.findall(r"\b(?:if|while|switch)\s*\(([^)]*)\)", body) + re.findall(r"([^;?{}]*)\?", body)
        forced = [p for p in params if any(re.search(r"\b%s\b" % re.escape(p), c) for c in conds)]
        if forced:
            out.append(f"C2: the stub {nm} forces its outputs by its argument {forced[0]}" + model)
            continue
        rets = [r for r in re.findall(r"\breturn\s+([^;]*);", body)]
        outs = re.findall(r"(\*\s*[A-Za-z_]\w*|[A-Za-z_]\w*\s*->\s*\w+(?:\s*\.\s*\w+)*)\s*=(?!=)\s*([^;]*);", body)
        bad_out = [(lhs, rhs) for lhs, rhs in outs
                   if re.sub(r"\s", "", lhs).lstrip("*").split("->")[0] in params and not _plain(rhs, symvars)]
        if bad_out:
            out.append(f"C2: the stub {nm} constrains an output through {_norm(bad_out[0][0])} "
                       f"({_norm(bad_out[0][1])[:60]})" + model)
            continue
        bad_ret = [r for r in rets if not _plain(r, symvars)]
        if not bad_ret:
            continue
        m = _RANGE.search(raw)
        if not m:
            out.append(f"C2: the stub {nm} constrains its return ({_norm(bad_ret[0])[:60]})" + model)
            continue
        lo, hi = int(m.group(1)), int(m.group(2))
        got = _callee_returns(target, nm) if target is not None else None
        if got is None:
            out.append(f"C2: the stub {nm} states the range [{lo}, {hi}], but the callee's definition is not in the "
                       f"program's tree, so the range cannot be checked" + model)
            continue
        ok, why = _range_holds(got, lo, hi)
        if not ok:
            out.append(f"C2: the stub {nm} states the range [{lo}, {hi}], which the callee's definition does not "
                       f"bear out ({why})" + model)
    return out



# ---- plan-first stubs ----
# the marker may open the comment or sit on a later line of one that opens with other text
_PLAN = re.compile(r"VP_STUB_PLAN\b(.*?)\*/", re.S)          # a doc comment's ` * ` too
_ALLOC = r"(?:malloc|calloc|realloc|aligned_alloc|klee_malloc)"
_SOURCES = ("definition", "type", "recorded")


def callee_of(nm):
    """The callee a harness function stands for: its own name, or the name under the replay redirect prefix."""
    import stubs
    return nm[len(stubs.RR_DEFINED):] if nm.startswith(stubs.RR_DEFINED) else nm


def plan_entry(plan, nm):
    """The VP_STUB_PLAN entry of `nm`: its own, or its callee's where `nm` is a leaf under the redirect prefix. A bare
    stub is not excused by an entry keyed under the prefix."""
    return (plan or {}).get(nm) or ((plan or {}).get(callee_of(nm)) if nm != callee_of(nm) else None)


def summary_leaves(text, closure_text=""):
    """{callee: its plan entry} for each callee whose leaf the harness defines under the redirect prefix with a
    summary entry: F's calls to the callee go to that leaf (engine.replay_redirect), the module's own
    definition stays, and the callee is not replayed, whatever vp_rr_names and vp_rr_ret still say of it."""
    import stubs
    plan = stub_plan(text, closure_text)
    out = {}
    for m in re.finditer(r"\b" + stubs.RR_DEFINED + r"([A-Za-z_][\w$]*)" + stubs.LEAF_DEF, _strip_comments(text or "")):
        e = plan_entry(plan, stubs.RR_DEFINED + m.group(1))
        if e and (e.get("preserves") or "").strip().lower().startswith("summary"):
            out[m.group(1)] = e
    return out


def summary_stubs(text, closure_text="", plan=None):
    """{callee: its plan entry} for each callee the harness or closure.h defines under its own name with a summary entry
: a summary offered before the tool asked for one, admitted on the terms of a requested one (its constraint's
    cited lines pass the stub check); the callee is not replayed and its drop from vp_rr_names is no C2 failure."""
    plan = plan if plan is not None else stub_plan(text, closure_text)
    defined = defined_functions(text or "") | defined_functions(closure_text or "")
    return {nm: e for nm, e in (plan or {}).items()
            if nm in defined and (e.get("preserves") or "").strip().lower().startswith("summary")}


def module_defined(target, defn):
    """Whether a definition found in the tree is in F's own file: the module compiles it, so a stub of that name is a
    redefinition and the callee is summarized under its redirect name."""
    own = os.path.basename(getattr(target, "source_file", "") or "")
    return bool(defn) and bool(own) and os.path.basename(defn[0]) == own


def stub_plan(*texts):
    """The agent's VP_STUB_PLAN entries: callee -> {influences, preserves, constraint, writes, how}."""
    out = {}
    for t in texts:
        mine = {}
        for block in _PLAN.findall(t or ""):
            # a VP_RANGE_PLAN section in the same comment is not stub entries; evidence.range_blocks reads it
            block = block.split("VP_RANGE_PLAN", 1)[0]
            # an entry is "callee: key=value; ..."; a line that starts no entry continues the one before
            entries = []
            for line in block.splitlines():
                # a line may repeat the marker (`VP_STUB_PLAN: callee: ...`), and the first entry may follow the
                # marker on its own line (`: callee:...`); both name the callee after it
                line = re.sub(r"^(\s*\*?\s*)(?:VP_STUB_PLAN\b\s*)?:?\s*", r"\1", line, count=1)
                m = re.match(r"\s*\*?\s*([A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*:\s*(\w+\s*=.*)$", line)
                if m:
                    entries.append([m.group(1), m.group(2)])
                elif entries and line.strip(" *\t"):
                    entries[-1][1] += " " + line.strip(" *\t")
            for name, text in entries:
                # a callee's lines are one entry; a field given twice keeps both values
                f = mine.setdefault(name, {})
                for kv in text.split(";"):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        k, v = k.strip().lower(), v.strip()
                        f[k] = v if f.get(k) in (None, "", v) else f[k] + ", " + v
        out.update(mine)
    return out


def _stub_params(b):
    head = b[:b.index("{")] if "{" in b else b
    return [q for q in re.findall(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*(?=[,)])", head.split("(", 1)[-1]) if q != "void"]


def alloc_stub(raw):
    """A stub that returns a fresh object: every return is a fresh allocation (malloc, calloc, realloc), a variable
    holding one, or NULL. The size may come from the arguments (g_malloc0(n)) or from the object's type (a cons cell,
    g_slist_prepend: malloc(sizeof *n)); what it stores into the fresh object is its own."""
    b = _strip_comments(raw or "")
    if "{" not in b or assumes(b):
        return False
    params, body = _stub_params(b), b[b.index("{") + 1:]
    var = re.search(r"([A-Za-z_]\w*)\s*=\s*(?:\([^()]*\)\s*)?%s\s*\(([^;]*)\)\s*;" % _ALLOC, body)
    direct = re.search(r"\breturn\s+(?:\([^()]*\)\s*)?%s\s*\(([^;]*)\)\s*;" % _ALLOC, body)
    if not var and not direct:
        return False
    for r in re.findall(r"\breturn\s+([^;]*);", body):
        r = _norm(r).strip()
        if re.fullmatch(r"\(?\s*(\([\w\s\*]+\)\s*)?(NULL|0)\s*\)?", r) or re.search(r"\b%s\s*\(" % _ALLOC, r):
            continue
        if var and re.sub(r"^\(\s*[\w\s\*]+\)\s*", "", r) == var.group(1):
            continue
        return False
    return True


def tree_copy(target, nm, text):
    """Whether the function nm in text is the program's own definition from its tree (real code in the boundary)."""
    try:
        import boundary
        files = boundary._project_files(target)
        own = os.path.basename(getattr(target, "source_file", "") or "")
        hit = boundary._find(files, nm, own) or boundary._find_expanded(files, nm, own, target)
    except Exception:
        return False
    if not hit:
        return False
    body = lambda t: _norm(_strip_comments(t[t.index("{"):] if "{" in t else t))
    mine = function_text(text, nm) or ""
    return bool(mine) and body(hit[1][hit[2][0]:hit[2][1]]) == body(mine)


REPLAY_PATH_NOTE = (" On the PoC's own path a recorded call returns its recorded result (vp_rr_ret under the guard "
                    "`k < vp_rr_count[i]`), since the PoC check runs concretely and a symbolic object other than the "
                    "input has no value there; the symbolic value belongs to the calls past the recording.")


def _block_after(body, at):
    """(start, end) of the statement or braced block that begins at or after `at`."""
    i = at
    while i < len(body) and body[i] in " \t\r\n":
        i += 1
    if i < len(body) and body[i] == "{":
        d = 0
        for j in range(i, len(body)):
            d += (body[j] == "{") - (body[j] == "}")
            if d == 0:
                return i, j + 1
        return i, len(body)
    j = body.find(";", i)
    return i, (j + 1 if j >= 0 else len(body))


def replay_spans(body):
    """The blocks of a leaf guarded by `k < vp_rr_count[i]` that return vp_rr_ret(i): its recorded calls."""
    out = []
    for m in re.finditer(r"\bif\s*\(\s*\w+\s*<\s*vp_rr_count\s*\[\s*(\w+)\s*\]\s*\)", body):
        a, b = _block_after(body, m.end())
        if re.search(r"\breturn\b[^;]*\bvp_rr_ret\s*\(\s*%s\s*\)" % re.escape(m.group(1)), body[a:b]):
            out.append((a, b))
    return out


def selected_spans(body, symvars):
    """The blocks a switch or if on a symbolic variable selects, with a chained else: their returns are the
    symbolic choice's values."""
    out = []
    for m in re.finditer(r"\b(?:if|switch)\s*\(([^)]*)\)", body):
        if not any(re.search(r"\b%s\b" % re.escape(v), m.group(1)) for v in symvars):
            continue
        a, b = _block_after(body, m.end())
        out.append((a, b))
        e = re.match(r"\s*else\b", body[b:])
        while e:
            a, b = _block_after(body, b + e.end())
            out.append((a, b))
            e = re.match(r"\s*else\b", body[b:])
    return out


def _fixed(expr, symvars):
    """A return or written value that no symbolic variable feeds: a constant or a guessed value."""
    e = _norm(expr or "").strip()
    return not any(re.search(r"\b%s\b" % re.escape(v), e) for v in symvars) and not re.search(
        r"\b(klee_make_symbolic|vp_make_symbolic|vp_hv_\w+|vp_symbolic\w*)\s*\(", e)


def stub_plan_check(target, draft_text, agent_text, influence_of, changed_too=False, plan=None, record=None,
                    carve=None, require_plan=True, requests=None):
    """C2, plan-first. Every stub the agent adds (or, in a closure, rewrites) needs a VP_STUB_PLAN entry. The
    tool decides by forward influence what the callee's results reach in F. An influencing callee keeps that
    influence: a symbolic return (constrained only from its definition, its type or its recorded results, the
    source named in the plan) and symbolic values in the locals it writes that F reads later; a fixed or forced
    value there is refused, naming what it would cut off. A callee that influences nothing may be bypassed.
    Real code matching the tree's copy and malloc-like stubs returning a fresh object are accepted."""
    plan = plan if plan is not None else stub_plan(agent_text)
    out = []
    added = defined_functions(agent_text) - defined_functions(draft_text) - {"vp_harness_setup", "vp_harness_call"}
    if changed_too:
        added |= {nm for nm in defined_functions(agent_text) & defined_functions(draft_text)
                  if _norm(_strip_comments(function_text(agent_text, nm) or "")) !=
                  _norm(_strip_comments(function_text(draft_text, nm) or ""))}
    added -= set(RUNTIME)
    how = ("; give it a symbolic return and write symbolic values into what it fills, constrained only by what "
           "{nm} can produce (its definition's returns, its type, or its recorded results), and name the "
           "source in its VP_STUB_PLAN entry")
    fname = getattr(target, "function", None) or "F"
    for nm in sorted(added):
        raw = function_text(agent_text, nm) or ""
        b = _strip_comments(raw)
        rec = {"callee": nm}
        if target is not None and tree_copy(target, nm, agent_text):
            rec.update(kind="real", ok=True)
        elif alloc_stub(raw):
            rec.update(kind="alloc", ok=True)
        else:
            # a leaf under RR_DEFINED + callee is the callee's: its plan entry, influence and evidence are read by
            # the callee's name (the summary leaf of a callee F's own file defines)
            cal = callee_of(nm)
            entry = plan_entry(plan, nm)
            inf = influence_of(cal) if influence_of else None
            cls = inf["class"] if inf else "unknown"
            ev = (inf or {}).get("evidence") or ["what the tool could not trace in " + fname]
            rec.update(kind="stub", influence=cls, evidence=ev[:6], plan=entry)
            fail = []
            # a summary of a callee that reads the domain computes from its arguments, as the definition does
            summary = bool(entry) and (entry.get("preserves") or "").strip().lower().startswith("summary")
            if entry is None and require_plan:
                req = next(iter(requests or ()), None)       # the callee a round asked a summary for
                fail.append(f"C2: the stub {nm} has no VP_STUB_PLAN entry; before writing stubs, state for each "
                            f"stubbed callee what its results influence (vulnerability, functionality or none) and "
                            f"how the stub preserves it"
                            + (f"; the callee named for a summary is {req['callee']}, its entry "
                               f"`VP_STUB_PLAN: {req['entry']}` (CALL SUMMARY)" if req else ""))
            if cls != "none":
                params = _stub_params(b)
                body = b[b.index("{") + 1:] if "{" in b else b
                symvars = set(re.findall(r"(?:klee_make_symbolic|vp_make_symbolic)\s*\(\s*&?\s*([A-Za-z_]\w*)", b))
                symvars |= set(re.findall(r"([A-Za-z_]\w*)\s*=\s*(?:\([^()]*\)\s*)?vp_hv_\w+\s*\(", b))   # havoc words
                void = re.match(r"\s*(static\s+)?(inline\s+)?void\s+\w", b) is not None
                conds = re.findall(r"\b(?:if|while|switch)\s*\(([^)]*)\)", body) + re.findall(r"([^;?{}]*)\?", body)
                forced = [] if summary else \
                    [q for q in params if any(re.search(r"\b%s\b" % re.escape(q), c) for c in conds)]
                # a replay leaf's recorded calls return the recording; the rule reads its other returns
                rspans = replay_spans(body) if nm != cal else []
                sspans = selected_spans(body, symvars)
                inside = lambda at, spans: any(a <= at < b for a, b in spans)
                found = [(m.start(), m.group(1)) for m in re.finditer(r"\breturn\s+([^;]*);", body)]
                rets = [r for at, r in found if not inside(at, rspans)]
                chosen = [r for at, r in found if inside(at, sspans) and not inside(at, rspans)]
                judged = [r for at, r in found if not inside(at, rspans) and not inside(at, sspans)]
                cut = ev[0]
                sv = symvars | set(params) if summary else symvars
                if forced:
                    fail.append(f"C2: the stub {nm} forces its outputs by its argument {forced[0]}, which cuts off "
                                f"{cut}" + how.format(nm=nm))
                elif not void and not summary and ((not rets and not rspans) or any(_fixed(r, sv) for r in judged)):
                    fail.append(f"C2: the stub {nm} returns a fixed value, but its result reaches {cut}"
                                + how.format(nm=nm) + (REPLAY_PATH_NOTE if nm != cal else "")
                                + environment_note(target, carve, cal, changed_too))
                # the values a symbolic choice selects are a constraint and need the plan's evidence
                reshaped = (not void and any(not _plain(r, symvars) for r in rets if not _fixed(r, sv))) \
                    or bool(assumes(body)) or summary or (not void and bool(chosen))
                cons = (entry or {}).get("constraint") or ""
                if reshaped and not forced:
                    import calleefx
                    ok, why, evid = calleefx.supports(target, carve, cal, cons, bound=(entry or {}).get("bound")) \
                        if target is not None else \
                        (False, "no task to read evidence from", None)
                    rec["constraint_evidence"] = {"stated": cons, "ok": ok, "why": why, "evidence": evid}
                    if not ok:
                        fail.append(f"C2: the stub {nm} constrains its outputs, but the constraint is not supported by "
                                    f"evidence ({why}); leave its value unconstrained symbolic, or state the values its "
                                    f"evidence gives as constraint=<definition|recorded|observed|type> {{a, b}} or "
                                    f"[lo, hi] (see callee_effects, recorded_calls and run_callee)")
                    else:
                        kind, val = calleefx._stated(cons)
                        lits = [int(x, 0) for e in re.findall(r"\bklee_assume\s*\(([^;]*)\)\s*;", body)
                                + [r for r in rets if not _fixed(r, symvars)]
                                for x in re.findall(r"(?<![\w.])-?(?:0x[0-9a-fA-F]+|\d+)(?![\w.])", e)]
                        bad = [v for v in lits if (kind == "set" and v not in val)
                               or (kind == "range" and not val[0] <= v <= val[1])] if kind else []
                        if bad:
                            fail.append(f"C2: the stub {nm} constrains its outputs with {bad[0]}, outside the values its "
                                        f"evidence supports ({why})")
                        # a summary's constraint is read off the cited lines of the definition
                        extra = (conds + rets + re.findall(r"(?:\*\s*\w+|\w+\s*->\s*\w+|\w+\s*\[[^\]]*\])\s*=(?!=)\s*([^;]*);",
                                                             body)) if summary else []
                        miss = unsupported_tokens(body, params, symvars, evid.get("text", ""), extra) \
                            if isinstance(evid, dict) and evid.get("source") == "definition" and evid.get("cites") else []
                        if miss:
                            fail.append(f"C2: the stub {nm}'s constraint `{miss[0][0]}` uses {miss[0][1]}, which the "
                                        f"cited definition lines do not give; cite the lines that do, or drop it")
                for o in (inf or {}).get("out_params") or []:
                    k = o["arg"]
                    if k >= len(params):
                        continue
                    q = re.escape(params[k])
                    wr = re.findall(r"(?:\*\s*%s|\b%s\s*(?:->\s*\w+|\[[^\]]*\]))\s*=(?!=)\s*([^;]*);" % (q, q), body)
                    sym_w = re.search(r"\b(?:klee_make_symbolic|vp_make_symbolic|memcpy|memmove)\s*\(\s*\(?[^,]*\b%s\b"
                                      % q, body)
                    if not wr and not sym_w:
                        fail.append(f"C2: {nm} writes the local {o['local']} through its argument {params[k]}, which "
                                    f"{fname} reads later; the stub must write a symbolic value there")
                    elif wr and all(_fixed(w, sv) for w in wr) and not sym_w:
                        fail.append(f"C2: the stub {nm} writes a fixed value through {params[k]}, but "
                                    f"{o['local']} reaches {cut}" + how.format(nm=nm))
                if entry is not None and (entry.get("influences") or "").lower().startswith("none"):
                    fail.append(f"C2: the plan says {nm} influences nothing, but its results reach {cut}")
            rec.update(ok=not fail, failures=fail)
            out += fail
        if record is not None:
            record.append(rec)
    return out


_INF_CACHE = {}


def _facts_sites(work):
    """The task's call-site categories from facts.json (facts.call_site_facts), found above the round's directory."""
    d = os.path.abspath(work or ".")
    for _ in range(5):
        f = os.path.join(d, "facts", "facts.json")
        if os.path.exists(f):
            try:
                with open(f) as fh:
                    cs = (json.load(fh).get("call_sites") or {}).get("sites")
                return {x["callee"]: x for x in cs} if cs else None
            except (OSError, ValueError):
                return None
        d = os.path.dirname(d)
    return None


def influence_for(target, carve, work):
    """influence_of(callee): a lookup in the task's facts (call_sites, tagged once per task); computed over F's SSA
    IR once per task only where the facts are absent; None per callee when F cannot be read."""
    sites = _facts_sites(work)
    if sites is not None:
        return lambda nm: sites.get(nm) or {"class": "none", "evidence": [], "out_params": []}
    key = (getattr(target, "name", None), getattr(target, "vulnerable", None))
    if key not in _INF_CACHE:
        try:
            import facts as FA
            import slice as S
            ll = FA.compile_ir(target, target.path(target.vulnerable), os.path.join(work, "stubplan_vul.ll"))
            rep = FA.report_facts(target, carve)
            line = (rep.get("site") or {}).get("line")
            _INF_CACHE[key] = (S.ssa_form(ll), int(line) if line else None)
        except Exception:
            _INF_CACHE[key] = (None, None)
    ssa, line = _INF_CACHE[key]
    if not ssa:
        return lambda nm: None
    import stubinfluence
    return lambda nm: stubinfluence.influence(ssa, target.function, nm, sink_line=line)

_IR_CACHE = {}


def _vul_ir(target, carve, work):
    """(F's module IR, its SSA form, the report's line), built once per task; (None, None, None) where it cannot be."""
    key = (getattr(target, "name", None), getattr(target, "vulnerable", None))
    if key not in _IR_CACHE:
        try:
            import facts as FA
            import slice as S
            ll = FA.compile_ir(target, target.path(target.vulnerable), os.path.join(work, "replaycheck_vul.ll"))
            line = ((FA.report_facts(target, carve).get("site") or {}).get("line"))
            _IR_CACHE[key] = (ll, S.ssa_form(ll), int(line) if line else None)
        except Exception:
            _IR_CACHE[key] = (None, None, None)
    return _IR_CACHE[key]


def _ir_params(head, fn):
    """The parameter types of fn's IR define line, in order."""
    s = head.split("@%s(" % fn, 1)[-1]
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            if depth == 0:
                break
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    return out + ([cur.strip()] if cur.strip() else [])


def stub_regions_ir(ll, fn, carve, closure_text):
    """{region: struct}: the objects F receives as a closure-defined struct vp_opaque_X that no function outside
    the closure dereferences. Only the closure's stand-ins read them, so their bytes are the stand-ins' model of
    the library, not the program's captured state."""
    if not ll or not closure_text:
        return {}
    lines = ll.splitlines()
    head = next((ln for ln in lines if ln.startswith("define ") and "@%s(" % fn in ln), "")
    typed = {}
    for i, p in enumerate(_ir_params(head, fn)):
        m = re.match(r"%struct\.(vp_opaque_\w+)\*", p)
        if m and re.search(r"\bstruct\s+%s\s*\{" % m.group(1), _strip_comments(closure_text)):
            typed[i] = m.group(1)
    if not typed:
        return {}
    own = defined_functions(closure_text)
    read, cur = set(), None
    for ln in lines:
        if ln.startswith("define "):
            m = re.search(r"@([\w.$]+)\(", ln)
            cur = m.group(1) if m else None
        elif ln.startswith("}"):
            cur = None
        elif cur is not None and cur not in own:
            for nm in set(typed.values()):
                if re.search(r"(?:getelementptr(?: inbounds)?|load) %%struct\.%s,|bitcast %%struct\.%s\* " % (nm, nm), ln):
                    read.add(nm)
    out = {}
    for a in carve.d.get("args") or []:
        nm = typed.get(int(a["index"]))
        if (nm and nm not in read and a.get("kind") == "ptr" and a.get("to_region") is not None
                and not int(a.get("to_off") or 0) and int(a["to_region"]) != carve.target_region):
            out[int(a["to_region"])] = nm
    return out


def stub_regions(target, carve, work, closure_text):
    try:
        return stub_regions_ir(_vul_ir(target, carve, work)[0], carve.d["function"], carve, closure_text)
    except Exception:
        return {}


def standin_input(text, rid):
    """{offset: input byte k} of a harness's placements `((unsigned char *)vp_r<rid>)[offset] = vp_in[k]`."""
    return {int(m.group(1)): int(m.group(2)) for m in re.finditer(
        r"\(\s*\(\s*unsigned char\s*\*\s*\)\s*vp_r%d\s*\)\s*\[\s*(\d+)\s*\]\s*=\s*vp_in\s*\[\s*(\d+)\s*\]" % rid,
        _strip_comments(text or ""))}


def standin_fields(ll, closure_text, struct):
    """[(offset, size, name)] of closure.h's struct `struct`: its declarators in order over the IR's layout of
    %struct.<struct>, or [] where the two do not match one to one (a bit-field, a nested definition)."""
    import materialize as M
    m = re.search(r"\bstruct\s+%s\s*\{([^{}]*)\}\s*;" % re.escape(struct), _strip_comments(closure_text or ""))
    if not m or not ll or ":" in m.group(1):
        return []
    names = []
    for decl in m.group(1).split(";"):
        decl = re.sub(r"\[[^\]]*\]", "", decl).strip()
        if decl:
            names += re.findall(r"\(\s*\*\s*(\w+)\s*\)", decl) or [re.findall(r"\w+", d)[-1] for d in decl.split(",")
                                                                 if re.findall(r"\w+", d)]
    try:
        lay = M.Layout(M.parse_structs(ll))
        ty = "%struct." + struct
        elems = lay._elems(lay.structs[ty])[1]
        if len(elems) != len(names):
            return []
        return [(lay.offsetof(ty, i)[0], lay.size_align(e)[0], nm) for i, (e, nm) in enumerate(zip(elems, names))]
    except (KeyError, ValueError, IndexError):
        return []


def _span(xs):
    """'8-15' for consecutive numbers, else their list."""
    xs = sorted(xs)
    return f"{xs[0]}-{xs[-1]}" if len(xs) > 1 and xs[-1] - xs[0] == len(xs) - 1 else ", ".join(map(str, xs))


def standin_poc_note(target, carve, work, rid, struct, agent_text, draft_text, poc, closure_text):
    """C1's note where the input places bytes of stand-in state. The PoC input
    sets them, not the harness, and the PoC input takes them from the carve, which holds the library's own object
    there, not closure.h's fields: the agent gives their values in vp_poc. '' where no input byte lies there."""
    placed = standin_input(agent_text, rid) or standin_input(draft_text, rid)
    placed = {o: k for o, k in placed.items() if k < len(poc or b"")}
    if not placed:
        return ""
    offs = sorted(placed)
    cur = bytes(poc[placed[o]] for o in offs)
    try:
        raw = carve.region_bytes(rid)
    except Exception:
        raw = b""
    carved = all(o < len(raw) and raw[o] == poc[placed[o]] for o in offs)
    fields = [nm for off, sz, nm in standin_fields(_vul_ir(target, carve, work)[0], closure_text, struct)
              if any(off <= o < off + sz for o in offs)] if target is not None else []
    return (f". Input byte(s) {_span([placed[o] for o in offs])} are its offset(s) {_span(offs)}"
            + (f" ({', '.join(fields)})" if fields else "") + ", so the PoC input sets those fields, not the harness, "
            + (f"and the PoC input holds the carve's bytes there ({cur.hex()}): the carve holds the library's own "
               f"object in region {rid}, not closure.h's fields" if carved else f"and the PoC input holds {cur.hex()} there")
            + f". Declare the PoC input as /* vp_poc: <{2 * len(poc)} hex digits> */, the current {bytes(poc).hex()} "
              f"with those bytes as the library left the fields in the PoC run")


def logged_callees(replay_dir, names):
    """The vp_rr_names the check build logs a RET for: the indices passed to vp_rr_ret in its IR. A callee the
    build runs for real (libc, the program's own, a closure stand-in) logs none. None: an index not constant."""
    import glob
    idx = set()
    for f in glob.glob(os.path.join(replay_dir, "*.ll")):
        try:
            txt = open(f, errors="replace").read()
        except OSError:
            continue
        for m in re.finditer(r"call i64 @vp_rr_ret\(i32 (?:noundef )?([^)]*)\)", txt):
            if not m.group(1).strip().lstrip("-").isdigit():
                return None
            idx.add(int(m.group(1)))
    return {names[i] for i in idx if 0 <= i < len(names)}


def recorded_path(carve, got, names, logged=None):
    """[(callee, seq, line)]: the PoC run's recorded calls with a result that F does not make on the PoC input,
    among the callees whose calls the check build logs (`logged`; None: all of `names`)."""
    rec = (carve.d.get("calls") or {}).get("records") or {}
    made = {(names[c], k) for c, k, _ in (got or {}).get("rets") or [] if 0 <= c < len(names)}
    return [(nm, int(r["seq"]), r.get("line")) for nm in names for r in rec.get(nm) or []
            if r.get("ret") and (logged is None or nm in logged) and (nm, int(r["seq"])) not in made]


def rr_cases(text, names):
    """{callee: [the return expressions of its cases in vp_rr_ret]}, by its index in vp_rr_names."""
    body = function_text(_strip_comments(text or ""), "vp_rr_ret") or ""
    out = {}
    for i, nm in enumerate(names):
        m = re.search(r"\bcase\s+%d\s*:\s*switch\s*\(\s*k\s*\)\s*\{" % i, body)
        if not m:
            continue
        k, depth = m.end(), 1
        while k < len(body) and depth:
            depth += {"{": 1, "}": -1}.get(body[k], 0)
            k += 1
        out[nm] = re.findall(r"\breturn\s+([^;]*);", body[m.end():k])
    return out


def _rr_arm_indices(text, i):
    """The call indices of callee i's arm in vp_rr_ret (a `case a ... b:` range expanded), or None without the arm."""
    body = function_text(text or "", "vp_rr_ret") or ""
    m = re.search(r"\bcase\s+%d\s*:\s*switch\s*\(\s*k\s*\)\s*\{" % i, body)
    if not m:
        return None
    k, depth = m.end(), 1
    while k < len(body) and depth:
        depth += {"{": 1, "}": -1}.get(body[k], 0)
        k += 1
    out = set()
    for c in re.finditer(r"\bcase\s+(\d+)(?:\s*\.\.\.\s*(\d+))?\s*:", body[m.end():k]):
        lo, hi = int(c.group(1)), int(c.group(2) or c.group(1))
        out.update(range(lo, hi + 1))
    return out


def _ranges(ns):
    """1-3, 7, 9-10 for {1, 2, 3, 7, 9, 10}."""
    ns, out, i = sorted(ns), [], 0
    while i < len(ns):
        j = i
        while j + 1 < len(ns) and ns[j + 1] == ns[j] + 1:
            j += 1
        out.append(str(ns[i]) if i == j else f"{ns[i]}-{ns[j]}")
        i = j + 1
    return ", ".join(out)


def _rr_names(text):
    """The callees of vp_rr_names, in arm order."""
    m = re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', text or "")
    return [n for n in (m.group(1) if m else "").split(",") if n]


def _rr_short_arms(draft_text, agent_text):
    """[(callee, the draft's call indices, the agent's)] for each callee both name whose arm the agent's vp_rr_ret
    keeps short. Arms are matched by name: dropping a callee from vp_rr_names renumbers the arms after it."""
    dn, an = _rr_names(draft_text), _rr_names(agent_text)
    named = re.search(r'vp_rr_names\[\]\s*=\s*"', agent_text or "")       # no declaration: the draft's order
    at = {nm: j for j, nm in enumerate(an if named else dn)}
    out = []
    for i, nm in enumerate(dn):
        if nm not in at:
            continue                                      # a replay replaced: the stub checks judge it
        want, have = _rr_arm_indices(draft_text, i), _rr_arm_indices(agent_text, at[nm])
        if want and have is not None and not want <= have:
            out.append((nm, want, have))
    return out


def dropped_rr_cases(draft_text, agent_text):
    """[(callee, cases kept, the draft's cases, the missing call indices as ranges)] for each callee whose arm the
    agent's vp_rr_ret keeps but with recorded results missing; an arm the agent removed whole, or
    one of a callee it dropped from vp_rr_names, is a replay replaced, judged by the stub checks, not here. Both
    texts are read without comments."""
    return [(nm, len(want & have), len(want), _ranges(want - have)) for nm, want, have in _rr_short_arms(draft_text, agent_text)]


def rr_cases_behind(draft_text, agent_text, shown):
    """{callee: the missing call indices, as ranges, that lie past the part of the draft the prompt showed}: they
    stand behind the prompt's S1 marker, which the agent left out. `shown` is the draft's shown lines."""
    if not shown:
        return {}
    dn, out = _rr_names(draft_text), {}
    for nm, want, have in _rr_short_arms(draft_text, agent_text):
        seen = _rr_arm_indices(_strip_comments(shown), dn.index(nm)) or set()
        behind = (want - have) - seen
        if behind:
            out[nm] = _ranges(behind)
    return out


def rr_case_items(text, names):
    """{callee: [(call index, return expression)]}: rr_cases with each case's index."""
    body = function_text(_strip_comments(text or ""), "vp_rr_ret") or ""
    out = {}
    for i, nm in enumerate(names):
        m = re.search(r"\bcase\s+%d\s*:\s*switch\s*\(\s*k\s*\)\s*\{" % i, body)
        if not m:
            continue
        k, depth = m.end(), 1
        while k < len(body) and depth:
            depth += {"{": 1, "}": -1}.get(body[k], 0)
            k += 1
        cs = list(re.finditer(r"\bcase\s+(\d+)\s*:", body[m.end():k]))
        ends = [c.start() for c in cs[1:]] + [k - m.end()]
        out[nm] = [(int(c.group(1)), r.group(1)) for c, e in zip(cs, ends)
                   for r in [re.search(r"\breturn\s+([^;]*);", body[m.end() + c.end():m.end() + e])] if r]
    return out


def leaf_calls(text):
    """{callee: {call index} or "all"}: the calls whose result a harness takes from the input, materialize's leaf
    (vprr__<callee> copies vp_ret_<callee>, which vp_in fills); "all" where the wrapper does not test vp_k."""
    import stubs
    t = _strip_comments(text or "")
    out = {}
    for m in re.finditer(r"\b%s(\w+)\s*\(" % re.escape(stubs.RR_DEFINED), t):
        g = re.escape(m.group(1))
        if m.group(1) in out or not re.search(r"\bvp_ret_%s\s*\[\s*\d+\s*\]\s*=\s*vp_in\s*\[" % g, t):
            continue
        body = function_text(t, stubs.RR_DEFINED + m.group(1)) or ""
        if not re.search(r"\bmemcpy\s*\(\s*&\s*vp_v\s*,\s*vp_ret_%s\b" % g, body):
            continue
        ks = {int(x) for x in re.findall(r"\bvp_k\s*==\s*(\d+)\s*[uU]?\s*\)\s*\{?[^{};]*?\bmemcpy\s*\(\s*&\s*vp_v\s*,"
                                         r"\s*vp_ret_%s\b" % g, body)}
        out[m.group(1)] = ks if ks or "vp_k" in body else "all"
    return out


def replayed_rets(items, leaf):
    """The return expressions of a callee's cases that stay replayed: its leaf calls (`leaf`) return the input."""
    return [] if leaf == "all" else [r for k, r in items if k not in leaf]


_CASTS = re.compile(r"\(\s*(?:(?:unsigned|signed|long|int|char|short|const|void|uintptr_t|intptr_t|size_t|"
                    r"u?int\d+_t)\s*\**\s*)+\)")


def recorded_value(expr):
    """Whether a replay return is a fixed value: a literal, NULL, or a pointer into a carved region."""
    e = _CASTS.sub("", _norm(expr)).strip()
    while e.startswith("(") and e.endswith(")"):
        e = e[1:-1].strip()
    num = r"-?(?:0x[0-9a-fA-F]+|\d+)[uUlL]*"
    return bool(re.fullmatch(r"%s|NULL|vp_rr_reg\s*\[\s*\d+\s*\](?:\s*\+\s*%s)?" % (num, num), e))


def call_reads_domain(ssa, carve, fn, callee, locs, hop=True):
    """How F's calls to `callee` read the domain `locs` ({(region, off)}): an argument computed from an input
    byte (materialize.access_leaves), or a pointer argument into a carved object that holds input bytes or, with
    `hop`, whose pointer words point to one (what the callee can read through it). [] where none does or the
    arguments cannot be placed."""
    return [why for _k, _kind, _keys, why in call_reads(ssa, carve, fn, callee, locs, hop=hop)]


def region_result(carve, callee):
    """Whether every recorded result of `callee` is a pointer into a carved region: the call hands F a piece of the
    pre-state (the object's allocator), so its replay at that region is no value standing for every input."""
    rs = ((carve.d.get("calls") or {}).get("records") or {}).get(callee) or []
    try:
        return bool(rs) and all(_ret_expect(carve, r, {})[0] == "region" for r in rs)
    except Exception:
        return False


def call_reads(ssa, carve, fn, callee, locs, args=(), hop=True):
    """call_reads_domain with what each reason concerns: [(operand, "computed" | "points", keys, why)], keys the
    (region, off) of `locs` it reads and, for F's integer arguments `args` ({index}), ("arg", index)."""
    import materialize as M
    import slice as S
    held = {}
    for l in locs or ():
        if isinstance(l, tuple) and len(l) == 2 and isinstance(l[0], int):
            held.setdefault(l[0], set()).add(l[1])
    if not held and not args:
        return []
    fns = M._functions(ssa)
    if fn not in fns:
        return []
    lay = M.Layout(M.parse_structs(ssa))
    out = []
    for ln in fns[fn][1]:
        cl = M._CALLRX.match(re.sub(r"^%[\w.$-]+ = ", "", M._DBGRX.sub("", ln.strip())))
        if not cl or cl.group(2) != callee:
            continue
        for k, a in enumerate(S._split_top(cl.group(3))):
            v = S._value(a)
            if not v.startswith("%"):
                continue
            try:
                lv = M.access_leaves(fns, lay, carve, fn, [v])
            except Exception:
                lv = []
            hit = [lf for lf in lv if lf[0] == "load" and any(lf[2] + j in held.get(lf[1], ()) for j in range(lf[3]))]
            own = [lf for lf in lv if lf[0] == "arg" and lf[1] in args]
            if hit or own:
                keys = ({(lf[1], lf[2] + j) for lf in hit for j in range(lf[3]) if lf[2] + j in held[lf[1]]}
                        | {("arg", lf[1]) for lf in own})
                out.append((k, "computed", keys,
                            f"its argument {k} is computed from input bytes at region {hit[0][1]} offset {hit[0][2]}"
                            if hit else f"its argument {k} is computed from {fn}'s argument {own[0][1]}"))
                continue
            ty = (a.strip().split() or [""])[0]
            if not (ty.endswith("*") or ty == "ptr"):
                continue
            try:
                r, _o = M._locate(fns, lay, carve, fn, v, None)
            except Exception:
                continue
            if r in held:
                out.append((k, "points", {(r, o) for o in held[r]},
                            f"its argument {k} points into region {r}, which holds input bytes"))
                continue
            hops = sorted({int(w["to_region"]) for w in (carve.regions.get(r) or {}).get("pointers") or []
                           if w.get("to_region") is not None and int(w["to_region"]) in held}) if hop else []
            if hops:
                out.append((k, "points", {(h, o) for h in hops for o in held[h]},
                            f"its argument {k} points into region {r}, whose pointer words lead to region {hops[0]}, "
                            f"which holds input bytes"))
    return out


def replay_check(target, carve, agent_text, plan, locs, work):
    """C2 over the calls the harness replays (vp_rr_names), plan-first. A callee F's module defines whose run stays in
    the module is not replayed: the build runs its own code and never calls vp_rr_ret for it, so a plan that says
    it is preserved otherwise (symbolic, recorded, bypass) describes a harness the run does not have.
    A replayed callee whose result reaches the vulnerability and whose call reads the domain keeps that influence:
    a recorded value there stands for every input and cuts the vulnerable access off the input, so it is refused."""
    ssa, fn, calls = _replayed(target, carve, agent_text, work)
    out = []
    for nm, inf in calls:
        if inf is None:
            pres = ((plan or {}).get(nm) or {}).get("preserves", "").strip().lower()
            if pres and not pres.startswith("real"):
                out.append(f"C2: the plan says {nm} is preserved as {pres}, but {fn}'s module defines {nm} and its run "
                           f"stays in the module, so the build runs {nm}'s own code on every call and never calls "
                           f"vp_rr_ret for it: its replay cases are not used. State preserves=real; its result follows "
                           f"the bytes it reads, so where it must vary, widen the domain to those bytes")
            continue
        if region_result(carve, nm):                         # pre-state handed to F, not a value over the domain
            continue
        where = call_reads_domain(ssa, carve, fn, nm, locs, hop=False)
        if where:
            what = (f"the address line {inf['address'][0]} accesses" if inf.get("address") else
                    next((e for e in inf.get("evidence") or [] if "decides" in e), "reaching the vulnerable statement"))
            out.append(f"C2: {fn}'s call to {nm} is replayed at its recorded result, but that result decides {what}, "
                       f"and the call reads the domain ({where[0]}): the recorded value stands for every input, so the "
                       f"vulnerable access no longer follows the input. Run {nm}'s own code, or give it a symbolic return "
                       f"constrained by its evidence (constraint=definition|recorded|observed|type; see callee_effects, "
                       f"recorded_calls and run_callee) in a stub with a VP_STUB_PLAN entry")
    return out


def _replayed(target, carve, agent_text, work):
    """(F's module in SSA form, F, [(callee, influence | None)]) over the calls the harness replays, in order. None
    marks a callee F's module defines whose run stays in the module (the build runs its own code); an influence, a
    callee replayed at recorded results only where that result decides the vulnerability. The others are left
    out. (None, None, []) without the IR."""
    names = [n for n in replay_names(agent_text) if ":" not in n]
    if not names or target is None or carve is None:
        return None, None, []
    ll, ssa, line = _vul_ir(target, carve, work)
    if not ll or not ssa:
        return None, None, []
    import stubs
    import stubinfluence
    fn = carve.d["function"]
    try:
        import engine
        indirect = bool(engine.indirect_sites(target))
    except Exception:
        indirect = False
    bodies = stubs._bodies(ll)
    replayed = set(stubs.replayed_defined(ll, fn, names, getattr(target, "harness_callbacks", None) or (),
                                          indirect=indirect))
    cases = rr_cases(agent_text, names)
    leaves, items = leaf_calls(agent_text), rr_case_items(agent_text, names)
    summaries = summary_leaves(agent_text)                     # the callee's leaf answers, not its replay
    try:
        import probes
        standins = probes.standin_replays(ll, engine.closure_standins(target))   # closure.h answers by the replay
    except Exception:
        standins = set()
    out = []
    for nm in names:
        if nm in summaries:
            continue
        redirected = re.search(r"\b%s%s" % (stubs.RR_DEFINED, re.escape(nm)) + stubs.LEAF_DEF, agent_text or "")
        if nm in bodies and nm not in replayed and not redirected and nm not in standins:
            out.append((nm, None))
            continue
        inf = stubinfluence.influence(ssa, fn, nm, sink_line=line)
        if not inf or inf.get("class") != "vulnerability" or not inf.get("decides"):
            continue
        rets = cases.get(nm) or []
        if nm in leaves and redirected:
            # A leaf call returns the input (vp_ret_<callee>), not its recorded result
            rets = replayed_rets(items.get(nm) or [], leaves[nm])
        if not rets or not all(recorded_value(r) for r in rets):
            continue
        out.append((nm, inf))
    return ssa, fn, out


def replay_reads(target, carve, agent_text, locs, work, args=()):
    """[(key, callee, how)] for each (region, off) of `locs` and ("arg", index) of F's integer arguments
    `args` that a call replayed at a recorded result that decides the vulnerability reads. replay_check refuses
    such a location for C_vul's domain; C_p's widening keeps it at its PoC value for the same reason. The size
    operand of the program allocator the build binds to the sized target (allocmodel.program_alloc_site) is left
    out where that call takes no pointer into the carved state: the target's extent follows it."""
    ssa, fn, calls = _replayed(target, carve, agent_text, work)
    try:
        import allocmodel
        site = allocmodel.program_alloc_site(target) or {}
    except Exception:
        site = {}
    out = []
    for nm, inf in calls:
        if inf is None:
            continue
        reads = call_reads(ssa, carve, fn, nm, locs, args=set(args or ()))
        if nm == site.get("callee") and not any(
                kind == "points" for _k, kind, _keys, _w in call_reads(ssa, carve, fn, nm,
                                                                      {(r, 0) for r in carve.regions})):
            reads = [x for x in reads if x[0] != site.get("size_arg")]
        out += [(key, nm, why) for _k, _kind, keys, why in reads for key in sorted(keys, key=str)]
    return out


# ---- a replayed callee that reads the domain is summarized by the main agent, its definition the evidence ----
_MACRO_USE = re.compile(r"\b([A-Z][A-Z0-9_]{2,})\s*\(")
_C_WORDS = {"if", "else", "while", "for", "return", "sizeof", "int", "unsigned", "long", "char", "short", "void",
            "const", "static", "klee_assume", "klee_make_symbolic", "vp_make_symbolic", "NULL", "true", "false",
            "size_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t"}


def shim_definition(target, nm):
    """(path, first line, last line, text) of a shim.h routine (the engine's own libc stand-in the module includes), or
    None; read from the target's shim.h, else from from_task.LIBC."""
    if not (nm or "").startswith("shim_"):
        return None
    path = os.path.join(getattr(target, "directory", "") or "", "shim.h")
    try:
        text = open(path).read()
    except OSError:
        try:
            import from_task
            text, path = from_task.LIBC.get(nm[len("shim_"):]) or "", "shim.h"
        except Exception:
            return None
    m = re.search(r"^static\b[^;{}]*\b%s\s*\([^;{}]*\)\s*\{" % re.escape(nm), text, re.M)
    if not m:
        return None
    depth, i = 0, m.end() - 1
    while i < len(text):
        depth += (text[i] == "{") - (text[i] == "}")
        if depth == 0:
            break
        i += 1
    body = text[m.start():i + 1]
    l0 = text.count("\n", 0, m.start()) + 1
    return path, l0, l0 + body.count("\n"), body


_CL_DEF = re.compile(r"^static\b[^;{}()]*?\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{", re.M)
_CL_VAR = re.compile(r"^static\b[^;{}()=]*?\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])*\s*(?:=[^;]*)?;", re.M)
_RR_ACCESSOR = re.compile(r"\bvp_rr_(?:ret|put|count|mod|at|past_c|arg)\s*\(")


def closure_own_code(text):
    """{name: (start, end)} of the functions a closure.h text defines that answer by their own code, not through a
    replay accessor: the stand-ins whose code is at hand as shim.h's is."""
    text = text or ""
    out = {}
    for m in _CL_DEF.finditer(text):
        depth, i = 0, m.end() - 1
        while i < len(text):
            depth += (text[i] == "{") - (text[i] == "}")
            if depth == 0:
                break
            i += 1
        if not _RR_ACCESSOR.search(text[m.start():i + 1]):
            out[m.group(1)] = (m.start(), i + 1)
    return out


def closure_text_of(target, *texts):
    """The closure text to read: the given texts, else the target's closure.h."""
    given = "\n".join(t for t in texts if t)
    if given:
        return given
    try:
        return open(os.path.join(getattr(target, "directory", "") or "", "closure.h"), errors="replace").read()
    except OSError:
        return ""


def own_code_names(target, *texts):
    """Names of closure.h's own-code stand-ins (closure_own_code) for the target or the given closure texts."""
    return frozenset(closure_own_code(closure_text_of(target, *texts)))


def closure_definition(target, nm, text=None):
    """(path, first line, last line, text) of an own-code stand-in closure.h defines, or None."""
    text = closure_text_of(target, text)
    span = closure_own_code(text).get(nm)
    if not span:
        return None
    body = text[span[0]:span[1]]
    l0 = text.count("\n", 0, span[0]) + 1
    return "closure.h", l0, l0 + body.count("\n"), body


def closure_family(text, nm):
    """The other own-code stand-ins that share a file-scope object of closure.h with nm, through the stand-ins each
    calls: they read one state, so they leave the replay together."""
    own = closure_own_code(text)
    if nm not in own:
        return []
    statics = set(_CL_VAR.findall(re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)))
    words = {f: set(re.findall(r"[A-Za-z_]\w*", text[a:b])) - {f} for f, (a, b) in own.items()}

    def reach(f, seen):
        got = words[f] & statics
        for g in words[f] & set(own):
            if g not in seen:
                seen.add(g)
                got |= reach(g, seen)
        return got
    state = {f: reach(f, {f}) for f in own}
    return sorted(f for f in own if f != nm and state[f] & state[nm])


def definition_lines(target, nm):
    """(path, first line, last line, text) of nm's definition in the program's tree, F's own file aside; None
    without one (an expansion the preprocessor spells out is read where clang is at hand)."""
    shim = shim_definition(target, nm)
    if shim:
        return shim
    own = closure_definition(target, nm)
    if own:
        return own
    try:
        import boundary
        files = boundary._project_files(target)
        own = os.path.basename(getattr(target, "source_file", "") or "")
        hit = boundary._find(files, nm, own) or boundary._find(files, nm, "")       # F's own file too
        if not hit:
            hit = boundary._find_expanded(files, nm, own, target)
    except Exception:
        return None
    if not hit:
        return None
    path, text, span = hit[0], hit[1], hit[2]
    l0 = text.count("\n", 0, span[0]) + 1
    body = text[span[0]:span[1]]
    return path, l0, l0 + body.rstrip("\n").count("\n"), body


def macro_definitions(target, body, limit=4):
    """[(name, file:line, text)] of the project macros `body` calls, each #define with its continuation lines."""
    import evidence as EV
    names = []
    for m in _MACRO_USE.finditer(body or ""):
        if m.group(1) not in names:
            names.append(m.group(1))
    if not names:
        return []
    try:
        files = EV.tree_files(target, (".h", ".c"))
        tree = target.source_tree() or ""
    except Exception:
        return []
    out = []
    for nm in names:
        rx = re.compile(r"^[ \t]*#[ \t]*define[ \t]+%s\b" % re.escape(nm), re.M)
        for p in files:
            t = EV._read(p)
            m = rx.search(t)
            if not m:
                continue
            lines, got = t[m.start():].split("\n"), []
            for l in lines:
                got.append(l)
                if not l.rstrip().endswith("\\"):
                    break
            at = f"{os.path.relpath(p, tree) if tree else p}:{t.count(chr(10), 0, m.start()) + 1}"
            out.append((nm, at, "\n".join(got)[:1200]))
            break
        if len(out) >= limit:
            break
    return out


def recorded_calls_text(carve, nm, limit=4):
    """The PoC run's recorded calls of nm, one line each."""
    import calleefx
    recs = calleefx._records(carve.d if carve is not None else {}, nm)
    if not recs:
        return "  the PoC run's recorded call(s): none"
    out = ["  the PoC run's recorded call(s):"]
    for r in recs[:limit]:
        args = r.get("args")
        a = (", ".join(f"{k}={v}" for k, v in sorted(args.items(), key=lambda kv: str(kv[0])))
             if isinstance(args, dict) else str(args or ""))[:160]
        w = "; ".join(f"arg {x.get('arg')}+{x.get('off')}: {x.get('hex')}" for x in r.get("writes") or [])[:160]
        out.append(f"    call {r.get('seq')} at line {r.get('line')}: args {{{a}}}, returned {r.get('ret')}"
                   + (f", wrote {w}" if w else ""))
    return "\n".join(out)


def summary_entry(nm, defn):
    """The VP_STUB_PLAN entry a summary stub of nm carries."""
    cite = f"{os.path.basename(defn[0])}:{defn[1]}-{defn[2]}" if defn else "<file:lines>"
    return f"{nm}: influences=vulnerability; preserves=summary; constraint=definition {cite}"


POC_PATH_NOTE = (" The PoC check runs the harness concretely on the PoC input, where a symbolic object other than the "
                 "input has no value (the driver fills it) and a klee_assume over it is false, which puts the PoC outside "
                 "the domain (POC_OUTSIDE_DOMAIN): on the PoC's path the summary makes nothing symbolic and asserts "
                 "nothing. Where the call's index and its recorded non-pointer arguments match a recorded call, return "
                 "the recorded result (a recorded pointer as the replay case hands it back); make the result symbolic "
                 "only on the other calls.")


def summary_request(target, carve, fn, nm, inf, where, why=None, draft=False):
    """{"callee", "entry", "text"}: what the agent gets for a replayed callee it must summarize: why, the callee's
    definition with the project macros it uses, the PoC run's recorded calls, and the two admissible answers.
    `draft`: the analysis's draft itself replays the call, so the request stands from the first round."""
    what = (f"the address line {inf['address'][0]} accesses" if inf and inf.get("address") else
            next((e for e in (inf or {}).get("evidence") or [] if "decides" in e), "reaching the vulnerable statement"))
    what = re.sub(r"^(?:that|its) result decides ", "", what)
    defn = definition_lines(target, nm) if target is not None else None
    try:
        tree = (target.source_tree() if target is not None else None) or ""
    except Exception:
        tree = ""
    rel = lambda p: os.path.relpath(p, tree) if tree and p.startswith(tree) else p
    out = [why or (f"CALL SUMMARY ({nm}): the analysis's draft replays {fn}'s call to {nm} at its recorded result, but "
                   f"that result decides {what}, and the call reads the domain ({where}). A recorded value there stands "
                   f"for every input, so summarize {nm} for this vulnerability from your first harness on, instead of "
                   f"replaying it; a harness that keeps the replay at its recorded value is refused before any other "
                   f"check." if draft else
                   f"CALL SUMMARY ({nm}): {fn}'s call to {nm} is replayed at its recorded result, but that result "
                   f"decides {what}, and the call reads the domain ({where}). A recorded value there stands for every "
                   f"input, so summarize {nm} for this vulnerability instead of replaying it.")]
    if defn:
        shown = os.path.basename(defn[0]) if os.path.basename(defn[0]) in ("shim.h", "closure.h") else rel(defn[0])
        out.append(f"  its definition, {shown}:{defn[1]}-{defn[2]}:")
        out += ["    " + l for l in defn[3][:2500].rstrip().split("\n")]
        for mn, at, mt in macro_definitions(target, defn[3]):
            out.append(f"  the macro {mn} it uses, {at}:")
            out += ["    " + l for l in mt.split("\n")]
    else:
        out.append(f"  its definition is not in the program's tree: summarize it from its type and its recorded calls "
                   f"(constraint=type, or constraint=recorded with the recorded values)")
    out.append(recorded_calls_text(carve, nm))
    if defn and nm.startswith("shim_") and os.path.basename(defn[0]) == "shim.h":
        # the engine's own libc routine: its code is in the module already and is pure, so it runs as written
        out.append(f"  answer: {nm} is the engine's own {nm[len('shim_'):]}, defined in shim.h, which the module includes. "
                   f"Remove {nm} from vp_rr_names (leave its slot empty, so the other indices keep) and it runs as "
                   f"written over the symbolic input; that drop is admitted. Do not define {nm} again (a redefinition "
                   f"does not build) and do not give it a symbolic result: a comparison or length routine with a free "
                   f"result at every call forks the run at each one and stands for no input.")
        return {"callee": nm, "entry": f"{nm}: its own code (shim.h)", "text": "\n".join(out)}
    if defn and defn[0] == "closure.h":
        # the tool's own stand-in: its code is in the module already, so it runs as written
        rec = (carve.d.get("calls") or {}).get("records") or {} if carve is not None else {}
        fam = [f for f in closure_family(closure_text_of(target), nm) if f in rec]
        with_ = (f" Remove {', '.join(fam)} with it: " + ("they read" if len(fam) > 1 else "it reads") +
                 f" the stand-ins' state that {nm} reads, and a replayed one leaves that state as the recording "
                 f"never set it.") if fam else ""
        out.append(f"  answer: {nm} is a stand-in closure.h defines, which the module includes, so its code is at "
                   f"hand. Remove {nm} from vp_rr_names (leave its slot empty, so the other indices keep) and it runs "
                   f"as written over the symbolic input; that drop is admitted.{with_} Do not define {nm} again (a "
                   f"redefinition does not build), do not copy it, and do not give its replay a symbolic or assumed "
                   f"result past the recording: its own code already answers every call.")
        return {"callee": nm, "entry": f"{nm}: its own code (closure.h)", "text": "\n".join(out),
                "with": fam}
    out.append("  answer one of:")
    if module_defined(target, defn):
        import stubs
        leaf = stubs.RR_DEFINED + nm
        head = re.sub(r"\s+", " ", defn[3][:defn[3].index(")") + 1] if ")" in defn[3] else nm).strip()
        out.append(f"   (a) its own code: {fn}'s own file defines {nm}, so remove {nm} from vp_rr_names (leave its slot "
                   f"empty, so the other indices keep) and the module's own code runs over the symbolic input "
                   f"(run_callee runs it for you first); or")
        out.append(f"   (b) a summary stub: {fn}'s own file defines {nm}, so a definition of {nm} in the harness or "
                   f"closure.h is a redefinition and does not build; define its leaf instead, in the harness, with the "
                   f"callee's own parameters, `{head.replace(nm, leaf, 1)} {{ ... }}`, and the entry `VP_STUB_PLAN: "
                   f"{summary_entry(nm, defn)}` (keyed by {nm}): {fn}'s calls to {nm} go to that leaf, and the module's "
                   f"own {nm} stays as it is. Remove {nm} from vp_rr_names (slot empty) or leave it there; either way "
                   f"the leaf, not the replay, answers. Its return is symbolic over its type (klee_make_symbolic), "
                   f"narrowed only by klee_assume lines whose identifiers and literals the cited lines give; what it "
                   f"writes through a pointer argument comes from what the definition writes there; on the PoC run's "
                   f"recorded arguments it gives the recorded result." + POC_PATH_NOTE)
        return {"callee": nm, "entry": summary_entry(nm, defn), "text": "\n".join(out)}
    out.append(f"   (a) its own code: the program's definition of {nm}, copied unchanged into closure.h, runs over the "
               f"symbolic input (run_callee runs it for you first); or")
    out.append(f"   (b) a summary stub: define {nm} with the entry `VP_STUB_PLAN: {summary_entry(nm, defn)}`. Its "
               f"return is symbolic over its type (klee_make_symbolic), narrowed only by klee_assume lines whose "
               f"identifiers and literals the cited lines give; what it writes through a pointer argument comes from "
               f"what the definition writes there (a copy from a pointer argument the definition copies from is "
               f"allowed); on the PoC run's recorded arguments it gives the recorded result. Either leave {nm} out of "
               f"vp_rr_names, or make its replay case return the summary's value, which the PoC run's check compares "
               f"with the recording." + POC_PATH_NOTE)
    return {"callee": nm, "entry": summary_entry(nm, defn), "text": "\n".join(out)}


def replay_requests(target, carve, agent_text, plan, locs, work, draft=False):
    """The summary requests of this harness: one per call replay_check refuses for reading the domain."""
    ssa, fn, calls = _replayed(target, carve, agent_text, work)
    out = []
    for nm, inf in calls:
        if inf is None or region_result(carve, nm):
            continue
        where = call_reads_domain(ssa, carve, fn, nm, locs, hop=False)
        if where:
            out.append(summary_request(target, carve, fn, nm, inf, where[0], draft=draft))
    return out


def draft_requests(target, carve, draft_text, ref_blocks, work):
    """The CALL SUMMARY requests the analysis's draft itself calls for, issued before the first round: one per
    call the draft replays at its recorded result whose result decides the vulnerability and whose arguments read the
    domain (replay_check's condition, on the draft and its own entry runs). [] where the draft's runs did not reach F
    or the IR is not at hand; the first round's check asks then."""
    if target is None or carve is None or not ref_blocks or not ref_blocks[0] or not ref_blocks[0].get("reached_F"):
        return []
    try:
        names = replay_names(draft_text)
        locs = input_locations(ref_blocks[0], ref_blocks[1] if len(ref_blocks) > 1 else None, carve=carve, names=names)
        return replay_requests(target, carve, draft_text, stub_plan(draft_text), locs, work, draft=True)
    except Exception:
        return []


def named_round(v):
    """The round that named a callee: `named` holds an int (C2's rule) or {"round", "by"}."""
    return v["round"] if isinstance(v, dict) else v


def named_at(at):
    """Where a callee was named for a summary: a round, or the draft's own check before round 1."""
    return f"round {at}" if at else "the draft's check"


def named_by(v):
    """Which rule named a callee: "C2" (its call reads the domain) or CALL_PAST_RECORDING (the run went past it)."""
    return (v.get("by") or "C2") if isinstance(v, dict) else "C2"


def rr_fallback(text):
    """The text of vp_rr_ret after its switch on the callee index: what a call past the recording returns."""
    body = function_text(_strip_comments(text or ""), "vp_rr_ret") or ""
    m = re.search(r"\bswitch\s*\(\s*c\s*\)\s*\{", body)
    if not m:
        return body
    k, depth = m.end(), 1
    while k < len(body) and depth:
        depth += {"{": 1, "}": -1}.get(body[k], 0)
        k += 1
    return body[k:]


_FALLBACK_OWN = {"vp_rr_past", "vp_rr_past_c", "if", "else", "return", "switch", "sizeof", "klee_assume"}


def past_fallback_zero(text, closure_text=""):
    """Whether a call past the recording still returns the stub's zero: vp_rr_ret's fallback has no symbolic value, no
    havoc word and no call of a function the harness or its closure defines."""
    fb = rr_fallback(text)
    if not fb.strip():
        return True
    if re.search(r"\b(?:klee|vp)_make_symbolic\s*\(|\bvp_hv_\w+\s*\(", fb):
        return False
    defined = defined_functions(text or "") | defined_functions(closure_text or "")
    calls = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", fb)) - _FALLBACK_OWN
    return not (calls & defined)


def ways_back(agent_text, named, closure_text=""):
    """[(callee, how)] for the callees of `named` this harness takes a way back on. A callee C2 named (its call reads the
    domain) is refused while it is replayed at a recorded value ("recorded"). A callee CALL_PAST_RECORDING named is
    refused only while it is still replayed and the fallback past the recording returns the stub's zero ("past"); the
    recorded calls may stay replayed once the calls past the recording are modelled. A default arm of the
    callee's own case models those calls before the fallback; one that gives them a single fixed value is "fixed"."""
    if not named:
        return []
    names = [n for n in replay_names(agent_text) if ":" not in n]
    cases = rr_cases(agent_text, names)
    leaves = summary_leaves(agent_text, closure_text)          # the callee's leaf answers, not its replay
    out = []
    zero = None
    for nm in names:
        if nm not in named or not (cases.get(nm) or []) or nm in leaves:
            continue
        if named_by(named[nm]) == "CALL_PAST_RECORDING":
            arm = callee_past_arm(agent_text, nm, names)
            if arm is None:
                if zero is None:
                    zero = past_fallback_zero(agent_text, closure_text)
                if zero:
                    out.append((nm, "past"))
            elif past_arm_fixed(arm, agent_text, closure_text):
                out.append((nm, "fixed"))
        elif all(recorded_value(r) for r in cases[nm]):
            out.append((nm, "recorded"))
    return out


def callee_past_arm(text, name, names=None):
    """The `default:` arm of a replayed callee's case in vp_rr_ret, where its calls past the recording return before
    the common fallback: (its return expressions, its text), or None when the case has no returning default arm."""
    names = names if names is not None else [n for n in replay_names(text) if ":" not in n]
    if name not in names:
        return None
    body = function_text(_strip_comments(text or ""), "vp_rr_ret") or ""
    m = re.search(r"\bcase\s+%d\s*:\s*switch\s*\(\s*k\s*\)\s*\{" % names.index(name), body)
    if not m:
        return None
    k, depth = m.end(), 1
    while k < len(body) and depth:
        depth += {"{": 1, "}": -1}.get(body[k], 0)
        k += 1
    inner = body[m.end():k - 1]
    d = re.search(r"\bdefault\s*:", inner)
    if not d:
        return None
    arm = inner[d.end():]
    nxt = re.search(r"\bcase\s+\d+\s*:", arm)
    if nxt:
        arm = arm[:nxt.start()]
    rets = re.findall(r"\breturn\s+([^;]*);", arm)
    return (rets, arm) if rets else None


def past_arm_fixed(arm, text, closure_text=""):
    """Whether a callee's default arm gives its calls past the recording one fixed value: no symbolic value, no havoc
    word, no call of a function the harness or its closure defines, and every return a literal or a recorded pointer."""
    rets, body = arm
    if re.search(r"\b(?:klee|vp)_make_symbolic\s*\(|\bvp_hv_\w+\s*\(", body):
        return False
    defined = defined_functions(text or "") | defined_functions(closure_text or "")
    calls = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)) - _FALLBACK_OWN
    if calls & defined:
        return False
    return all(recorded_value(r) for r in rets)


def replays_named(agent_text, named):
    """The callees of `named` ({callee: the round whose C2 asked a summary}) this harness still replays at a
    recorded value: a way back the round refuses before any other check."""
    return [nm for nm, how in ways_back(agent_text, named) if how == "recorded"]


def unsupported_tokens(body, params, symvars, cited, extra=()):
    """[(expression, token)] for each klee_assume of a summary stub, and each expression of `extra` (its conditions,
    returns and writes), naming an identifier or literal the cited lines do not give; the stub's own parameters,
    symbolic variables and locals are its own."""
    own = set(params or ()) | set(symvars or ()) | _C_WORDS
    own |= set(re.findall(r"\b(?:int|unsigned|long|short|char|size_t|u?int\d+_t|bool)\s*\**\s*([A-Za-z_]\w*)\s*[=;\[]",
                          body or ""))
    lits = {int(x, 0) for x in re.findall(r"(?<![\w.])(?:0x[0-9a-fA-F]+|\d+)(?![\w.])", cited or "")}
    out = []
    exprs = [f"klee_assume({e.strip()})" for e in re.findall(r"\bklee_assume\s*\((.*?)\)\s*;", body or "", re.S)]
    exprs += [e.strip() for e in extra or () if e and e.strip()]
    for expr in exprs:
        for tok in re.findall(r"[A-Za-z_]\w*|0x[0-9a-fA-F]+|\d+", expr):
            if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", tok):
                if int(tok, 0) not in lits:
                    out.append((expr, tok))
                    break
            elif tok not in own and not re.search(r"\b%s\b" % re.escape(tok), cited or ""):
                out.append((expr, tok))
                break
    return out


def environment_note(target, carve, nm, closure):
    """For a closure stand-in with no definition in the program's tree: the closure rule's wording."""
    if not closure or target is None:
        return ""
    try:
        import calleefx
        if definition_lines(target, nm) is not None:
            return ""
        rv = sorted(calleefx.recorded_values(target, carve, nm)) if carve is not None else []
    except Exception:
        return ""
    return (f"; {nm} is the environment's (no definition in the program's tree): a return free over its type, "
            f"constraint=recorded {{{', '.join(map(str, rv))}}}, the recorded value one admitted case")


def summary_block(requests, limit=6000):
    """The prompt's CALL SUMMARY block, or ""."""
    text = "\n".join(r.get("text", "") for r in requests or () if r.get("text"))
    return ("\nA CALL TO SUMMARIZE\n" + text[:limit] + ("\n... (cut)" if len(text) > limit else "") + "\n") if text else ""


def declared_poc(text):
    """The input a harness declares as its PoC input (`/* vp_poc: <hex> */`), or None."""
    m = re.search(r"/\*\s*vp_poc:\s*([0-9a-fA-F]*)\s*\*/", text or "")
    return bytes.fromhex(m.group(1)) if m and len(m.group(1)) % 2 == 0 else None


def replay_names(text):
    m = re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', text or "")
    return [n for n in m.group(1).split(",") if n] if m else []


# ------------------------------------------------------------------ the check copy (C1 walker, C2 wrappers)
def _params_of_call(text):
    """The vp_aI globals the locked call passes, by index, and the by-value ones (vp_uI)."""
    call = function_text(text, "vp_harness_call") or ""
    return sorted({int(x) for x in re.findall(r"\bvp_a(\d+)\b", call)}), sorted({int(x) for x in re.findall(r"\bvp_u(\d+)\b", call)})


def _region_cut(carve, rid):
    """The bytes of a region the harness places: the target region cut at the reported size."""
    sz = int(carve.regions[rid]["size"])
    rep = int((carve.d.get("crash") or {}).get("object_size") or 0)
    if rid == carve.target_region and rep and sz > rep and not carve.d.get("split"):
        return rep
    return sz


# The dump's writer, linked as an extra source: not instrumented, so raw system calls are allowed, and the
# C library's I/O (which the instrumented build stands in for) is not used.
IO_C = r"""/* harness_check: the entry dump's writer (check builds only) */
static long vp_gc_sys(long n, long a, long b, long c)
{ long r; __asm__ volatile ("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory"); return r; }
static char vp_gc_buf[65536]; static unsigned vp_gc_len; static long vp_gc_fd = -1;
void vp_gc_flush(void) { if (vp_gc_fd >= 0 && vp_gc_len) vp_gc_sys(1, vp_gc_fd, (long)vp_gc_buf, vp_gc_len); vp_gc_len = 0; }
void vp_gc_c(char ch) { if (vp_gc_len == sizeof vp_gc_buf) vp_gc_flush(); vp_gc_buf[vp_gc_len++] = ch; }
void vp_gc_s(const char *s) { while (*s) vp_gc_c(*s++); }
void vp_gc_x(unsigned long long v) { char t[17]; int k = 0; do { t[k++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v); while (k) vp_gc_c(t[--k]); }
int vp_gc_open(const char *path) { vp_gc_fd = vp_gc_sys(2, (long)path, 01 | 0100 | 02000, 0644); vp_gc_len = 0; return vp_gc_fd >= 0; }
void vp_gc_close(void) { vp_gc_flush(); vp_gc_sys(3, vp_gc_fd, 0, 0); vp_gc_fd = -1; }
/* a read that cannot fault: the bytes go through a pipe, so an unmapped address is EFAULT, not SIGSEGV */
static long vp_gc_pipe[2] = {-1, -1};
int vp_gc_peek(const void *p, unsigned long n, unsigned char *out)
{ int fds[2]; long w;
  if (vp_gc_pipe[0] < 0) { if (vp_gc_sys(22, (long)fds, 0, 0) < 0) return 0; vp_gc_pipe[0] = fds[0]; vp_gc_pipe[1] = fds[1]; }
  w = vp_gc_sys(1, vp_gc_pipe[1], (long)p, (long)n);
  if (w <= 0) return 0;
  vp_gc_sys(0, vp_gc_pipe[0], (long)out, w);
  return w == (long)n; }
void vp_gc_hex(const unsigned char *p, unsigned long n)
{ static unsigned char b[4096]; unsigned long i, k, m;
  for (i = 0; i < n; i += m) { m = n - i < sizeof b ? n - i : sizeof b;
    if (!vp_gc_peek(p + i, m, b)) { vp_gc_s("??"); return; }
    for (k = 0; k < m; k++) { vp_gc_c("0123456789abcdef"[b[k] >> 4]); vp_gc_c("0123456789abcdef"[b[k] & 15]); } } }
"""


def walker_c(carve, dump_path, args, has_reg):
    """C for vp_gc_entry(): from the argument globals over the carve's pointer graph to every region, its
    base, bytes and pointer words, appended to `dump_path`."""
    rids = sorted(carve.regions)
    R = max(rids) + 1
    edges = []
    for rid in rids:
        for p in carve.regions[rid].get("pointers") or []:
            if p.get("to_region") is not None and int(p["to_region"]) in carve.regions:
                edges.append((rid, int(p["off"]), int(p["to_region"]), int(p.get("to_off") or 0)))
    pargs = [(int(a["index"]), int(a["to_region"]), int(a.get("to_off") or 0)) for a in carve.d.get("args") or []
             if a.get("kind") == "ptr" and a.get("to_region") is not None and int(a["index"]) in args
             and int(a["to_region"]) in carve.regions]
    sizes = [(_region_cut(carve, r) if r in carve.regions else 0) for r in range(R)]
    front = [(rid, int(p["off"])) for rid in rids for p in carve.regions[rid].get("unresolved_pointers") or []
             if int(p["off"]) + PTR <= sizes[rid]]
    # loop mode: a cut pointer argument's pointee too, so a fresh object it points to is seen
    cut = ([int(a["index"]) for a in carve.d.get("args") or [] if int(a["index"]) in args
            and (a.get("kind") == "ptr" and a.get("to_region") is None or a.get("kind") == "opaque")]
           if os.environ.get("VP_L_LOOP") == "1" else [])
    L = ["/* harness_check: the state at F's entry, dumped for C1 (check copy only); raw system calls, since",
         "   the instrumented build stands in for the C library's I/O */",
         "#include <string.h>", "#include <stdint.h>",
         '#define VP_GC_PATH "%s"' % dump_path,
         "void vp_gc_c(char ch); void vp_gc_s(const char *s); void vp_gc_x(unsigned long long v);",
         "int vp_gc_open(const char *path); void vp_gc_flush(void); void vp_gc_close(void);",
         "void vp_gc_hex(const unsigned char *p, unsigned long n);",
         "int vp_gc_peek(const void *p, unsigned long n, unsigned char *out);",
         "static const unsigned long vp_gc_size[%d] = {%s};" % (R, ", ".join("%dUL" % s for s in sizes)),
         "static const long vp_gc_edge[%d][4] = {%s};" % (max(1, len(edges)), ", ".join(
             "{%d, %d, %d, %d}" % e for e in edges) or "{-1, 0, 0, 0}"),
         "static const long vp_gc_parg[%d][3] = {%s};" % (max(1, len(pargs)), ", ".join(
             "{%d, %d, %d}" % e for e in pargs) or "{-1, 0, 0}"),
         "static const long vp_gc_front[%d][2] = {%s};" % (max(1, len(front)), ", ".join(
             "{%d, %d}" % e for e in front) or "{-1, 0}"),
         "static void vp_gc_entry(void)",
         "{",
         "    unsigned char *B[%d]; unsigned long e, i; int more = 1;" % R,
         "    if (!vp_gc_open(VP_GC_PATH)) return;",
         "    memset(B, 0, sizeof B);",
         '    vp_gc_s("INPUT\\n");']
    for i in args:
        L.append('    vp_gc_s("ARG %d "); vp_gc_x((unsigned long)(uintptr_t)vp_a%d); vp_gc_c(10);' % (i, i))
    L += ["    for (e = 0; e < %d; e++) {" % len(pargs) if pargs else "    for (e = 0; e < 0; e++) {",
          "        void *v = 0; long a = vp_gc_parg[e][0];"]
    for i in args:
        L.append("        if (a == %d) v = vp_a%d;" % (i, i))
    L += ["        if (v && !B[vp_gc_parg[e][1]]) B[vp_gc_parg[e][1]] = (unsigned char *)v - vp_gc_parg[e][2];",
          "    }"]
    if has_reg:
        L.append("    for (i = 0; i < %d; i++) if (!B[i] && i < sizeof vp_rr_reg / sizeof vp_rr_reg[0]) "
                 "B[i] = vp_rr_reg[i];" % R)
    L += ["    while (more) { more = 0;",
          "        for (e = 0; e < %d; e++) {" % len(edges),
          "            long r = vp_gc_edge[e][0], t = vp_gc_edge[e][2]; unsigned char *v = 0;",
          "            if (!B[r] || B[t]) continue;",
          "            if (!vp_gc_peek(B[r] + vp_gc_edge[e][1], sizeof v, (unsigned char *)&v)) v = 0;",
          "            if (v) { B[t] = v - vp_gc_edge[e][3]; more = 1; }",
          "        } }",
          "    for (e = 0; e < %d; e++) {" % len(edges),
          "        long r = vp_gc_edge[e][0]; unsigned char *v = 0;",
          "        if (!B[r]) continue;",
          "        if (!vp_gc_peek(B[r] + vp_gc_edge[e][1], sizeof v, (unsigned char *)&v)) v = 0;",
          '        vp_gc_s("PTR "); vp_gc_x(r); vp_gc_c(32); vp_gc_x(vp_gc_edge[e][1]); vp_gc_c(32); vp_gc_x((unsigned long)v); vp_gc_c(10);',
          "    }",
          "    for (i = 0; i < %d; i++) {" % R,
          "        if (!B[i] || !vp_gc_size[i]) continue;",
          '        vp_gc_s("REG "); vp_gc_x(i); vp_gc_c(32); vp_gc_x((unsigned long)B[i]); vp_gc_c(32); vp_gc_x(vp_gc_size[i]); vp_gc_c(32); vp_gc_flush();',
          "        vp_gc_hex(B[i], vp_gc_size[i]); vp_gc_c(10); vp_gc_flush();",
          "    }",
          "    for (e = 0; e < %d; e++) {" % len(front),
          "        long r = vp_gc_front[e][0]; unsigned char *v = 0;",
          "        if (!B[r]) continue;",
          "        if (!vp_gc_peek(B[r] + vp_gc_front[e][1], sizeof v, (unsigned char *)&v)) v = 0;",
          "        if (!v) continue;",
          '        vp_gc_s("FRONT "); vp_gc_x(r); vp_gc_c(32); vp_gc_x(vp_gc_front[e][1]); vp_gc_c(32); vp_gc_flush();',
          "        vp_gc_hex(v, 8); vp_gc_c(10); vp_gc_flush();",
          "    }"]
    for i in cut:
        L.append('    if (vp_a%d) { vp_gc_s("FRONTARG %x "); vp_gc_flush(); vp_gc_hex((const unsigned char *)vp_a%d, 8); '
                 'vp_gc_c(10); vp_gc_flush(); }' % (i, i, i))
    L += ['    vp_gc_s("ENTRY\\n");',
          "    vp_gc_close();",
          "}"]
    return "\n".join(L)


def wrappers_c(carve, names, dump_path):
    """C wrapping the harness's replay (renamed vp_gc_rr_*_h): log each result and the bytes each recorded
    write leaves, per callee (the agent's own vp_rr_names order) and call number."""
    rec = (carve.d.get("calls") or {}).get("records") or {}
    rows = []
    for c, nm in enumerate(names):
        for r in rec.get(nm) or []:
            for w in r.get("writes") or []:
                n = len(bytes.fromhex(w.get("hex") or ""))
                if n:
                    rows.append((c, int(r["seq"]), int(w["arg"]), int(w["off"]), n))
    blk = []
    for c, nm in enumerate(names):
        for r in rec.get(nm) or []:
            n = len(bytes.fromhex((r.get("block") or {}).get("hex") or ""))
            if n:
                blk.append((c, int(r["seq"]), min(n, 65536)))
    # the bytes before an interior pointer the replay hands back, where the recorder kept them
    import materialize
    pre = [(c, int(r["seq"]), ib[0]) for c, nm in enumerate(names) for r in rec.get(nm) or []
           for ib in [materialize.interior_block(carve, r)] if ib and ib[1] is not None and ib[0] <= 4096]
    # the results that point into a program global: the variant's storage base is logged beside them
    import probes
    glb = [(c, int(r["seq"]), probes.global_key(r["ret_global"]["name"]), int(r["ret_global"]["off"]))
           for c, nm in enumerate(names) for r in rec.get(nm) or [] if (r.get("ret_global") or {}).get("name")]
    L = ["/* harness_check: the replayed results, logged for C2 (check copy only) */",
         "static const long vp_gc_b[%d][3] = {%s};" % (max(1, len(blk)), ", ".join(
             "{%d, %d, %d}" % b for b in blk) or "{-1, 0, 0}"),
         "static const long vp_gc_p[%d][3] = {%s};" % (max(1, len(pre)), ", ".join(
             "{%d, %d, %d}" % p for p in pre) or "{-1, 0, 0}"),
         "unsigned long long vp_gc_rr_ret_h(int c);",
         "void vp_gc_rr_out_h(int c, int a, void *p);",
         "static unsigned vp_gc_k[%d];" % max(1, len(names)),
         "static const long vp_gc_w[%d][5] = {%s};" % (max(1, len(rows)), ", ".join(
             "{%d, %d, %d, %d, %d}" % r for r in rows) or "{-1, 0, 0, 0, 0}"),
         "unsigned long long vp_rr_ret(int c)",
         "{",
         "    unsigned long long v = vp_gc_rr_ret_h(c);",
         "    if (vp_gc_open(VP_GC_PATH)) { vp_gc_s(\"RET \"); vp_gc_x(c); vp_gc_c(32); vp_gc_x(c >= 0 && c < %d ? vp_gc_k[c] : 0u); "
         "vp_gc_c(32); vp_gc_x(v); vp_gc_c(10);" % len(names),
         "      { unsigned long e; for (e = 0; e < %d; e++) if (vp_gc_b[e][0] == c && c >= 0 && c < %d && vp_gc_b[e][1] == (long)vp_gc_k[c] && v) {" % (len(blk), len(names)),
         "          vp_gc_s(\"RETB \"); vp_gc_x(c); vp_gc_c(32); vp_gc_x(vp_gc_k[c]); vp_gc_c(32);",
         "          vp_gc_hex((const unsigned char *)(uintptr_t)v, (unsigned long)vp_gc_b[e][2]); vp_gc_c(10); } }",
         "      { unsigned long e; for (e = 0; e < %d; e++) if (vp_gc_p[e][0] == c && c >= 0 && c < %d && vp_gc_p[e][1] == (long)vp_gc_k[c] && v) {" % (len(pre), len(names)),
         "          vp_gc_s(\"RETP \"); vp_gc_x(c); vp_gc_c(32); vp_gc_x(vp_gc_k[c]); vp_gc_c(32);",
         "          vp_gc_hex((const unsigned char *)(uintptr_t)v - vp_gc_p[e][2], (unsigned long)vp_gc_p[e][2]); vp_gc_c(10); } }",
         *([
         "      { static const unsigned long vp_gc_g[%d][4] = {%s}; unsigned long e;" % (len(glb), ", ".join(
             "{%dUL, %dUL, 0x%xUL, %dUL}" % g for g in glb)),
         "        for (e = 0; e < %d; e++) if (c >= 0 && c < %d && vp_gc_g[e][0] == (unsigned long)c && vp_gc_g[e][1] == vp_gc_k[c]) {" % (len(glb), len(names)),
         "          extern void *vp_module_storage_cur(unsigned key, unsigned long n, int ro_ok) __attribute__((weak));",
         "          void *q = vp_module_storage_cur ? vp_module_storage_cur((unsigned)vp_gc_g[e][2], vp_gc_g[e][3] + 1, 1) : 0;",
         "          vp_gc_s(\"RETG \"); vp_gc_x(c); vp_gc_c(32); vp_gc_x(vp_gc_k[c]); vp_gc_c(32); vp_gc_x((unsigned long)q); vp_gc_c(10); } }",
         ] if glb else []),
         "      vp_gc_close(); }",
         "    if (c >= 0 && c < %d) vp_gc_k[c]++;" % len(names),
         "    return v;",
         "}",
         "void vp_rr_out(int c, int a, void *p)",
         "{",
         "    unsigned long e; unsigned k = (c >= 0 && c < %d) ? vp_gc_k[c] : 0u;" % len(names),
         "    vp_gc_rr_out_h(c, a, p);",
         "    if (!p) return;",
                  "    if (!vp_gc_open(VP_GC_PATH)) return;",
         "    for (e = 0; e < %d; e++) {" % len(rows),
         "        if (vp_gc_w[e][0] != c || vp_gc_w[e][1] != (long)k || vp_gc_w[e][2] != a) continue;",
         '        vp_gc_s("OUT "); vp_gc_x(c); vp_gc_c(32); vp_gc_x(k); vp_gc_c(32); vp_gc_x(a); vp_gc_c(32); vp_gc_x(vp_gc_w[e][3]); vp_gc_c(32);',
         "        vp_gc_hex((unsigned char *)p + vp_gc_w[e][3], (unsigned long)vp_gc_w[e][4]); vp_gc_c(10);",
         "    }",
         "    vp_gc_close();",
         "}"]
    return "\n".join(L)


def check_variant(text, carve, dump_path):
    """The check copy of a harness: vp_gc_entry() called first in vp_harness_call, the replay wrapped."""
    call = function_text(text, "vp_harness_call")
    if call is None:
        raise CheckError("vp_harness_call is missing")
    args, _byval = _params_of_call(text)
    names = replay_names(text)
    t = text
    if names and re.search(r"\bvp_rr_ret\s*\(", t):
        t = re.sub(r"\bvp_rr_ret\b", "vp_gc_rr_ret_h", t)
        t = re.sub(r"\bvp_rr_out\b", "vp_gc_rr_out_h", t)
        wrap = wrappers_c(carve, names, dump_path)
    else:
        wrap = ""
    has_reg = bool(re.search(r"\bvp_rr_reg\s*\[", t))
    walker = walker_c(carve, dump_path, args, has_reg)
    call2 = function_text(t, "vp_harness_call")
    k = t.index(call2)
    brace = t.index("{", k)
    head = t[:k] + "\n" + walker + "\n" + ("\n" + wrap + "\n" if wrap else "")
    return head + t[k:brace + 1] + "\n    vp_gc_entry();" + t[brace + 1:]


def parse_dump(path):
    """[block] per input, in order (every number in the dump is hex)."""
    blocks, cur = [], None
    try:
        lines = open(path, errors="replace").read().split("\n")
    except OSError:
        return []
    h = lambda x: int(x, 16)
    for ln in lines:
        p = ln.split(" ")
        try:
            if p[0] == "INPUT":
                cur = {"args": {}, "regs": {}, "ptrs": {}, "rets": [], "outs": [], "front": {}, "reached_F": False,
                       "partial": []}
                blocks.append(cur)
            elif cur is None:
                continue
            elif p[0] == "RET" and len(p) >= 4:
                cur["rets"].append((h(p[1]), h(p[2]), h(p[3])))
            elif p[0] == "RETG" and len(p) >= 4:
                cur.setdefault("retg", {})[(h(p[1]), h(p[2]))] = h(p[3])
            elif p[0] == "RETB" and len(p) >= 4:
                cur.setdefault("retb", {})[(h(p[1]), h(p[2]))] = bytes.fromhex(p[3]) if "?" not in p[3] else b""
            elif p[0] == "RETP" and len(p) >= 4:
                cur.setdefault("retp", {})[(h(p[1]), h(p[2]))] = bytes.fromhex(p[3]) if "?" not in p[3] else b""
            elif p[0] == "OUT" and len(p) >= 6:
                cur["outs"].append((h(p[1]), h(p[2]), h(p[3]), h(p[4]), p[5]))
            elif p[0] == "ARG" and len(p) >= 3:
                cur["args"][int(p[1])] = h(p[2])
            elif p[0] == "PTR" and len(p) >= 4:
                cur["ptrs"][(h(p[1]), h(p[2]))] = h(p[3])
            elif p[0] == "REG" and len(p) >= 4:
                hx = p[4] if len(p) > 4 else ""
                n = h(p[3])
                if len(hx) != 2 * n:
                    cur["partial"].append(h(p[1]))
                cur["regs"][h(p[1])] = (h(p[2]), bytes.fromhex(hx[:len(hx) // 2 * 2]))
            elif p[0] == "FRONT" and len(p) >= 4:
                cur["front"][(h(p[1]), h(p[2]))] = bytes.fromhex(p[3][:16]) if "?" not in p[3] else b""
            elif p[0] == "FRONTARG" and len(p) >= 3:
                cur.setdefault("frontarg", {})[h(p[1])] = bytes.fromhex(p[2][:16]) if "?" not in p[2] else b""
            elif p[0] == "ENTRY":
                cur["reached_F"] = not cur["partial"]
        except ValueError:
            if cur is not None:
                cur["partial"].append("?")
    return blocks


# ------------------------------------------------------------------ comparisons
def _masks(carve, rid):
    """{offset: kind} of a region's words that are not plain captured bytes."""
    r = carve.regions[rid]
    m = {}
    for kind in ("pointers", "unresolved_pointers", "functions"):
        for p in r.get(kind) or []:
            for k in range(PTR):
                m[int(p["off"]) + k] = kind
    return m


def compare_state(carve, got, ref=None, stub=None):
    """C1: the agent's block on its PoC input against the draft's (ref) or the carve. Captured bytes equal,
    pointer words point to the same region and offset, unresolved (frontier) words free (additions). A stub
    region (stub_regions) is the closure's: its bytes and words are free, its changed offsets listed."""
    fails, adds, stub, sstate = [], [], stub or {}, {}
    if got is None:
        return {"ok": False, "failures": ["C1: the harness did not reach F's entry on the PoC input"], "additions": []}
    if not got.get("reached_F"):
        fails.append("C1: the state at F's entry could not be read in full (region %s)" % (got.get("partial") or "?"))
    for rid in sorted(carve.regions):
        size = _region_cut(carve, rid)
        want_reached = (rid in (ref or {}).get("regs", {})) if ref is not None else True
        if rid not in got["regs"]:
            if want_reached and (ref is not None or size):
                fails.append(f"C1: region {rid} ({size} bytes, {carve.regions[rid].get('role')}) is not reached from "
                             f"F's arguments at F's entry as the carve has it")
            continue
        base, b = got["regs"][rid]
        want = (ref["regs"][rid][1] if ref is not None and rid in ref["regs"] else carve.materialized_bytes(rid)[:size])
        mask = _masks(carve, rid)
        bad = [o for o in range(min(len(b), len(want))) if o not in mask and b[o] != want[o]]
        if rid in stub:
            sstate[rid] = {"struct": stub[rid], "changed": [o for o in range(min(len(b), len(want))) if b[o] != want[o]]}
            continue
        for o in bad[:3]:
            fails.append(f"C1: region {rid} offset {o} is 0x{b[o]:02x} at F's entry, the carve has 0x{want[o]:02x}")
        if len(bad) > 3:
            fails.append(f"C1: region {rid}: {len(bad)} carved bytes changed in all")
        for p in carve.regions[rid].get("unresolved_pointers") or []:
            o = int(p["off"])
            w = b[o:o + PTR]
            if any(w) and (ref is None or rid not in ref["regs"] or ref["regs"][rid][1][o:o + PTR] != w):
                adds.append({"region": rid, "off": o, "kind": "frontier word", "value": w.hex()})
    for (r, o), v in sorted(got["ptrs"].items()):
        p = carve.pointer_at(r, o)
        if p is None or r in stub:
            continue
        t, to = int(p["to_region"]), int(p.get("to_off") or 0)
        tb = (got["regs"].get(t) or (None,))[0]
        if tb is not None and v != tb + to:
            fails.append(f"C1: the pointer word at region {r} offset {o} does not point to region {t} offset {to}")
    # a region the PoC run holds inside another shares its memory: laid at the holder's base plus its offset
    import materialize
    tr = carve.target_region
    for rid, (x, off) in sorted(materialize.held_regions(carve, set(carve.regions) - {tr} - set(stub)).items()):
        if rid in got["regs"] and x in got["regs"]:
            d, sx = got["regs"][rid][0] - got["regs"][x][0], int(carve.regions[x]["size"])
            if d != off:
                fails.append(f"C1: region {rid} ({carve.regions[rid]['size']} bytes) lies inside region {x} at offset "
                             f"{off} in the PoC run, but the harness lays it "
                             + (f"at region {x}'s base + {d}" if 0 <= d < sx else f"outside region {x} ({d:+d} bytes "
                                                                                  f"from its base)")
                             + f"; lay it at region {x}'s base + {off}, so the two share memory as in the PoC run")
    for a in carve.d.get("args") or []:
        i = int(a["index"])
        if i not in got["args"]:
            continue
        v = got["args"][i]
        k = a.get("kind")
        if ref is not None and i in ref.get("args", {}) and k in ("int", "null", "float"):
            if v != ref["args"][i]:
                fails.append(f"C1: argument {i} ({a.get('name')}) must be 0x{ref['args'][i]:x} on the PoC input, the value "
                             f"the draft passes; this harness passes 0x{v:x}")
        elif k == "null" and v:
            fails.append(f"C1: argument {i} ({a.get('name')}) is non-null; the PoC run passed NULL")
        elif k == "int" and ref is None and (v & 0xffffffffffffffff) != (int(a.get("value") or 0) & 0xffffffffffffffff):
            fails.append(f"C1: argument {i} ({a.get('name')}) must be {a.get('value')} on the PoC input, the value the "
                         f"PoC run passed; this harness passes {v}")
        elif k == "ptr" and a.get("to_region") is not None and int(a["to_region"]) in got["regs"]:
            if v != got["regs"][int(a["to_region"])][0] + int(a.get("to_off") or 0):
                fails.append(f"C1: argument {i} ({a.get('name')}) does not point to region {a['to_region']} "
                             f"offset {a.get('to_off') or 0}")
        elif (k == "ptr" and a.get("to_region") is None or k == "opaque") and v:
            adds.append({"arg": i, "kind": "cut argument", "value": "%x" % v})
    return {"ok": not fails, "failures": fails, "additions": adds, "stub_state": sstate}


def _ret_expect(carve, r, regs):
    """(kind, value) of a recorded result: ("exact", int), ("region", addr), or ("nonzero", None)."""
    import materialize
    raw = bytes.fromhex(r.get("ret") or "")
    v = int.from_bytes(raw[:8], "little") if raw else 0
    if len(raw) == 8 and v:
        at = materialize._region_at(carve, v)
        if at:
            base = (regs.get(at[0]) or (None,))[0]
            return ("region", None if base is None else base + at[1])
        rg = r.get("ret_global") or {}
        if rg.get("name"):
            # a pointer into a program global: the running variant's own storage at the recorded offset
            return ("global", rg["name"], int(rg["off"]), v)
        if (r.get("block") or {}).get("hex") or materialize._pointer_like(raw):
            return ("nonzero", None)
    return ("exact", v & ((1 << (8 * len(raw))) - 1) if raw else 0, len(raw))


def _carved_block(carve, rr, nm, k):
    """The carved bytes at a recorded result that points into a region captured at another call (the region
    holds that call's bytes, not this one's), else b""."""
    import materialize
    raw = bytes.fromhex((rr or {}).get("ret") or "")
    regions = getattr(carve, "regions", None) or {}
    at = materialize._region_at(carve, int.from_bytes(raw, "little")) if len(raw) == 8 and regions else None
    cal = (regions[at[0]].get("callee") or {}) if at else {}
    if not cal or (cal.get("name"), int(cal.get("seq", -1))) == (nm, k):
        return b""
    return carve.region_bytes(at[0])[at[1]:]


def compare_calls(carve, got, names, checked=None, summarized=(), own_code=()):
    """C2: on the PoC path, the k-th call of each recorded callee returns the recorded value and leaves the
    recorded bytes. `names` is the harness's own vp_rr_names; `checked` the callees that must be replayed;
    `summarized` those the harness summarizes instead (summary_stubs, summary_leaves), whose drop is admitted."""
    import materialize
    rec = (carve.d.get("calls") or {}).get("records") or {}
    fails = []
    for nm in sorted(set(checked or []) - set(names) - set(summarized or ())):
        if nm.startswith("shim_"):                           # shim.h's own code runs in its place
            continue
        if nm in own_code:                                   # closure.h's own code runs in its place
            continue
        if rec.get(nm) and not re.fullmatch(_ALLOC, nm):     # the allocator's own code is always accepted
            fails.append(f"C2: the recorded callee {nm} is no longer replayed (vp_rr_names drops it); a stub of {nm} "
                         f"in the harness with the entry `VP_STUB_PLAN: {nm}: influences=vulnerability; "
                         f"preserves=summary; constraint=definition <file:lines>` (or constraint=source "
                         f"<file:lines>; bound=...), whose cited lines the stub check accepts, is admitted in its place "
                         f"(a summary, as the CALL SUMMARY answer (b) describes it)")
    if got is None:
        return {"ok": not fails, "failures": fails}
    for c, k, v in got["rets"]:
        if c >= len(names):
            continue
        nm = names[c]
        rr = next((r for r in rec.get(nm) or [] if int(r["seq"]) == k), None)
        if rr is None:
            continue                                   # past the recording
        exp = _ret_expect(carve, rr, got["regs"])
        if exp[0] == "exact":
            w = exp[2] if len(exp) > 2 else 8
            vv = v & ((1 << (8 * w)) - 1) if w and w < 8 else v
            if vv != exp[1]:
                fails.append(f"C2: {nm} call {k} returned 0x{vv:x}, the PoC run's call returned 0x{exp[1]:x}")
        elif exp[0] == "global":
            base = (got.get("retg") or {}).get((c, k))
            want = base + exp[2] if base else exp[3]       # no such global in the module: the PoC run's address
            if v != want:
                fails.append(f"C2: {nm} call {k} returned 0x{v:x}, not the module's own {exp[1]} at offset {exp[2]}"
                             + (f" (0x{want:x}: its storage at 0x{base:x})" if base else
                                f" (the module holds no such global, so the PoC run's 0x{want:x})"))
        elif exp[0] == "region" and exp[1] is not None and v != exp[1]:
            fails.append(f"C2: {nm} call {k} returned a pointer that is not the recorded one into the carved state")
        elif exp[0] == "nonzero" and not v:
            fails.append(f"C2: {nm} call {k} returned NULL, the PoC run's call returned a pointer")
    for (c, k), b in (got.get("retb") or {}).items():
        if c >= len(names):
            continue
        rr = next((r for r in rec.get(names[c]) or [] if int(r["seq"]) == k), None)
        want = bytes.fromhex(((rr or {}).get("block") or {}).get("hex") or "")[:len(b)]
        if want and b:
            words = materialize.opaque_words(want) | materialize.opaque_words(b)
            held = _carved_block(carve, rr, names[c], k)
            bad = [o for o in range(min(len(b), len(want))) if b[o] != want[o] and o not in words
                   and not (o < len(held) and b[o] == held[o])]
            if bad:
                fails.append(f"C2: {names[c]} call {k} returned a block whose byte {bad[0]} is 0x{b[bad[0]]:02x}, "
                             f"the PoC run's block has 0x{want[bad[0]]:02x}")
    for (c, k), b in (got.get("retp") or {}).items():
        if c >= len(names):
            continue
        rr = next((r for r in rec.get(names[c]) or [] if int(r["seq"]) == k), None)
        ib = materialize.interior_block(carve, rr) if rr else None
        if ib and ib[1] is not None and b:
            words = materialize.opaque_words(ib[1]) | materialize.opaque_words(b)
            bad = [o for o in range(min(len(b), len(ib[1]))) if b[o] != ib[1][o] and o not in words]
            if bad:
                fails.append(f"C2: {names[c]} call {k} returned a pointer {ib[0]} bytes into its block, but byte {bad[0]} "
                             f"of the {ib[0]} before it is 0x{b[bad[0]]:02x}, the PoC run's block has 0x{ib[1][bad[0]]:02x}; "
                             f"the replay hands back the whole block, the bytes before the pointer included")
    for c, k, a, off, hx in got["outs"]:
        if c >= len(names):
            continue
        nm = names[c]
        rr = next((r for r in rec.get(nm) or [] if int(r["seq"]) == k), None)
        for w in (rr or {}).get("writes") or []:
            if int(w["arg"]) == a and int(w["off"]) == off:
                want = bytes.fromhex(w["hex"])
                if len(want) == 8 and (materialize._pointer_like(want) or materialize._rr_word(carve, want)):
                    continue                           # a relocated pointer
                if any(int(x["arg"]) == a and int(x["off"]) <= off and off + len(want) <= int(x["off"]) + 8
                       for x in rr.get("blocks") or []):
                    continue                           # bytes of a pointer to a block the replay copies afresh
                if bytes.fromhex(hx) != want:
                    fails.append(f"C2: {nm} call {k} wrote {hx[:32]} through argument {a} at +{off}, the PoC run's "
                                 f"call wrote {w['hex'][:32]}")
    return {"ok": not fails, "failures": fails}


def recorded_words(carve, names, c, k):
    """The bytes of the address words in the PoC run's block of call k of names[c]. The check build's addresses
    there lie below 2^32 and move between runs (opaque_words does not see them)."""
    import materialize
    if carve is None or not names or not 0 <= c < len(names):
        return set()
    recs = ((carve.d.get("calls") or {}).get("records") or {}).get(names[c]) or []
    rr = next((r for r in recs if int(r.get("seq", -1)) == k), None)
    return materialize.opaque_words(bytes.fromhex(((rr or {}).get("block") or {}).get("hex") or ""))


def input_locations(b0, b1, carve=None, names=None):
    """The entry bytes that follow the input: those that differ between the PoC and the perturbed run, pointer
    words aside (an address moves between runs); a frontier word's pointee as ("front", r, off, k). `names` is
    the harness's vp_rr_names: the address words of a replayed block are the PoC run's (recorded_words)."""
    out = set()
    if not b0 or not b1:
        return out
    for rid, (_base, x) in b0["regs"].items():
        y = (b1["regs"].get(rid) or (0, b""))[1]
        mask = _masks(carve, rid) if carve is not None and rid in carve.regions else {}
        out |= {(rid, o) for o in range(min(len(x), len(y))) if x[o] != y[o] and o not in mask}
    for key, x in (b0.get("front") or {}).items():
        y = (b1.get("front") or {}).get(key) or b""
        out |= {("front", key[0], key[1], k) for k in range(min(len(x), len(y))) if x[k] != y[k]}
    for i, x in (b0.get("frontarg") or {}).items():
        y = (b1.get("frontarg") or {}).get(i) or b""
        out |= {("frontarg", i, k) for k in range(min(len(x), len(y))) if x[k] != y[k]}
    # the replay's results and written bytes that follow the input (a leaf or a block the input fills)
    r1 = {(c, k): v for c, k, v in b1.get("rets") or []}
    out |= {("ret", c, k) for c, k, v in b0.get("rets") or [] if (c, k) in r1 and r1[(c, k)] != v
            and v < (1 << 32) and r1[(c, k)] < (1 << 32)}
    for key, x in (b0.get("retb") or {}).items():
        y = (b1.get("retb") or {}).get(key) or b""
        words = materialize_words(x) | materialize_words(y) | recorded_words(carve, names, key[0], key[1])
        out |= {("retb", key[0], key[1], o) for o in range(min(len(x), len(y))) if x[o] != y[o] and o not in words}
    o1 = {(c, k, a, off): hx for c, k, a, off, hx in b1.get("outs") or []}
    out |= {("out", c, k, a, off) for c, k, a, off, hx in b0.get("outs") or [] if o1.get((c, k, a, off), hx) != hx}
    kinds = {int(a["index"]): a.get("kind") for a in (carve.d.get("args") or [])} if carve is not None else {}
    out |= {("arg", i) for i, v in b0["args"].items() if b1["args"].get(i) != v
            and kinds.get(i) in ("int", "float", "null")}
    return out


_REPLAYED = ("ret", "retb", "out")


def pinned_locations(locs_d, names_d, locs_a, names_a):
    """The draft's input locations the harness no longer has. A replayed call's location is its callee's,
    whatever the callee's index in vp_rr_names; a callee the harness no longer replays runs its own code, so its
    locations are not counted (C2 admits the drop or refuses it)."""
    def named(locs, names):
        nm = lambda c: names[c] if isinstance(c, int) and 0 <= c < len(names) else c
        return {(x[0], nm(x[1])) + tuple(x[2:]) if x[0] in _REPLAYED else x for x in locs}
    gone = set(names_d) - set(names_a)
    return sorted((x for x in named(locs_d, names_d) - named(locs_a, names_a)
                   if not (x[0] in _REPLAYED and x[1] in gone)), key=str)


def materialize_words(raw):
    """The bytes of the pointer-like words of a block (addresses move between runs)."""
    import materialize
    return materialize.opaque_words(raw)


def _is_ptr_arg(b, i):
    return (b["args"].get(i) or 0) >= (1 << 32)


def perturbed(poc):
    return bytes((x ^ 0xa5) for x in poc)


# ------------------------------------------------------------------ the native run and the whole check
def run_native(target, text, n, inputs, work, carve, module=None, past_assume=False):
    """Build the check copy natively (the derivation's own replay build) and run it on `inputs`.
    past_assume: every input after the first reaches F even where a klee_assume excludes it."""
    import contract as contract_mod
    from engine import write_text
    os.makedirs(work, exist_ok=True)
    dump = os.path.abspath(os.path.join(work, "entry_dump.txt"))
    if os.path.exists(dump):
        os.remove(dump)
    hpath = os.path.join(work, "harness_check.c")
    write_text(hpath, check_variant(text, carve, dump))
    io = os.path.abspath(os.path.join(work, "vp_gc_io.c"))
    write_text(io, IO_C)
    binary, _ = contract_mod._build_replay_sink(target, hpath, n, os.path.join(work, "replay"), extra_sources=(io,),
                                                module=module)
    blocks = []
    for k, inp in enumerate(inputs):
        if os.path.exists(dump):
            os.remove(dump)
        env = dict(os.environ, VP_RUN_PAST_ASSUME="1") if past_assume and k else None
        try:
            list(contract_mod._replay_lines(binary, [bytes(inp).hex()], os.path.join(work, "run%d" % k), full=True,
                                            env=env))
        except Exception as e:                 # a replay that dies after F's entry still dumped the entry
            pass
        got = parse_dump(dump)
        blocks.append(got[0] if got else None)
        if os.path.exists(dump):
            os.replace(dump, os.path.join(work, "entry_dump_%d.txt" % k))
    return blocks


def check(target, carve, draft_text, agent_text, poc, n, work, *, after_patches=True, draft_closure="",
          agent_closure=None, f_idents=(), ref_blocks=None, checked=None, module=None, require_plan=True,
          state_bound=False, named=None, requests=None, shown=None):
    """C1-C3 and the domain lock for one agent harness. `ref_blocks` are the draft's [PoC, perturbed] blocks
    (run once per task, returned in the result for reuse)."""
    fn = carve.d["function"]
    res = {"ok": False, "additions": [], "ref_blocks": ref_blocks}
    agent_text = without_tool_bounds(carve, draft_text, agent_text)      # the tool's own lines
    plan, plan_rec = stub_plan(agent_text, agent_closure), []
    # the callees this harness summarizes instead of replaying: a stub under the callee's name or its leaf
    summarized = set(summary_stubs(agent_text, agent_closure or "", plan)) | set(summary_leaves(agent_text, agent_closure or ""))
    # a callee an earlier round asked a summary for, replayed at its recorded value again: refused first
    back = ways_back(agent_text, named or {}, agent_closure or "")
    if back:
        nm, how = back[0]
        at = named_at(named_round(named[nm]))
        if how == "past":
            msg = (f"C2: {nm} was named for a summary in {at} because the run called it past its recording, and "
                   f"vp_rr_ret still returns the stub's zero past the recording; keep the recorded calls replayed and "
                   f"model the calls past the recording (a summary, a symbolic result under its evidence, or its own "
                   f"code); the request stands (CALL SUMMARY) and this harness is refused before any other check")
        elif how == "fixed":
            arm = callee_past_arm(agent_text, nm)
            vals = ", ".join(sorted({_CASTS.sub("", _norm(r)).strip() for r in arm[0]})) if arm else "one value"
            msg = (f"C2: {nm} was named for a summary in {at} because the run called it past its recording, and its "
                   f"replay case returns the fixed value {vals} past the recording; one value stands for one input where "
                   f"{nm}'s calls past the recording return others, so the summary's value is symbolic over {nm}'s type "
                   f"(klee_make_symbolic), narrowed only by klee_assume lines whose literals the cited definition gives, or "
                   f"{nm} runs its own code (run_callee); the recorded calls stay replayed; the request stands (CALL SUMMARY) "
                   f"and this harness is refused before any other check")
        else:
            msg = (f"C2: {nm} was named for a summary in {at} and is replayed at its recorded result again; "
                   f"the request stands (CALL SUMMARY) and this replay is refused before any other check")
        names_back = {n for n, _ in back}
        res.update(C3={"ok": True, "failures": []}, C1={"ok": None, "skipped": "a named replay", "failures": []},
                   C2={"ok": False, "failures": [msg]}, domain={"ok": None, "failures": []},
                   summary_requests=[r for r in requests or () if r.get("callee") in names_back] or list(requests or ()),
                   message=msg)
        return res
    # the bounds the agent cites the program's code for (evidence.py): the range of one of F's parameters at
    # every call site, and a replayed call's result at the callee's code
    import evidence as EV
    rng_fail, rng_rec, rng_ok = (EV.check_range_plan(target, fn, agent_text, tool_args={int(r["index"]): r for r in carried_arg_rules(carve)})
                                 if target is not None else ([], [], {}))
    # a bound on an input location, admitted after a violation away from the reported access (`state_bound`)
    st_fail, st_rec, st_ok = (EV.check_state_plan(target, agent_text, n, state_bound) if target is not None
                              else ([], [], []))
    # a relation between two input locations, on cited source
    rel_fail, rel_rec, rel_ok = EV.check_relation_plan(target, agent_text, n, fn) if target is not None else ([], [], [])
    rng_fail, rng_rec = rng_fail + st_fail + rel_fail, rng_rec + st_rec + rel_rec
    rep_fail, rep_rec, rep_ok = replay_bound_check(target, draft_text, agent_text, plan)
    rep_assumes = {x for nm in rep_ok for x in assumes(changed_replays(draft_text, agent_text)[nm])}
    leaf_fail, leaf_rec, leaf_ok = leaf_bound_check(target, draft_text, agent_text, plan)
    rep_fail, rep_rec, rep_assumes = rep_fail + leaf_fail, rep_rec + leaf_rec, rep_assumes | leaf_ok
    # the stubs first: an assume inside a stub whose constraint the vulnerable version supports is admitted
    inf = influence_for(target, carve, work)
    stub_fail = stub_plan_check(target, draft_text, agent_text, inf, plan=plan, record=plan_rec, carve=carve,
                                require_plan=require_plan, requests=requests)
    if agent_closure is not None:
        stub_fail += [x.replace("the stub ", "the closure's stand-in ") for x in
                      stub_plan_check(target, draft_closure or "", agent_closure, inf, changed_too=True, plan=plan,
                                      record=plan_rec, carve=carve, require_plan=require_plan, requests=requests)]
    ok_assumes = rep_assumes | stub_assumes(agent_text, plan_rec) | stub_assumes(agent_closure or "", plan_rec)
    static = locked_check(draft_text, agent_text, fn, f_idents, draft_closure, agent_closure, after_patches,
                          allowed_assume=evidence_allows(rng_ok, ok_assumes, st_ok + rel_ok), shown=shown)
    static += [("DOMAIN: " + m.split(": ", 1)[1]) if m.startswith("EVIDENCE") else m for m in rng_fail] + rep_fail
    static += alloc_standin_check(agent_text, agent_closure if agent_closure is not None else draft_closure)
    import wrapper as _W                            # local, as `import evidence as EV` above is
    # Advice, never a failure. An entry in `static` skips C1 and returns, abandoning the contract.
    # A check that fires on a name may inform the agent; it
    # may not lose a contract.
    builder_advice = stub_builder_check(
        getattr(target, "stubs", None),
        ret_is_pointer=(target is not None
                        and _W.return_shape(getattr(target, "ret", "void") or "void") == "pointer"),
        texts=(agent_text, agent_closure if agent_closure is not None else draft_closure))
    static += dead_input_reads(agent_text, n)
    res["evidence"] = {"range": rng_rec, "replay": rep_rec}
    res["advice"] = builder_advice + dead_leaf_advice(agent_text, agent_closure if agent_closure is not None else draft_closure)
    # every symbolic location of this harness, by kind, and which carry a constraint. Reported,
    # never a failure: a free domain byte is the domain's extent and a stub's output is unconstrained by design.
    try:
        res["constrained"] = symbolic_census(agent_text, n)
    except Exception as e:
        res["constrained"] = {"error": f"{type(e).__name__}: {str(e)[:120]}"}
    static += stub_fail
    res["stub_plan"] = {"entries": plan, "checked": plan_rec}
    res["C3"] = {"ok": not [s for s in static if s.startswith("C3")], "failures": [s for s in static if s.startswith("C3")]}
    dom_static = [s for s in static if s.startswith("DOMAIN")]
    stub_static = [s for s in static if s.startswith("C2")]
    if static:
        res["C1"] = {"ok": None, "skipped": "static checks failed", "failures": []}
        res["C2"] = {"ok": False if stub_static else None, "failures": stub_static}
        res["domain"] = {"ok": False if dom_static else None, "failures": dom_static}
        res["summary_requests"] = list(requests or ())       # an earlier round's request stands
        res["message"] = message(res)
        return res
    poc_a = declared_poc(agent_text) or poc
    try:
        if ref_blocks is None:
            ref_blocks = run_native(target, draft_text, n, [poc, perturbed(poc)], os.path.join(work, "draft"), carve, module,
                                    past_assume=True)
            res["ref_blocks"] = ref_blocks
        got = run_native(target, agent_text, n, [poc_a, perturbed(poc_a)], os.path.join(work, "agent"), carve, module,
                         past_assume=True)
    except Exception as e:
        res["C1"] = {"ok": False, "failures": [f"C1: the check build of the harness failed: {str(e)[:300]}"]}
        res["C2"] = {"ok": None, "failures": []}
        res["domain"] = {"ok": None, "failures": []}
        res["message"] = message(res)
        return res
    ref = ref_blocks[0] if ref_blocks and ref_blocks[0] and ref_blocks[0].get("reached_F") else None
    sr = stub_regions(target, carve, work, (draft_closure or "") + "\n" + (agent_closure or "")) if target is not None else {}
    c1 = compare_state(carve, got[0], ref, stub=sr)
    names = replay_names(agent_text)
    # the stand-ins' state is free only as the library left it in the PoC run: F makes that run's recorded calls
    moved = sorted(r for r, s in (c1.get("stub_state") or {}).items() if s["changed"])
    miss = recorded_path(carve, got[0], names, logged_callees(os.path.join(work, "agent", "replay"), names)) \
        if moved and got[0] is not None else []
    if miss:
        nm, k, ln = miss[0]
        c1 = dict(c1, ok=False, failures=list(c1["failures"]) + [
            f"C1: region {moved[0]} is closure.h's struct {sr[moved[0]]}, the stand-ins' own state, but on the PoC "
            f"input {fn} does not make the PoC run's call {k} of {nm} (line {ln}); set its fields as the library "
            f"left them in the PoC run" + (f" ({len(miss)} recorded call(s) missed)" if len(miss) > 1 else "")
            + standin_poc_note(target, carve, work, moved[0], sr[moved[0]], agent_text, draft_text, poc_a,
                               (draft_closure or "") + "\n" + (agent_closure or ""))])
    c2 = compare_calls(carve, got[0], names, checked if checked is not None else replay_names(draft_text),
                       summarized=summarized, own_code=own_code_names(target, draft_closure, agent_closure))
    locs_d = input_locations(*(list(ref_blocks or []) + [None, None])[:2], carve=carve,
                             names=replay_names(draft_text)) if ref else set()
    locs_a = input_locations(got[0], got[1] if len(got) > 1 else None, carve=carve, names=names)
    pinned = pinned_locations(locs_d, replay_names(draft_text), locs_a, names)
    # the second run (the PoC with every byte changed) locates the input: without its entry state nothing is located
    second_d = bool(ref) and len(ref_blocks) > 1 and ref_blocks[1] is not None
    second_a = len(got) > 1 and got[1] is not None
    if second_d and got[0] is not None and not second_a:
        fails_d = [f"DOMAIN: with every byte of the PoC input changed the setup no longer reaches {fn}, where the "
                   f"draft's does, so the harness's input locations cannot be read"]
    elif pinned:
        fails_d = [f"DOMAIN: {len(pinned)} input location(s) of the draft no longer follow the input (pinned), first "
                   f"{pinned[0]}; the domain may be widened, never narrowed. An input location of the draft stays "
                   f"symbolic: exclude the values the program never gives it with a klee_assume and its VP_RANGE_PLAN "
                   f"line citing the program's code (Evidence)"]
    else:
        fails_d = []
    dom = {"ok": not fails_d, "failures": fails_d,
           "locations_draft": len(locs_d), "locations_agent": len(locs_a),
           "widened": len(locs_a - locs_d)}
    if ref and not second_d:
        dom["no_reference"] = True             # the draft's own second run did not reach F
    # read-only data (a string literal, const data) keeps the PoC's bytes: no run of the program changes them
    ro = sorted(x for x in locs_a if isinstance(x[0], int) and (carve.regions.get(x[0]) or {}).get("read_only"))
    if ro:
        dom["ok"] = False
        dom["failures"] = dom["failures"] + [
            f"DOMAIN: region {ro[0][0]} offset {ro[0][1]} is read-only data (a string literal or const object), whose "
            f"bytes the program never changes; keep the PoC's value" + (f" ({len(ro)} such byte(s))" if len(ro) > 1 else "")]
    un = unstated_ranges(carve, agent_text, locs_a) if target is not None and require_plan else []
    if un:
        dom["ok"] = False
        dom["failures"] = dom["failures"] + [
            f"DOMAIN: {fn}'s integer argument(s) {', '.join(map(str, un))} follow the input with no VP_RANGE_PLAN line. "
            f"List {fn}'s callers (callers) and state for each, in /* VP_RANGE_PLAN ... */, either `<name> (argument "
            f"K): values={{...}} or [lo, hi]; callers=<file:line>, ...` with a klee_assume over vp_aK, or `<name> "
            f"(argument K): values=any; source=<file:line>, ...` where a caller takes it from the program's input "
            f"with nothing bounding it, citing the lines that set it (not the call that passes it)"
            + unparsed_range_note(agent_text)]
    if target is not None and require_plan:    # two parameters a caller computes one from the other
        kinds = {int(a["index"]): a.get("kind") for a in (carve.d.get("args") or [])}
        dep = EV.check_argument_relations(
            target, fn, [x[1] for x in locs_a if x[0] == "arg" and kinds.get(x[1]) == "int"], rel_rec, agent_text)
        if dep:
            dom["ok"] = False
            dom["failures"] = dom["failures"] + ["DOMAIN: " + m.split(": ", 1)[1] for m in dep]
    tb = tool_bounds(carve, draft_text, locs_a, agent_text=agent_text)
    if tb:
        dom["tool_bounds"] = tb
    ab = [r for r in carried_arg_rules(carve) if ("arg", int(r["index"])) in locs_a]
    if ab:
        dom["arg_bounds"] = ab                 # the tool's own offset bounds on F's arguments
    if os.environ.get("VP_L_LOOP") == "1":
        # the loop's record of the edit (loop.classify)
        dom.update(widened_at=sorted(map(str, locs_a - locs_d))[:256], agent_at=sorted(map(str, locs_a))[:4096])
    rp = replay_check(target, carve, agent_text, plan, locs_a, work)
    if rp:
        c2 = dict(c2, ok=False, failures=list(c2.get("failures") or []) + rp)
        # the callee's definition, the recorded calls and the two answers, for the agent
        try:
            res["summary_requests"] = replay_requests(target, carve, agent_text, plan, locs_a, work)
        except Exception as e:
            res["summary_requests"] = [{"callee": "?", "entry": "", "text": f"the summary request could not be "
                                        f"composed: {type(e).__name__}: {str(e)[:120]}"}]
    for a in c1["additions"]:
        key = (a["region"], a["off"]) if "region" in a else ("arg", a["arg"])
        a["symbolic"] = (key in locs_a or any(("front", a.get("region"), a.get("off"), k) in locs_a for k in range(PTR))
                         or any(("frontarg", a.get("arg"), k) in locs_a for k in range(PTR)))
    res.update(C1=c1, C2=c2, domain=dom, additions=c1["additions"], stub_state=c1.get("stub_state") or {})
    res["ok"] = bool(c1["ok"] and c2["ok"] and dom["ok"] and res["C3"]["ok"])
    res["message"] = message(res)
    return res


def message(res):
    """The HARNESS_CHECK_FAILED detail: the failures, at most MAX_ITEMS."""
    items = []
    for k in ("C3", "domain", "C1", "C2"):
        items += (res.get(k) or {}).get("failures") or []
    if not items:
        return ""
    more = len(items) - MAX_ITEMS
    return "; ".join(items[:MAX_ITEMS]) + (f"; and {more} more" if more > 0 else "")
