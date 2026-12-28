"""own_edit.py -- the candidate side of the agent-written harness: the agent, having
seen the vulnerability and every patch, edits ONE candidate's own harness (own_harness.py), and the
tool checks the edit before the candidate is judged on it.

Locked, from the analysis and the vulnerable PoC alone, the same for every candidate: F and its call
(vp_harness_call), M, the target object (vp_sink_object), and the domain's input locations (the setup
from the deciding-bytes anchor on). The candidate's own part, from its own PoC run, is what own_harness's
own view holds (pre-state delta, extent, recorded results). The agent may add, and only add:
  - a stub for a call the candidate's patch adds (a callee the vulnerable F never calls), in the
    over-approximating form: its outputs from the havoc runtime (vp_hv_begin / vp_hv_word /
    vp_hv_out), optionally narrowed by vp_g2_assume(expr over r) that every recorded result of that
    callee in the candidate's own run satisfies (checked here);
  - not the replay's past-the-recording return made symbolic over its type: refused (the
    constrained-symbolic rule); a call past the recording returns the stub's zero;
  - the object's extent, only where the candidate's own run gave no object of its own;
  - where its change is not reached (CANDIDATE_DELTA_NOT_REACHED), a VP_REACH_PLAN naming a location the harness
    holds at its PoC value, the values its change's guard needs, and that guard: the tool widens the location to
    those values and its PoC value (reach_code), as synthesis infers a value where a recorded one fails a check.
Everything else must equal the draft (own_harness's alone text plus this module's tool block), so a
narrowing of a shared input location (a klee_assume, a concrete byte) or an edit of F, M, the target
or the domain is rejected. harness_check.check (after_patches=True) runs on top for the native
C1/C2; C4 is own_harness.check against the candidate's real PoC run.
Gated: enabled() needs VP_G2_EDIT=1 and VP_NO_AGENT unset; off, nothing here runs.
"""
from __future__ import annotations
import difflib, json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "contract_synthesis"))
import own_harness  # noqa: E402

ANALYSIS = "analysis"
AGENT = "agent-edited (saw patches)"
KEY_BASE = 3800          # havoc keys of the stubs (vp_havoc.c VP_HV_KEYS = 4096; the runtime's own keys from 0)
PAST_BASE = 3950         # havoc keys of the past-the-recording returns, by own replay index
TOOL_BEGIN = "/* own_edit.py: the candidate's stubs' havoc keys and native values (tool text, locked) */"
TOOL_END = "/* own_edit.py: end of the tool text */"
PAST_LINE = re.compile(r"^(\s*)return 0;\s*/\* past the recording: a stub's zero \*/\s*$", re.M)
PAST_HAVOC = "return vp_g2_past(c);   /* past the recording: symbolic (own_edit.py) */"
# HARNESS_UNSOUND too: the pairing the candidate side builds is the one whose pre-state the runtime could
# not restore, so the agent that builds it is the one to repair it
# OWN_HARNESS_NOT_LAID: the candidate's own view exists but H's setup lays a region down in a shape the tool
# does not read (own_harness.NotOwn after the view was built), so no draft could be emitted; the agent states the
# layout (VP_LAYOUT_PLAN) and the tool writes it, as with VP_REACH_PLAN. The run re-judges on the emitted own harness.
OWN_HARNESS_NOT_LAID = "OWN_HARNESS_NOT_LAID"
# REPLAY_ARG_MISMATCH: the candidate's F hands a replayed callee arguments its recording never saw, so
# those paths are unexplored and uncounted. What a candidate's change needs from a callee is
# settled in its delta. The agent gets the CALL SUMMARY request for that callee and summarizes it for this candidate;
# the tool takes the callee out of the replay and judges again (the call summary round below).
REPLAY_ARG_MISMATCH = "REPLAY_ARG_MISMATCH"
TRIGGERS = ("POC_CONTRADICTS", "CALL_NOT_OBSERVED", "ENVIRONMENT_INCOMPLETE", "CANDIDATE_DELTA_NOT_REACHED",
            "HARNESS_UNSOUND", OWN_HARNESS_NOT_LAID, REPLAY_ARG_MISMATCH)
# The agent drafts and repairs; a verdict is not final until the agent has reviewed the harness it
# rests on. REVIEW is that round, on every verdict; an unchanged harness keeps the verdict.
REVIEW = "REVIEW"
REVIEW_DETAIL = ("nothing failed: every verdict gets this review. The verdict on the harness below is {verdict}. Check "
                 "that it rests only on states a run of the candidate can reach: each value the harness holds, each "
                 "replayed or stubbed call result (recorded_calls gives the arguments it was recorded with), and each "
                 "location held at its PoC value. Use the tools for facts and feedback. Where a held location must be "
                 "widened, state a VP_REACH_PLAN with the guard it serves; where the harness is right, reply with it "
                 "unchanged.")


def review_on(env=None):
    """Whether every verdict gets the agent's review round (VP_G2_REVIEW, on unless set to 0)."""
    e = env if env is not None else os.environ
    return e.get("VP_G2_REVIEW", "1") != "0"
_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else", "case", "goto", "defined",
       "__builtin_expect", "_Alignof", "__alignof__", "typeof", "__typeof__"}


def enabled(env=None):
    e = env if env is not None else os.environ
    return e.get("VP_G2_EDIT") == "1" and not e.get("VP_NO_AGENT") and not e.get("VP_G2_EDITED")


def active(env=None):
    """Whether this run reports provenance (the edit is on, or this is the run on an accepted edit)."""
    e = env if env is not None else os.environ
    return e.get("VP_G2_EDIT") == "1" or bool(e.get("VP_G2_EDITED"))


def rounds():
    try:
        return max(1, int(os.environ.get("VP_G2_ROUNDS", "3")))   # in-round tools, 3 rounds
    except ValueError:
        return 8


# ---------------------------------------------------------------- text helpers
def _strip(text):
    return re.sub(r"/\*.*?\*/|//[^\n]*", " ", text or "", flags=re.S)


_SKIP = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)
_DECOR = re.compile(r"__attribute__\s*\(\(.*?\)\)|\[[^\]]*\]|\{.*\}", re.S)


def data_defs(text):
    """{name: (start, end)} of the file-scope static data definitions with a brace initializer."""
    out, i, n, depth, start, eq, body = {}, 0, len(text or ""), 0, None, None, False
    while i < n:
        m = _SKIP.match(text, i)
        if m:
            i = m.end()
            continue
        c = text[i]
        if depth == 0 and start is None:
            if c == "#":                                  # a directive, with its continuation lines
                while i < n and text[i] != "\n":
                    i += 2 if text[i] == "\\" else 1
                continue
            if not c.isspace():
                start, eq, body = i, None, False
        if c == "{":
            if depth == 0 and eq is None and text[start:i].rstrip().endswith(")"):
                body = True                               # a function's body
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0 and body:
                start = None
        elif c == "=" and depth == 0 and eq is None:
            eq = i
        elif c == ";" and depth == 0 and start is not None:
            if eq is not None and re.match(r"static\b", text[start:]) and text[eq + 1:i].lstrip().startswith("{"):
                names = re.findall(r"[A-Za-z_]\w*", _DECOR.sub(" ", text[start:eq]))
                if names:
                    out.setdefault(names[-1], (start, i + 1))
            start = None
        i += 1
    return out


def restore_recorded(draft, agent):
    """(agent with the draft's text of each recorded data definition both define, the names put back): the
    recorded arrays are the tool's, and a reply that shortens or re-wraps one has not edited it."""
    dd, ad = data_defs(draft), data_defs(agent)
    out, names = agent or "", []
    for name, (s, e) in sorted(ad.items(), key=lambda kv: -kv[1][0]):
        if name in dd and agent[s:e] != draft[dd[name][0]:dd[name][1]]:
            out = out[:s] + draft[dd[name][0]:dd[name][1]] + out[e:]
            names.append(name)
    return out, sorted(names)


def fn_body(text, fn):
    import capture
    s = capture._body_span(text, fn)
    return text[s[0]:s[1]] if s else None


def callees(body):
    return {n for n in re.findall(r"\b([A-Za-z_]\w*)\s*\(", _strip(body or "")) if n not in _KW}


def added_callees(vul_text, cand_text, fn):
    """The names the candidate's F calls and the vulnerable F does not (the calls its patch adds)."""
    a, b = fn_body(vul_text, fn), fn_body(cand_text, fn)
    if b is None:
        return []
    return sorted(callees(b) - callees(a or "") - {fn})


def module_provides(shim_text, cand_text):
    """The names the module runs as its own: the routines shim.h redirects, and the functions and function-like
    macros the candidate's text defines. A call to one does not leave the module, so it takes no stub."""
    return (set(re.findall(r"^#define (\w+) (?:shim|vp__own)_\1$", shim_text or "", re.M))
            | defined_functions(cand_text or "")
            | set(re.findall(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)\(", cand_text or "", re.M)))


def function_text(text, name):
    m = re.search(r"(^|\n)([^\n;{}#]*\b%s\s*\([^;{]*\)\s*\{)" % re.escape(name), text)
    if not m:
        return None
    k, depth = m.end(), 1
    while k < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[k], 0)
        k += 1
    return text[m.start(2):k]


def defined_functions(text):
    return set(re.findall(r"^[ \t]*(?:static\s+|inline\s+|const\s+|unsigned\s+|signed\s+|struct\s+\w+\s*)*"
                          r"[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;{)]*\)\s*\{", _strip(text), re.M))


def assumes_count(text):
    return len(re.findall(r"\bklee_assume\s*\(|\bklee_make_symbolic\s*\(|\bvp_make_symbolic\s*\(", _strip(text)))


# ---------------------------------------------------------------- the draft
def records_of(carve):
    return ((carve.d.get("calls") or {}).get("records") or {}) if carve is not None else {}


def _u64(hx):
    b = bytes.fromhex(hx or "")[:8].ljust(8, b"\0")
    return int.from_bytes(b, "little")


def tool_block(names, recs, has_past):
    """The locked tool text: one havoc key per stubbable callee, and the native values the native
    replay (runtime/vp_g2_native.c) returns for the k-th call: the candidate's own run's records."""
    L = [TOOL_BEGIN]
    if names:
        L.append("enum { " + ", ".join("VP_G2_K_%s = %d" % (n, KEY_BASE + i) for i, n in enumerate(names)) + " };")
    cases = []
    for i, n in enumerate(names):
        vals = [_u64(r.get("ret")) for r in sorted(recs.get(n) or [], key=lambda r: int(r["seq"])) if r.get("ret")]
        if vals:
            L.append("static const unsigned long long vp_g2_rv_%d[%d] = {%s};" % (
                i, len(vals), ", ".join("0x%xULL" % v for v in vals)))
            cases.append("    case %d: if (h < %du) { *v = vp_g2_rv_%d[h]; return 1; } return 0;" % (KEY_BASE + i, len(vals), i))
    L += ["int vp_g2_native_rec(int key, unsigned h, unsigned long long *v)", "{",
          "    (void)h; (void)v;", "    switch (key) {"] + cases + ["    }", "    return 0;", "}"]
    if has_past:
        L += ["static unsigned long long vp_g2_past(int c)", "{",
              "    vp_hv_begin(%d + c);" % PAST_BASE, "    return vp_hv_word(0);", "}"]
    L.append(TOOL_END)
    return "\n".join(L) + "\n"


def with_tool(text, block):
    head = own_harness._SETUP_HEAD
    if head not in text:
        raise own_harness.NotOwn("the harness is not one materialize.py emitted")
    i = text.index(head)
    return text[:i] + block + text[i:]


def skeleton_view(vcarve, s_v):
    return {"target_region": vcarve.target_region, "regions": sorted(vcarve.regions), "delta": [],
            "extent": s_v, "shared_extent": s_v, "differs": False, "differing": {}, "shared_callees": []}


def drafts(h_text, own, vcarve, s_v, names, recs):
    """(alone, product) drafts with the tool block: own_harness's texts, or H's own view with nothing of its
    own where own_harness kept the shared harness or found nothing differing."""
    if own.get("alone") and own.get("product") and not own.get("equal"):
        with open(own["alone"]) as fh:
            alone = fh.read()
        with open(own["product"]) as fh:
            product = fh.read()
    else:
        view = skeleton_view(vcarve, s_v)
        alone, product = own_harness.emit(h_text, view, "alone"), own_harness.emit(h_text, view, "product")
    has_past = bool(PAST_LINE.search(alone))
    blk = tool_block(names, recs, has_past)
    return with_tool(alone, blk), with_tool(product, blk)


def extent_is_free(h_text, own, vcarve, pcarve, target=None):
    """Whether the agent may set the candidate's object size: only where its own run gave no object of its own. A
    local's own size is its declaration's (own_harness.own_extent), never free, even where the candidate's run
    names no target region."""
    return not (own_harness.local_target(h_text, target)
                or (pcarve is not None and vcarve.target_region in (pcarve.regions or {})
                    and not any("its object is the shared one" in n for n in own.get("notes") or [])))


def keep_extent(draft, text):
    """text with the draft's /* vp_own_extent N */ mark where the reply left it out: an agent rewriting the file
    drops its first line, and that is no change of the object."""
    dm = own_harness.EXTENT_MARK.search(draft or "")
    return dm.group(0) + "\n" + text if dm and not own_harness.EXTENT_MARK.search(text or "") else text


def product_of(agent_alone, draft_alone, draft_product, shared_extent):
    """The product text for the differential run: the draft product with the agent's stubs, its
    past-the-recording form and its extent (the only parts the agent may change)."""
    out = draft_product
    head = own_harness._SETUP_HEAD
    stubs = [function_text(agent_alone, n) for n in sorted(defined_functions(agent_alone) - defined_functions(draft_alone))]
    if stubs:
        i = out.index(TOOL_END) + len(TOOL_END) + 1
        out = out[:i] + "\n".join(s for s in stubs if s) + "\n" + out[i:]
    if PAST_HAVOC in agent_alone:
        out = PAST_LINE.sub(lambda m: m.group(1) + PAST_HAVOC, out)
    ext = own_harness.EXTENT_MARK.search(agent_alone)
    dext = own_harness.EXTENT_MARK.search(draft_alone)
    if ext and ext.group(1) != (dext and dext.group(1)):
        n = int(ext.group(1))
        out = re.sub(r"^    vp_sink_own_extent\(\d+\);[^\n]*\n", "", out, flags=re.M)
        if n != shared_extent:
            out = out.replace(head, head + "    vp_sink_own_extent(%d);   /* the candidate's own object (own_edit.py) */\n" % n, 1)
    return out


# ---------------------------------------------------------------- the static checks
_STMT_OK = [re.compile(p) for p in (
    r"vp_hv_begin\(VP_G2_K_(\w+)\)",
    r"(?:[\w\s\*]+[\s\*])?r\s*=\s*\([\w\s\*]+\)\s*vp_hv_word\(0\)",
    r"(?:[\w\s\*]+[\s\*])?r\s*=\s*vp_hv_word\(0\)",
    r"vp_hv_out\(\s*\d+\s*,[^;]*\)",
    r"vp_g2_assume\((.*)\)",
    r"vp_g2_native\(\s*-?(?:0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)",
    r"\(void\)\s*\w+",
    r"return\s+r",
    r"return\s+\([\w\s\*]+\)\s*vp_hv_word\(0\)",
    r"return\s+vp_hv_word\(0\)",
    r"return",
)]


def _bits(ret_type):
    t = " ".join(ret_type.split())
    if "*" in t or re.search(r"\b(long|size_t|ssize_t|ptrdiff_t|intptr_t|uintptr_t|u?int64_t|off_t)\b", t):
        return 64
    if re.search(r"\b(char|u?int8_t|bool|_Bool)\b", t):
        return 8
    if re.search(r"\b(short|u?int16_t)\b", t):
        return 16
    return 32


def stub_problems(name, text, recs, allowed, work, target=None):
    """[failure sentence] for one added function: a stub for a call the patch adds, havoc form."""
    out = []
    if name not in allowed:
        return [f"C2: {name} is not a call this candidate's patch adds (stubs on the candidate side model only "
                f"those: {', '.join(allowed) or 'none'})"]
    m = re.match(r"\s*((?:static\s+|inline\s+)*)(.*?)\b%s\s*\(" % re.escape(name), _strip(text), re.S)
    ret_type = (m.group(2) if m else "").strip()
    body = _strip(text)[_strip(text).index("{") + 1: _strip(text).rindex("}")]
    stmts = [s.strip() for s in body.replace("\n", " ").split(";") if s.strip()]
    if not stmts or not re.fullmatch(r"vp_hv_begin\(VP_G2_K_%s\)" % re.escape(name), " ".join(stmts[0].split())):
        out.append(f"C2: the stub {name} must begin with vp_hv_begin(VP_G2_K_{name}) (over-approximating form)")
    for s in stmts:
        s1 = " ".join(s.split())
        if not any(p.fullmatch(s1) for p in _STMT_OK):
            out.append(f"C2: the stub {name} has `{s1[:80]}`; a stub for a call the patch adds may only take its "
                       f"outputs from vp_hv_word / vp_hv_out, so a concrete value or write is refused")
            break
    if ret_type and ret_type != "void" and not re.search(r"vp_hv_word\(0\)", body):
        out.append(f"C2: the stub {name} returns a concrete value; its result must be vp_hv_word(0)")
    for a in re.finditer(r"vp_g2_assume\((.*?)\)\s*;", body, re.S):
        expr = " ".join(a.group(1).split())
        import havoc
        vals = havoc.ret_values(recs.get(name) or [], _bits(ret_type))
        if not vals:
            # a call the candidate's run never made (the synthesis side's C2 rule): its result
            # may be narrowed only to a range every return of the real callee lies in, stated and checked against
            # the callee's definition; the narrowing must keep every value of that range
            import harness_check as HC
            m = HC._RANGE.search(text)
            if not m:
                out.append(f"C2: the stub {name} narrows its result (vp_g2_assume) for a call the candidate's own run "
                           f"never made; its outputs stay unconstrained unless a range that holds for every return "
                           f"of the real callee is stated as /* VP_STUB_RANGE: return in [lo, hi]: <why> */")
                continue
            lo, hi = int(m.group(1)), int(m.group(2))
            got = HC._callee_returns(target, name) if target is not None else None
            if got is None:
                out.append(f"C2: the stub {name} states the range [{lo}, {hi}], but {name}'s definition is not in the "
                           f"program's tree, so the range cannot be checked")
                continue
            ok, why = HC._range_holds(got, lo, hi)
            if not ok:
                out.append(f"C2: the stub {name} states the range [{lo}, {hi}], which {name}'s definition does not "
                           f"bear out ({why})")
                continue
            if hi - lo > 4096:
                out.append(f"C2: the stub {name}'s stated range [{lo}, {hi}] is too wide to check its narrowing on")
                continue
            if not havoc._SUM_OK.match(expr) or "r" not in expr:
                out.append(f"C2: vp_g2_assume({expr[:60]}) in {name} is not an expression over r of the allowed form")
                continue
            ok = havoc.holds_on(expr, list(range(lo, hi + 1)), os.path.join(work, "assume_" + name))
            if not ok:
                out.append(f"C2: vp_g2_assume({expr[:60]}) in {name} excludes a value of the stated range "
                           f"[{lo}, {hi}]; it may narrow only to what every return of the real callee can be")
            continue
        if not havoc._SUM_OK.match(expr) or "r" not in expr:
            out.append(f"C2: vp_g2_assume({expr[:60]}) in {name} is not an expression over r of the allowed form")
            continue
        ok = havoc.holds_on(expr, vals, os.path.join(work, "assume_" + name))
        if ok is None:
            out.append(f"C2: vp_g2_assume({expr[:60]}) in {name} does not compile")
        elif not ok:
            out.append(f"C2: vp_g2_assume({expr[:60]}) in {name} is false on a result the candidate's own run "
                       f"recorded ({', '.join(str(v) for v in vals[:6])})")
    return out


def _classify(line_no, draft_lines, draft_text):
    """Which locked item a differing draft line belongs to."""
    upto = "\n".join(draft_lines[:line_no + 1])
    call = function_text(draft_text, "vp_harness_call") or "\0"
    st = own_harness.setup_text(draft_text) or ""
    ln = draft_lines[line_no] if line_no < len(draft_lines) else ""
    if ln and ln in call:
        return "C3", "the call of F is locked"
    if "vp_sink_object" in ln:
        return "C3", "the target object is locked"
    if "VP_G2_ANCHOR;" in upto and "vp_harness_call" not in upto:
        return "DOMAIN", "the domain's input locations are locked"
    if "VP_G2_TOOL_BEGIN;" in upto and "VP_G2_TOOL_END;" not in upto:
        return "C2", "the tool text (stub keys and the candidate's recorded values) is locked"
    if "vp_ro_" in ln:
        return "C1/C2", "the candidate's own pre-state and recorded results are its PoC run's"
    return "C1", "the shared harness's state is locked"


def static_check(draft, agent, allowed, recs, extent_free, work, target=None, summarize=()):
    """(failures, additions). The agent's text with its stubs, past-recording form and extent taken
    out must be the draft, byte for byte; each stub in the havoc form; no added narrowing. A callee in
    `summarize` (the call summary round) is checked as a summary instead (summary_problems)."""
    fails, adds = [], []
    if assumes_count(agent) > assumes_count(draft):
        fails.append("DOMAIN: a klee_assume / klee_make_symbolic was added after the patches were shown; the "
                     "candidate side may not narrow (or re-declare) a shared input location")
    for m in re.finditer(r"\b((?:vp_hv|vp_g2|vp_sink|vp_own|klee)_\w+)\s*\([^;{)]*\)\s*\{", _strip(agent)):
        if m.group(1) not in defined_functions(draft):
            fails.append(f"C2: the harness defines the runtime's {m.group(1)}; the tool links the havoc runtime "
                         f"(under KLEE) and the recorded or vp_g2_native values (natively): do not define it")
            break
    new = sorted(defined_functions(agent) - defined_functions(draft))
    rest = agent
    for n in new:
        t = function_text(agent, n)
        if t is None:
            continue
        if n in summarize:
            fails += summary_problems(n, t, agent, target)
            adds.append({"summary": n})
        else:
            fails += stub_problems(n, t, recs, allowed, work, target)
            adds.append({"stub": n, "assume": bool(re.search(r"vp_g2_assume\(", t)),
                         "native_value": bool(re.search(r"vp_g2_native\(", t))})
        if n in summarize:
            rest = _drop_type_line(rest, t)                # a copied definition's return type on its own line
        rest = rest.replace(t, "", 1)
    if PAST_HAVOC in rest:
        fails.append("C2: `return vp_g2_past(c);` makes a call past the recording symbolic over its type, which admits "
                     "results no run gives (the constrained-symbolic rule); keep the stub's zero")
        rest = rest.replace(PAST_HAVOC, "return 0;   /* past the recording: a stub's zero */")
    em, dm = own_harness.EXTENT_MARK.search(rest), own_harness.EXTENT_MARK.search(draft)
    if em and em.group(1) != (dm and dm.group(1)):      # a reply without the mark keeps it (keep_extent)
        if not extent_free:
            fails.append("C1: the object's extent is the candidate's own PoC run's (%s); it is not the agent's to "
                         "change" % (dm.group(1) if dm else "the shared one"))
        else:
            adds.append({"extent": int(em.group(1)) if em else None})
    # the file-name line extract_files reads the block's name from is not part of the comparison
    first = re.compile(r"\A\s*/\*\s*harness\.c\s*\*/[ \t]*\n")
    rest = first.sub("", own_harness.EXTENT_MARK.sub("", rest).lstrip("\n"))
    d0 = first.sub("", own_harness.EXTENT_MARK.sub("", draft).lstrip("\n"))
    # comments are not code: an explanatory comment the agent adds is no edit (the mark and the name line
    # were read above)
    keep = lambda t: (t.replace(own_harness.ANCHOR, "    VP_G2_ANCHOR;").replace(TOOL_BEGIN, "VP_G2_TOOL_BEGIN;")
                      .replace(TOOL_END, "VP_G2_TOOL_END;"))
    fwd = re.compile(r"^\s*struct\s+\w+\s*;\s*$")           # a forward declaration a summary's signature needs
    norm = lambda t: [l.rstrip() for l in _strip(keep(t)).split("\n") if l.strip() and not fwd.match(l)]
    a_l, d_l = norm(rest), norm(d0)
    if any("summary" in a for a in adds):                   # what a copied definition needs declared
        have = set(d_l)
        a_l = [l for l in a_l if l in have or not summary_decl(l)]
    if a_l != d_l:
        sm = difflib.SequenceMatcher(None, d_l, a_l, autojunk=False)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                continue
            what, why = _classify(i1 if i1 < len(d_l) else len(d_l) - 1, d_l, "\n".join(d_l))
            got = a_l[j1] if j1 < len(a_l) else "(removed)"
            fails.append(f"{what}: the harness differs from the draft outside the candidate's own stubs "
                         f"({why}): draft `{(d_l[i1] if i1 < len(d_l) else '(end)')[:90]}`, edit `{got[:90]}`")
            break
    return fails, adds


STD_HEADERS = ("assert", "ctype", "errno", "inttypes", "limits", "stdarg", "stdbool", "stddef", "stdint", "stdio",
               "stdlib", "string", "strings")
_LIBC_FN = re.compile(r"(?:v?f?s?n?printf|mem(?:cpy|move|set|cmp|chr)|str\w+|ato[il]|abs|labs|is[a-z]+|to(?:upper|lower)|"
                      r"malloc|calloc|realloc|free|qsort|bsearch)\Z")
_INCLUDE = re.compile(r"\s*#\s*include\s*<(\w+)\.h>\s*\Z")
_EXTERN = re.compile(r"\s*extern\s+[\w\s\*]+?\b(\w+)\s*\([^;{}]*\)\s*;\s*\Z")


_TYPE_LINE = re.compile(r"[ \t]*(?:(?:static|const|unsigned|signed|struct|enum|union)\s+)*[A-Za-z_]\w*(?:\s+\w+)*[\s\*]*\Z")


def _drop_type_line(rest, t):
    """`rest` without the line before the function text `t` where that line is only its return type."""
    i = rest.find(t)
    if i <= 0:
        return rest
    j = rest.rfind("\n", 0, i - 1) + 1
    line = rest[j:i].rstrip("\n")
    if rest[j:i].endswith("\n") and line.strip() and _TYPE_LINE.match(line):
        return rest[:j] + rest[i:]
    return rest


def summary_decl(line):
    """Whether a line is a declaration a summary's copied definition may need: a standard header's #include or an
    extern prototype of a C library function. Nothing else outside the stub is the agent's to add."""
    m = _INCLUDE.match(line)
    if m:
        return m.group(1) in STD_HEADERS
    m = _EXTERN.match(line)
    return bool(m and _LIBC_FN.match(m.group(1)))


# ---------------------------------------------------------------- harness_check
def g_check(target, carve, draft, agent, poc, N, work, module, checked):
    """harness_check.check (after_patches=True): {"ran": bool, "ok", "message", "result"}."""
    try:
        import harness_check
    except ImportError:
        return {"ran": False, "ok": None, "message": "harness_check is not in this tree"}
    try:
        r = harness_check.check(target=target, carve=carve, draft_text=draft, agent_text=agent,
                                poc=bytes(poc or b""), n=N, work=work, after_patches=True,
                                checked=checked, module=module, require_plan=False)
    except Exception as e:
        return {"ran": False, "ok": None, "error": True,
                "message": f"harness_check did not run: {type(e).__name__}: {str(e)[:200]}"}
    msg = harness_check.message(r) if hasattr(harness_check, "message") else r.get("message")
    return {"ran": True, "ok": bool(r.get("ok")), "message": msg or "", "result": {
        k: r.get(k) for k in ("C1", "C2", "C3", "domain", "additions")}}


# ---------------------------------------------------------------- the prompt
PROMPT = """You are editing ONE candidate's own harness for a differential check of a security patch.

The vulnerability (fixed by the analysis; LOCKED, the same for every candidate):
  function under test F: {fn}
  report: {report}
The vulnerable F:
```c
{vul_f}
```
The patches of all candidates of this task (F's diff against the vulnerable F), developer patch included:
{diffs}
The candidate whose harness you edit: {cand}. Its F:
```c
{cand_f}
```
Facts from this candidate's own PoC run (its carve at F's entry and the calls F made):
{facts}
The candidate's real PoC run (the program built with its F, run on the PoC, ASan): {ppoc}

The draft harness (the candidate's own harness as the analysis built it):
```c
{draft}
```
What failed: {signal}: {detail}
{reuse}{earlier}
RULES (each edit is checked by the tool; a violation is refused and comes back to you):
- LOCKED, do not change: vp_harness_call (the call of F), the vp_sink_object line (the target object M is
  checked on), everything in vp_harness_setup, the domain (no klee_assume, no klee_make_symbolic, no concrete
  byte for an input location), the shared state, the candidate's own pre-state and recorded results (vp_ro_*),
  and the tool text between the own_edit.py comments. A recorded array (static data with a brace initializer)
  that differs from the draft's is put back from the draft, by its name.
- Use the tools for facts and validation: recorded_calls, read_source, reach (symbolic), run_harness (the harness
  natively) and run_program (the real program: the PoC file, and the vulnerable or this candidate's program on an
  input you write, version=candidate), so a value you hold or widen is one the program reaches.
- Constraints are the vulnerable version's: a value this patch reads starts at its PoC value; you may widen it
  (VP_REACH_PLAN, citing the guard) or narrow a stub's result (vp_g2_assume) only as the evidence allows: every
  result the candidate's run recorded for that call, or a range stated as /* VP_STUB_RANGE: return in [lo, hi]: <why>
  */ that the callee's definition in the program's tree bears out. A patch may suggest a constraint; it never
  justifies one. No other klee_assume or concrete value is admitted.
- Validate before you submit: check_harness runs on your draft the same admission checks the tool runs after you
  submit (static rules, the VP_REACH_PLAN, C1-C2, C4 against this candidate's own PoC run). The tool's check after
  you submit decides.
- You MAY add a stub for a call this candidate's patch adds ({allowed}). Exactly this form (over-approximating:
  every output symbolic; a concrete value is refused):
      <ret type> NAME(<params>)
      {{
          vp_hv_begin(VP_G2_K_NAME);
          <ret type> r = (<ret type>)vp_hv_word(0);
          vp_hv_out(1, p, n, 0, 0);    /* only to write symbolic bytes through a pointer parameter */
          vp_g2_assume(<C expression over r>);   /* optional; must hold on every recorded result */
          vp_g2_native(<integer literal>);   /* optional, BEFORE vp_hv_word: the value the native PoC
                                                replay uses where the candidate's run recorded none */
          (void)param;
          return r;
      }}
  (a void function: vp_hv_begin, vp_hv_out, (void)param only). Put each stub AFTER the tool text
  (it uses the VP_G2_K_ keys), at file scope, before vp_harness_setup.
{extent_rule}
{reach_rule}{pvar_rule}{summary_rule}- Do not define or redeclare vp_hv_*, vp_g2_*, klee_* or any other vp_ function: the tool links the havoc
  runtime under KLEE and, natively, a replay of the recorded results (else your vp_g2_native value). Your
  instruments (validate, explore) build the vulnerable module without these, so they cannot run your stub;
  the tool's own checks below do.
- Then the tool runs the PoC input through your harness with this candidate natively: M must fail iff the
  candidate's real PoC run reproduces the report.
Reply with the whole edited harness in one ```c block whose first line is /* harness.c */.
"""


REACH_RULE = """- The change is not reached. Find out why: the conditions above that are taken one way only guard it, and
  a location the harness holds at its PoC value (an argument vp_aK, a captured byte of a region) never takes a value
  they need. Read them (read_source, slice), and run reach(harness, candidate="{cand}", lines=[...]) on a trial
  harness where you make that location symbolic, to see which values reach the change. Then state the widening in a
  comment; do NOT write the symbolic code yourself, the tool writes it:
      /* VP_REACH_PLAN
       * argument K: values={{v1, v2}} or [lo, hi]; guard=<file>:<line of the condition in {cand}'s {fn}>
       * region R offset O width W: values={{...}}; guard=<file>:<line>
       */
  One entry per location, each with values= and guard=; a note in parentheses is ignored. Widen only a location
  the draft holds at its PoC value, never one it already fills from the input (vp_in).
  The location becomes symbolic over these values and its PoC value, which stays in the domain. State only the
  values the guard needs; the run on your edit must then reach the change. If no value of any location reaches it,
  say so and reply with the draft unchanged.
{held}"""


def _short(x, n):
    x = x or ""
    return x if len(x) <= n else x[:n] + "\n... (cut)"


# ---------------------------------------------------------------- the layout round
# The candidate's own harness is H with the candidate's own view written over it, and the view's regions are laid
# down at the places H's setup lays the contract's regions down. own_harness reads those places from the template
# names (vp_obj, vp_r<N>) and from the blob each variable is filled from; an agent-edited setup may lay a region
# down in a shape it does not read, and then no draft exists for any edit. Here the draft is H itself and the agent
# states, for each region named in the failure, the setup variable or expression that holds its base. The tool
# writes the plan into the setup as comment lines (own_harness.LAYOUT_LINE), emits the own view over it and checks
# the result as it checks every edit; the setup's code is not the agent's to change.
LAYOUT_RULE = """- The own view could not be laid over this draft: {detail}
  The candidate's own view names these regions of the contract's carve: {regions}
  (R: the blob symbol the setup fills it from, its size). Read vp_harness_setup in the draft and find, for each region
  listed, the variable or expression whose memory the setup filled from that blob (a malloc'd pointer, a helper's
  return, an array). Then state it in a comment; do NOT change the setup, the tool writes the layout:
      /* VP_LAYOUT_PLAN
       * region R: <variable>            or   region R: <variable> + <byte offset>
       */
  One entry per region listed, nothing else; a note in parentheses is ignored. The tool checks that the variable is
  the setup's and that the own view can then be laid down; a plan that names no such place is refused.
"""
LAYOUT_PLAN = re.compile(r"VP_LAYOUT_PLAN\b(.*?)\*/", re.S)
_LAYOUT_ENTRY = re.compile(r"\bregion\s+(?P<rid>\d+)\s*:\s*(?P<var>[A-Za-z_]\w*)(?:\s*\+\s*(?P<off>\d+))?", re.I)


def layout_plan(text):
    """[{"region", "var", "off", "raw"}] from the agent's VP_LAYOUT_PLAN comment, and the lines that did not parse."""
    out, bad = [], []
    m = LAYOUT_PLAN.search(text or "")
    if not m:
        return out, bad
    for ln in m.group(1).splitlines():
        ln = re.sub(r"\([^()]*\)", " ", ln.strip().lstrip("*").strip())
        if not ln:
            continue
        e = _LAYOUT_ENTRY.match(ln)
        if not e:
            bad.append(ln[:120])
            continue
        out.append({"region": int(e.group("rid")), "var": e.group("var"), "off": int(e.group("off") or 0),
                    "raw": ln[:120]})
    return out, bad


def layout_problems(entries, bad, h_text, view):
    """Why a layout plan is refused: an entry that did not parse, a region not of the view, a variable the setup
    does not hold, a region stated twice."""
    fails = ["LAYOUT: entry not understood: `%s` (one line per region, `region R: <variable>[ + <offset>]`)" % b
             for b in bad]
    setup, seen = own_harness.setup_text(h_text) or "", set()
    for e in entries:
        if e["region"] not in set(view.get("regions") or []):
            fails.append("LAYOUT: region %d is not a region of the candidate's own view" % e["region"])
        if not re.search(r"\b%s\b" % re.escape(e["var"]), setup):
            fails.append("LAYOUT: %s is not a variable of vp_harness_setup" % e["var"])
        if e["region"] in seen:
            fails.append("LAYOUT: region %d is stated twice" % e["region"])
        seen.add(e["region"])
    return fails


def with_layout(text, entries):
    """H with the plan's layout lines at the top of its setup, where own_harness._plan_vars reads them."""
    if not entries:
        return text
    lines = [own_harness.LAYOUT_LINE % (e["region"], e["var"] + (" + %d" % e["off"] if e["off"] else ""))
             for e in entries]
    head = own_harness._SETUP_HEAD
    i = text.index(head) + len(head)
    return text[:i] + "\n".join(lines) + "\n" + text[i:]


def layout_regions_text(view):
    """The view's regions for the prompt: id, blob symbol and size."""
    geo = view.get("geometry") or {}
    tr = view.get("target_region")
    return "; ".join("region %d: %s, %s byte(s)" % (r, "vp_obj_bytes" if r == tr else "vp_r%d_bytes" % r,
                                                    geo[r][1] if r in geo else "?")
                     for r in sorted(view.get("regions") or []))


def layout_check(h_text, view, agent, d_alone, recs, work, target, cand_c, poc, ppoc, N, cw):
    """The layout round's admission: the reply is the draft but for comments and stubs (static_check), its plan
    parses and names the setup's variables, the own view then emits over H, and C4 holds on the emitted own harness.
    {"fails", "entries", "alone", "product", "h2", "checks"}."""
    out = {"fails": [], "entries": [], "alone": None, "product": None, "h2": None, "checks": {}}
    fails, _adds = static_check(d_alone, agent, [], recs, False, work, target)
    entries, bad = layout_plan(agent)
    if not entries and not bad:
        fails.append("LAYOUT: the reply holds no VP_LAYOUT_PLAN; state one `region R: <variable>` line per region")
    fails += layout_problems(entries, bad, h_text, view)
    out.update(fails=fails, entries=entries, checks={"static": "ok" if not fails else "failed"})
    if fails:
        return out
    h2 = with_layout(h_text, entries)
    try:
        alone, product = own_harness.emit(h2, view, "alone"), own_harness.emit(h2, view, "product")
    except own_harness.NotOwn as e:
        out["fails"].append(f"LAYOUT: with the plan written, {e}")
        out["checks"]["layout"] = "failed"
        return out
    blk = tool_block([], recs, bool(PAST_LINE.search(alone)))
    alone, product = with_tool(alone, blk), with_tool(product, blk)
    out.update(h2=h2, alone=alone, product=product)
    out["checks"]["layout"] = "ok"
    ap = os.path.join(work, "harness_own_alone_agent.c")
    with open(ap, "w") as fh:
        fh.write(alone)
    try:
        w = cw(target, cand_c, N, os.path.join(work, "c4"), ap, poc=poc)
    except Exception as e:
        w = {"built": False, "why": f"{type(e).__name__}: {str(e)[:160]}"}
    badc = own_harness.check(ppoc, w)
    out["checks"]["C4"] = "agrees" if badc is None else badc[0]
    if badc is not None:
        out["fails"].append(f"C4: {badc[1]}")
    return out


# ---------------------------------------------------------------- widening toward the change
# The change is not reached when a location the harness holds at its PoC value never takes a value the change's
# guard needs (a format character, an index, a mode). As the contract's synthesis does where a recorded value
# fails a check, the agent infers the value: it reads the guard (read_source, slice, reach) and states which
# location to widen, to which values, citing the guard. The tool makes that location symbolic over the stated
# values and its PoC value, so the PoC stays in the domain and the assumption is in every path's condition.
# the plan may open its own comment or sit inside a larger one
# ---------------------------------------------------------------- the call summary round
# A replayed callee answers only the call its result was recorded for. Where this candidate's F calls it with other
# arguments, the recording has no answer and the path is unexplored (REPLAY_ARG_MISMATCH). A
# candidate's callee needs are its delta's. The mismatching calls are named by running the candidate natively on the
# mismatch witnesses (the driver records them under VP_RR_MM_OUT); the agent gets the CALL SUMMARY request for each
# callee (its definition, the macros it uses, the recorded calls, the mismatching call) and answers for this candidate
# alone: the program's definition copied unchanged, or a summary stub computing from its arguments as the cited lines
# do, under a VP_STUB_PLAN entry with preserves=summary and constraint=definition. The tool renames the callee's
# vp_rr_names entry (with_summary), so no replay stub is generated for it and F's calls reach the summary in both
# versions of this candidate's product, checks the summary against the cited lines and the candidate's own PoC run
# (C4), and judges again on it. The summary's open values are vp_hv_word, paired across the two versions by the
# havoc key as every candidate-side stub's are.
SUMMARY_PREFIX = "vp_summarized_"
_SUMMARY_OWN = {"vp_hv_begin", "vp_hv_word", "vp_hv_out", "vp_g2_native"}
SUMMARY_RULE = """- A replayed call got arguments its recording never saw: {calls}
  The replay answers only the call it was recorded for, so these paths are unexplored and uncounted. Summarize the
  callee for this candidate (A CALL TO SUMMARIZE below gives its definition, the macros it uses and the recorded
  calls): define it in the harness, after the tool text and before vp_harness_setup, with the entry
      /* VP_STUB_PLAN: <callee>: influences=vulnerability; preserves=summary; constraint=definition <file:l0-l1> */
  The body computes from its arguments as the cited lines do: branch on them, return what the definition returns,
  write through a pointer argument what the definition writes there. A value the definition leaves open is
  `<type> r = (<type>)vp_hv_word(0);`, with vp_hv_begin(VP_G2_K_<callee>) as the first statement. Every identifier
  and literal of its conditions, returns and writes must come from the cited lines or be its own parameters and
  locals; no vp_g2_assume, no klee_* call, no other narrowing. Or copy the program's definition unchanged (run_callee
  shows it). Change nothing else: the tool takes the callee out of the replay itself, so its recorded results are
  handed to no call, and the summary stands for both versions of this candidate's comparison.
{block}"""


def parse_mismatches(text, names):
    """[{"line", "callee", "index", "arg", "seq", "seen", "recorded"}] from the native driver's VP_RR_MM_OUT lines
    (`line c k s got rec`), the callee by its index in vp_rr_names."""
    out = []
    for ln in (text or "").split("\n"):
        p = ln.split()
        if len(p) != 6 or not all(x.isdigit() for x in p):
            continue
        no, c, k, s, got, rec = (int(x) for x in p)
        nm = names[c] if c < len(names) and names[c] else f"callee {c}"
        out.append({"line": no, "callee": nm, "index": c, "arg": k, "seq": s, "seen": got, "recorded": rec})
    return out


def _mm_variant(text):
    """The harness with the mismatch table's stores kept: the harness compiles with VP_UNDER_KLEE for the native replay
    too (engine.instrument_harness), which compiles them out of vp_rr_arg; the naming run needs them."""
    fn = function_text(text, "vp_rr_arg")
    if not fn or "#ifndef VP_UNDER_KLEE" not in fn:
        return text
    return text.replace(fn, fn.replace("#ifndef VP_UNDER_KLEE",
                                       "#if 1   /* the mismatch table, kept for the naming run (own_edit.py) */", 1), 1)


def mismatch_calls(target, cand_c, N, harness_c, out, stems, work):
    """The replayed calls the mismatch paths' witnesses give other arguments, named by running the candidate natively
    through the own harness on each witness (the driver records them under VP_RR_MM_OUT, replaygen.py); [] where
    none can be named. Each record carries the witness input (hex) it was seen on."""
    import contract as contract_mod
    import engine
    try:
        with open(harness_c, errors="replace") as fh:
            text = fh.read()
        m = own_harness._RR_NAMES.search(text)
        names = m.group(1).split(",") if m else []
    except OSError:
        return []
    ins = []
    for stem in list(stems or [])[:16]:
        try:
            ins.append(bytes(engine.witness(out, stem, N)).hex())
        except Exception:
            continue
    if not ins or not names:
        return []
    os.makedirs(work, exist_ok=True)
    mm_path = os.path.join(work, "mismatch.txt")
    hm = os.path.join(work, "harness_mm.c")
    with open(hm, "w") as fh:
        fh.write(_mm_variant(text))
    try:
        binary, _ = contract_mod._build_replay_sink(target, hm, N, os.path.join(work, "replay"), module=cand_c)
        os.environ["VP_RR_MM_OUT"] = mm_path
        try:
            list(contract_mod._replay_lines_full(binary, ins, os.path.join(work, "runs")))
        finally:
            os.environ.pop("VP_RR_MM_OUT", None)
        with open(mm_path, errors="replace") as fh:
            recs = parse_mismatches(fh.read(), names)
    except Exception as e:
        print(f"[2] the mismatching call could not be named natively: {type(e).__name__}: {str(e)[:160]}")
        return []
    for r in recs:
        r["input"] = ins[r["line"] - 1] if 0 < r["line"] <= len(ins) else ""
    return recs


def mismatch_text(mm):
    """One clause per named call, for the transcript and the trigger's detail; "" without one."""
    if not mm:
        return ""
    seen, parts = set(), []
    for m in mm:
        key = (m["callee"], m["seq"], m["arg"], m["seen"])
        if key in seen:
            continue
        seen.add(key)
        parts.append(f"call {m['seq']} of {m['callee']} got argument {m['arg']} = {m['seen']:#x} where its result "
                     f"was recorded for {m['recorded']:#x}")
    return " " + "; ".join(parts[:6])


def summary_requests(target, vcarve, pcarve, fn, mm):
    """The CALL SUMMARY request per callee `mm` names, its first sentence the delta's (this candidate's call with
    arguments the recording never saw), the shared recording's calls and this candidate's own run's calls both."""
    import harness_check as HC
    out, done = [], set()
    for m in mm or []:
        nm = m.get("callee")
        if not nm or nm in done:
            continue
        done.add(nm)
        calls = [x for x in mm if x.get("callee") == nm]
        why = (f"CALL SUMMARY ({nm}): this candidate's {fn} calls {nm} with arguments the PoC run's recording never saw ("
               + "; ".join(f"call {x['seq']}: argument {x['arg']} = {x['seen']:#x}, recorded for {x['recorded']:#x}"
                           + (f", witness input {x['input']}" if x.get("input") else "") for x in calls[:4])
               + f"), so the replay answers another call and the path is unexplored. Summarize {nm} for this candidate "
               f"instead of replaying it.")
        try:
            req = HC.summary_request(target, vcarve, fn, nm, None, "")
            rest = req["text"].split("\n", 1)
            text = why + ("\n" + rest[1] if len(rest) > 1 else "")
            entry = req["entry"]
            # the two answers in the delta's form: the harness, not closure.h; open values from vp_hv_word, no klee_*
            text = text.replace("copied unchanged into closure.h", "copied unchanged into the harness after the tool text (a standard header's #include or an extern prototype of a C library function it calls may be added with it; nothing else outside it)", 1)
            text = re.sub(r"(?m)^   \(b\) a summary stub:.*$",
                          f"   (b) a summary stub: define {nm} with the entry `VP_STUB_PLAN: {entry}`. Its body computes "
                          f"from its arguments as the cited lines do; a value the definition leaves open is `<type> r = "
                          f"(<type>)vp_hv_word(0);` after vp_hv_begin(VP_G2_K_{nm}) as the first statement; what it writes "
                          f"through a pointer argument comes from what the definition writes there; its conditions, returns "
                          f"and writes use only identifiers and literals the cited lines give, no klee_* call, no "
                          f"vp_g2_assume. Change nothing else: the tool takes {nm} out of the replay itself.", text)
        except Exception as e:
            text = why + f"\n  (the definition could not be read: {type(e).__name__}: {str(e)[:120]})"
            entry = HC.summary_entry(nm, None)
        if pcarve is not None and pcarve is not vcarve:
            try:
                own = HC.recorded_calls_text(pcarve, nm).replace("the PoC run's recorded call(s)",
                                                                 "this candidate's own PoC run's recorded call(s)", 1)
                text += "\n" + own
            except Exception:
                pass
        out.append({"callee": nm, "entry": entry, "text": text, "calls": calls})
    return out


def with_summary(text, names):
    """text with each summarized callee's vp_rr_names entry renamed in place (SUMMARY_PREFIX + name): no replay stub
    is generated for it and F's calls reach the summary; the other entries keep their index."""
    m = own_harness._RR_NAMES.search(text or "")
    if not m or not names:
        return text
    lst = [SUMMARY_PREFIX + n if n in names else n for n in m.group(1).split(",")]
    return text.replace(m.group(0), 'const char vp_rr_names[] = "%s";' % ",".join(lst), 1)


def summary_problems(name, text, agent_text, target):
    """[failure sentence] for the summary of a callee named for one: the program's definition copied unchanged, or
    a stub whose VP_STUB_PLAN entry says preserves=summary and cites lines of the definition, every identifier and
    literal of its conditions, returns and writes given by those lines (harness_check.unsupported_tokens); its
    open values vp_hv_word after vp_hv_begin; no klee_* call, no vp_g2_assume."""
    import harness_check as HC
    import calleefx
    if target is not None and HC.tree_copy(target, name, agent_text):
        return []
    entry = HC.stub_plan(agent_text).get(name)
    defn = HC.definition_lines(target, name) if target is not None else None
    want = HC.summary_entry(name, defn)
    if entry is None:
        return [f"C2: the summary {name} has no VP_STUB_PLAN entry; add `VP_STUB_PLAN: {want}` (A CALL TO SUMMARIZE)"]
    if not (entry.get("preserves") or "").strip().lower().startswith("summary"):
        return [f"C2: {name} was named for a summary; its entry must say preserves=summary and cite its definition: "
                f"`VP_STUB_PLAN: {want}`"]
    if target is None:
        return [f"C2: the summary {name} cannot be checked without the program's tree"]
    ok, why, evid = calleefx.definition_cites(target, name, entry.get("constraint") or "")
    if not ok:
        return [f"C2: the summary {name}'s constraint must cite lines inside {name}'s definition "
                f"(constraint=definition <file:l0-l1>): {why or 'it cites none'}"]
    b = _strip(text)
    body = b[b.index("{") + 1:b.rindex("}")] if "{" in b and "}" in b else b
    if re.search(r"\b(?:klee_\w+|vp_g2_assume)\s*\(", body):
        return [f"C2: the summary {name} narrows with klee_* or vp_g2_assume; a summary computes from its arguments as "
                f"the cited lines do, and a value the definition leaves open is vp_hv_word(0)"]
    if "vp_hv_word" in body:
        stmts = [s.strip() for s in body.replace("\n", " ").split(";") if s.strip()]
        if not stmts or not re.fullmatch(r"vp_hv_begin\(VP_G2_K_%s\)" % re.escape(name), " ".join(stmts[0].split())):
            return [f"C2: the summary {name} takes open values from vp_hv_word, so vp_hv_begin(VP_G2_K_{name}) must be "
                    f"its first statement"]
    params = HC._stub_params(b)
    symvars = set(re.findall(r"([A-Za-z_]\w*)\s*=\s*(?:\([^()]*\)\s*)?vp_hv_word\s*\(", b))
    symvars |= _SUMMARY_OWN | {f"VP_G2_K_{name}"}
    conds = re.findall(r"\b(?:if|while|switch)\s*\(([^)]*)\)", body) + re.findall(r"([^;?{}]*)\?", body)
    rets = re.findall(r"\breturn\s+([^;]*);", body)
    writes = re.findall(r"(?:\*\s*\w+|\w+\s*->\s*\w+|\w+\s*\[[^\]]*\])\s*=(?!=)\s*([^;]*);", body)
    miss = HC.unsupported_tokens(body, params, symvars, (evid or {}).get("text", ""), conds + rets + writes)
    if miss:
        return [f"C2: the summary {name}'s `{miss[0][0][:80]}` uses {miss[0][1]}, which the cited definition lines do "
                f"not give; cite the lines that do, or drop it"]
    return []


REACH_PLAN = re.compile(r"VP_REACH_PLAN\b(.*?)\*/", re.S)
_REACH_HEAD = re.compile(r"\b(?:argument\s+(?P<arg>\d+)|region\s+(?P<rid>\d+)\s+offset\s+(?P<off>\d+)\s+width\s+(?P<w>\d+))",
                         re.I)
_REACH_TAIL = re.compile(r"[^;{}\[\]]*?\bvalues\s*=\s*(?P<vals>\{[^}]*\}|\[[^\]]*\])\s*;\s*guard\s*=\s*(?P<guard>[\w./+-]+:\d+)",
                         re.I | re.S)
REACH_MAX_ENTRIES, REACH_MAX_VALUES = 4, 64
REACH_BEGIN = "    /* vp_reach_begin: widened toward the candidate's change (own_edit.py) */"
REACH_END = "    /* vp_reach_end */"


def reach_plan(text):
    """[{"arg": K} | {"region", "off", "width"}, with "values": set | None, "range": (lo, hi) | None, "guard",
    "raw"}] from the agent's VP_REACH_PLAN comment, and the entries of it that did not parse. An entry may wrap over
    lines and carry notes in parentheses, which are dropped (`argument 4 (prec, ...): ... values=...`)."""
    import evidence
    out, bad = [], []
    m = REACH_PLAN.search(text or "")
    if not m:
        return out, bad
    body = " ".join(ln.strip().lstrip("*").strip() for ln in m.group(1).splitlines())
    prev = None
    while prev != body:
        prev, body = body, re.sub(r"\([^()]*\)", " ", body)
    heads = list(_REACH_HEAD.finditer(body))
    for i, h in enumerate(heads):
        seg = body[h.end():heads[i + 1].start() if i + 1 < len(heads) else len(body)]
        raw = (h.group(0) + seg).strip()[:200]
        e = _REACH_TAIL.match(seg.lstrip(" :"))
        if not e:
            bad.append(raw[:120])
            continue
        d = {"guard": e.group("guard"), "raw": raw, "values": None, "range": None}
        if h.group("arg") is not None:
            d["arg"] = int(h.group("arg"))
        else:
            d.update(region=int(h.group("rid")), off=int(h.group("off")), width=int(h.group("w")))
        vals = e.group("vals")
        items = [x.strip() for x in vals[1:-1].split(",") if x.strip()]
        lits = [evidence.literal(x) for x in items]
        if any(v is None for v in lits):
            bad.append(raw[:120])
            continue
        if vals.startswith("{"):
            d["values"] = set(lits)
        elif len(lits) == 2 and lits[0] <= lits[1]:
            d["range"] = (lits[0], lits[1])
        else:
            bad.append(raw[:120])
            continue
        out.append(d)
    if not heads and body.strip():
        bad.append(body.strip()[:120])
    return out, bad


def already_symbolic(draft, d, carve):
    """Whether the draft fills the entry's location from the input (vp_in): widening it would narrow the domain."""
    import materialize
    lines = (draft or "").split("\n")
    if "arg" in d:
        for i, ln in enumerate(lines):
            if re.search(r"\bvp_a%d\s*=" % d["arg"], ln):
                block = [ln]                     # the assignment's own block: back to the previous one's close
                for j in range(i - 1, max(-1, i - 4), -1):
                    if "}" in lines[j]:
                        break
                    block.append(lines[j])
                if any("vp_in" in x for x in block):
                    return True
        return False
    var = materialize._region_var(d["region"], carve.target_region)
    off = int(d["off"])
    pat = (r"\(?\(?(?:unsigned char \*)?\)?%s\)?\s*\[\s*%d\s*\]\s*=\s*[^;]*vp_in|memcpy\(\s*\(?[^,;]*%s\s*\+\s*%d\b[^;]*vp_in"
           % (re.escape(var), off, re.escape(var), off))
    return re.search(pat, draft or "") is not None


def _captured(carve, d):
    """The PoC value of an entry's location as the carve holds it, and its width in bytes, or (None, w)."""
    if "arg" in d:
        a = carve.arg(d["arg"]) or {}
        w = 8
        return (int(a["value"]) if a.get("kind") == "int" and a.get("value") is not None else None), w
    r = carve.regions.get(d["region"])
    w = int(d["width"])
    if r is None or d["off"] + w > int(r.get("size") or 0):
        return None, w
    return int.from_bytes(carve.region_bytes(d["region"])[d["off"]:d["off"] + w], "little"), w


def _same_as_draft(draft, agent):
    """The agent's harness is the draft but for comments and blank lines."""
    norm = lambda s: [l.rstrip() for l in _strip(s or "").split("\n") if l.strip()]
    return norm(draft) == norm(agent)


# ---------------------------------------------------------- a symbolic variable for a value the change reads
# The variables a patch reads can be symbolic, as part of the harness and not of the contract. The static marking holds at its PoC value every value the change reads that nothing in the
# program bounds (extend.hold_unbounded, rendered for the prompt by held_text). Where behaviour the change makes
# depend on such a value matters, the agent asks for it to be symbolic under a bound it can justify, and the tool
# writes the object (extend.patch_var_block): one symbolic delta xored into the locations, zero being the captured
# state. These objects are projected out of every count, so the domain stays the vulnerability contract's. This is
# NOT a widening of the domain and it does not set REACH_WIDENED.
PATCH_VAR_PLAN = re.compile(r"VP_PATCH_VAR_PLAN\b(.*?)\*/", re.S)
_PVAR_TAIL = re.compile(r"[^;{}\[\]]*?\bbound\s*=\s*(?P<bound>\d+)\s*;\s*reads\s*=\s*(?P<reads>[\w./+-]+:\d+)",
                        re.I | re.S)
PVAR_MAX_ENTRIES = 6


def patch_var_plan(text):
    """[{"index": K} | {"region", "off", "width"}, with "bound": int, "reads": "file:line", "raw"] from the agent's
    VP_PATCH_VAR_PLAN comment, and the entries that did not parse. Shaped as reach_plan, so an entry may wrap over
    lines and carry notes in parentheses, which are dropped."""
    out, bad = [], []
    m = PATCH_VAR_PLAN.search(text or "")
    if not m:
        return out, bad
    body = " ".join(ln.strip().lstrip("*").strip() for ln in m.group(1).splitlines())
    prev = None
    while prev != body:
        prev, body = body, re.sub(r"\([^()]*\)", " ", body)
    heads = list(_REACH_HEAD.finditer(body))
    for i, h in enumerate(heads):
        seg = body[h.end():heads[i + 1].start() if i + 1 < len(heads) else len(body)]
        raw = (h.group(0) + seg).strip()[:200]
        e = _PVAR_TAIL.match(seg.lstrip(" :"))
        if not e:
            bad.append(raw[:120])
            continue
        d = {"bound": int(e.group("bound")), "reads": e.group("reads"), "raw": raw}
        if h.group("arg") is not None:
            d["index"] = int(h.group("arg"))
        else:
            d.update(region=int(h.group("rid")), off=int(h.group("off")), width=int(h.group("w")))
        out.append(d)
    if not heads and body.strip():
        bad.append(body.strip()[:120])
    return out, bad


def held_records(contract):
    """The locations the static marking holds at their PoC value (extend.hold_unbounded), which are the only ones a
    plan may name. held_text renders the same records for the prompt; this returns them."""
    det = (((contract or {}).get("impact_extension") or {}).get("impact") or {}).get("determined") or []
    return [d for d in det if d.get("kind") == "held" and "rule" in d]


def _ctx_held(ctx):
    """The held records the caller put in the validator's context. Absent (a context
    built by hand), a plan names nothing it is allowed to name and is refused, which is the safe direction."""
    return list((ctx or {}).get("held_records") or [])


def _pvar_key(d):
    return ("arg", d["index"]) if "index" in d else ("reg", d.get("region"), d.get("off"))


def patch_var_problems(entries, bad, held, cand_text, fn):
    """The plan's failures, each prefixed PVAR so the reach widening's own messages stay unambiguous: a line that
    does not parse; more than PVAR_MAX_ENTRIES entries; a location the static marking does not hold; a width that is
    not the marking's; a bound that is not a positive integer; a duplicate; a reads= that is not a line of F in this
    candidate. The bound is required to be an integer."""
    fails = [f"PVAR: `{b}` is not `argument K: bound=<integer>; reads=<file:line>` or `region R offset O width W: "
             f"bound=<integer>; reads=<file:line>`" for b in bad[:3]]
    if len(entries) > PVAR_MAX_ENTRIES:
        fails.append(f"PVAR: at most {PVAR_MAX_ENTRIES} values may be made symbolic")
    by_loc = {_pvar_key(h): h for h in held}
    body = fn_body(cand_text, fn) or ""
    lines = cand_text.split("\n")
    start = cand_text[:cand_text.find(body)].count("\n") + 1 if body and body in cand_text else None
    seen = set()
    for e in entries:
        key = _pvar_key(e)
        where = f"argument {e['index']}" if "index" in e else f"region {e.get('region')} offset {e.get('off')}"
        if key in seen:
            fails.append(f"PVAR: {where} is named twice")
            continue
        seen.add(key)
        h = by_loc.get(key)
        if h is None:
            fails.append(f"PVAR: {where} is not one of the locations the contract holds at its PoC value, and only "
                         f"those may be made symbolic; they are listed above")
            continue
        if "width" in e and int(e["width"]) != int(h.get("width") or 0):
            fails.append(f"PVAR: {where} is {h.get('width')} bytes in the marking, not {e['width']}")
            continue
        if int(e["bound"]) <= 0:
            fails.append(f"PVAR: {where} needs a positive integer bound, since no value is symbolic over its type")
            continue
        if start is not None and body:
            try:
                ln = int(str(e["reads"]).rsplit(":", 1)[1])
            except (ValueError, IndexError):
                ln = None
            end = start + body.count("\n")
            if ln is None or not (start <= ln <= end):
                fails.append(f"PVAR: reads={e['reads']} is not a line of {fn} in this candidate (lines {start} "
                             f"to {end})")
                continue
            if ln - 1 < len(lines) and not lines[ln - 1].strip():
                fails.append(f"PVAR: reads={e['reads']} is a blank line")
    return fails


def patch_var_items(entries, held):
    """The plan as extend.patch_var_block's records: the marking supplies the width and the PoC value, the agent the
    bound and the line it cited."""
    by_loc = {_pvar_key(h): h for h in held}
    items = []
    for e in entries:
        h = by_loc.get(_pvar_key(e)) or {}
        it = {"width": int(h.get("width") or e.get("width") or 1), "captured": h.get("captured") or 0,
              "bound": int(e["bound"]),
              "bound_why": "the agent's bound, cited at %s" % e.get("reads")}
        if "index" in e:
            it["index"] = int(e["index"])
        else:
            it.update(region=int(e["region"]), off=int(e["off"]))
        items.append(it)
    return items


def with_patch_vars(text, entries, held, carve):
    """(the harness with the planned variables symbolic as the last lines of its setup, what was written)."""
    if not entries:
        return text, []
    import extend
    block, wrote = extend.patch_var_block(carve, patch_var_items(entries, held))
    if not block:
        return text, []
    return extend.with_patch_vars(text, block), wrote


PVAR_RULE = """- Where behaviour this candidate's change makes depend on a value it READS matters, you may ask for that
  value to be symbolic. Only the locations listed above, the ones the contract holds at their PoC value, may be
  named. These objects belong to this harness, not to the vulnerability contract's domain: a count projects them
  out, so the domain is unchanged and an input of it is divergent where some value of these makes this candidate
  differ. State the plan in a comment and do NOT write the symbolic code yourself, the tool writes it:
      /* VP_PATCH_VAR_PLAN
         argument 4: bound=64; reads=parser.c:218
         region 1 offset 8 width 4: bound=4096; reads=parser.c:231
      */
  The bound must be a positive integer you can justify from the program (an extent, a length, a table size), and
  reads= must be the line of {fn} in this candidate where the change reads that value. Use read_source and slice to
  find both, and reach(harness, candidate="{cand}", lines=[...]) to see the change covered once they vary.
"""


def reach_problems(entries, bad, carve, cand_text, fn, cand_name, draft=None):
    """The plan's failures: a line that does not parse; more than REACH_MAX_ENTRIES entries or values; a location the
    carve does not hold as an integer; a guard that is not a condition inside the candidate's F."""
    fails = [f"REACH: `{b}` is not `argument K: values={{...}} | [lo, hi]; guard=<file:line>` or `region R offset O "
             f"width W: ...`" for b in bad[:3]]
    if len(entries) > REACH_MAX_ENTRIES:
        fails.append(f"REACH: at most {REACH_MAX_ENTRIES} locations may be widened")
    body = fn_body(cand_text, fn) or ""
    lines = cand_text.split("\n")
    start = cand_text[:cand_text.find(body)].count("\n") + 1 if body and body in cand_text else None
    for d in entries:
        where = f"argument {d['arg']}" if "arg" in d else f"region {d['region']} offset {d['off']}"
        if d["values"] is not None and len(d["values"]) > REACH_MAX_VALUES:
            fails.append(f"REACH: {where}: at most {REACH_MAX_VALUES} values; state a range instead")
        cap, w = _captured(carve, d)
        if draft is not None and already_symbolic(draft, d, carve):
            fails.append(f"REACH: {where} is already symbolic (the draft fills it from the input); widening it would "
                         f"narrow the domain")
            continue
        if cap is None:
            fails.append(f"REACH: {where} is not an integer the carve holds at F's entry, so it has no PoC value to keep")
        elif "region" in d and not 1 <= w <= 8:
            fails.append(f"REACH: {where}: width {w} is not 1 to 8 bytes")
        g = int(d["guard"].rsplit(":", 1)[1])
        if start is None or not start <= g < start + body.count("\n") + 1:
            fails.append(f"REACH: {where}: guard={d['guard']} is not a line of {cand_name}'s {fn}")
            continue
        text = lines[g - 1] if 0 < g <= len(lines) else ""
        if not re.search(r"\b(if|while|for|switch|case)\b|\?|&&|\|\|", _strip(text)):
            fails.append(f"REACH: {where}: guard={d['guard']} is no condition (`{text.strip()[:80]}`): cite the "
                         f"branch the change is control dependent on")
    return fails


def reach_replayed(target, entries, carve, agent, work):
    """A plan entry is refused where a call the harness replays at a recorded result that decides the
    vulnerability reads its location (harness_check.replay_reads); g_check does not see the plan's locations."""
    try:
        import harness_check
        locs = {(d["region"], d["off"] + j) for d in entries if "region" in d for j in range(int(d["width"]))}
        reads = harness_check.replay_reads(target, carve, agent, locs, work,
                                           args={d["arg"] for d in entries if "arg" in d})
    except Exception:
        return []
    fails = []
    for d in entries:
        keys = ({("arg", d["arg"])} if "arg" in d else
                {(d["region"], d["off"] + j) for j in range(int(d["width"]))})
        hit = next((r for r in reads if r[0] in keys), None)
        if hit:
            where = f"argument {d['arg']}" if "arg" in d else f"region {d['region']} offset {d['off']}"
            fails.append(f"REACH: {where} is read by {hit[1]}, which the harness replays at a recorded result that "
                         f"decides the vulnerability ({hit[2]}): that result answers the call with the PoC value "
                         f"only, so the location keeps it. Widen another location, or leave the harness unchanged")
    return fails


def range_cond(lo, hi, cap, w):
    """The assume of a stated range over vp_v's low `w` bytes, or the PoC value. A range with a negative end is the
    location's signed values: its low bytes sign-extended, since unsigned bounds would make [-1, 20] empty.
    """
    mask = (1 << (8 * w)) - 1
    if lo < 0 or hi < 0:
        sh = 64 - 8 * w
        s = "((int64_t)((vp_v & %dULL) << %d) >> %d)" % (mask, sh, sh)
        return "((%s >= (%dLL)) & (%s <= (%dLL))) | ((vp_v & %dULL) == %dULL)" % (s, lo, s, hi, mask, cap & mask)
    return "((vp_v >= %dULL) & (vp_v <= %dULL)) | (vp_v == %dULL)" % (lo & mask, hi & mask, cap & mask)


def reach_code(entries, carve):
    """The setup's last lines: one symbolic object vp_intro_reach (zero is the PoC state, as the replay fills it),
    each location its PoC value ^ a delta, assumed among the stated values or in the stated range, or its PoC value."""
    import materialize
    tr = carve.target_region
    n = sum(_captured(carve, d)[1] for d in entries)
    out = [REACH_BEGIN, "    {", "    static unsigned char vp_reach[%d];" % n,
           '    vp_make_symbolic(vp_reach, sizeof vp_reach, "vp_intro_reach");']
    k = 0
    for d in entries:
        cap, w = _captured(carve, d)
        mask = (1 << (8 * w)) - 1
        if d["values"] is not None:
            cond = " | ".join("(vp_v == %dULL)" % (v & mask) for v in sorted((d["values"] | {cap}), key=lambda x: x & mask))
        else:
            lo, hi = d["range"]
            cond = range_cond(lo, hi, cap, w)
        why = "/* vp_domain_rule: widened toward the change, guard %s */" % d["guard"]
        if "arg" in d:
            out.append("    { uint64_t vp_d = 0; memcpy(&vp_d, vp_reach + %d, %d);" % (k, w))
            out.append("      vp_a%d = (void *)(uintptr_t)((uint64_t)(uintptr_t)vp_a%d ^ vp_d);" % (d["arg"], d["arg"]))
            out.append("      uint64_t vp_v = (uint64_t)(uintptr_t)vp_a%d;" % d["arg"])
        else:
            base = materialize._region_var(d["region"], tr)
            out.append("    {")
            for j in range(w):
                out.append("      ((unsigned char *)%s)[%d] ^= vp_reach[%d];" % (base, d["off"] + j, k + j))
            out.append("      uint64_t vp_v = 0; memcpy(&vp_v, (unsigned char *)%s + %d, %d);" % (base, d["off"], w))
        out.append("      klee_assume(%s); } %s" % (cond, why))
        k += w
    out += ["    }", REACH_END]
    return out


def with_reach(text, entries, carve):
    """The harness with the widening as the last lines of its setup (after the impact tail)."""
    if not entries:
        return text
    import materialize
    return materialize.insert_impact_tail(text, "\n".join(reach_code(entries, carve)) + "\n")


def facts_text(carve, names_shown=24):
    if carve is None:
        return "  (no own capture: the shared harness's facts are the draft's)"
    L = []
    for rid in sorted(carve.regions):
        r = carve.regions[rid]
        L.append("  region %s %s: %s bytes, %d pointer word(s), unresolved (frontier) words at %s%s" % (
            rid, r.get("global_name") or r.get("role") or "", r.get("size"), len(r.get("pointers") or []),
            [int(p["off"]) for p in r.get("unresolved_pointers") or []][:12],
            " (the target object)" if rid == carve.target_region else ""))
    for nm, rs in sorted(records_of(carve).items())[:names_shown]:
        L.append("  call %s: %d recorded, results %s" % (nm, len(rs), ", ".join(
            "#%s=0x%x" % (r["seq"], _u64(r.get("ret"))) for r in rs[:8] if r.get("ret"))))
    return "\n".join(L)


def candidate_files(target, ext):
    out = []
    for f in sorted(os.listdir(target.directory)):
        if not f.endswith(ext) or f in (target.vulnerable, "noop" + ext) or f.startswith(("harness", "closure")):
            continue
        out.append(f[:-len(ext)])
    return out


def diffs_text(target, ext, budget=24000):
    with open(target.path(target.vulnerable), errors="replace") as fh:
        vul = fn_body(fh.read(), target.function) or ""
    L = []
    for c in candidate_files(target, ext):
        try:
            with open(target.path(c + ext), errors="replace") as fh:
                b = fn_body(fh.read(), target.function) or ""
        except OSError:
            continue
        d = "".join(difflib.unified_diff(vul.splitlines(True), b.splitlines(True), "vul", c, n=2))
        L.append(f"--- {c} ---\n```diff\n{_short(d, 6000)}\n```")
    return _short("\n".join(L), budget)


def proposer_for(target, N, cands):
    """The existing agent interface; for this path only, the instrument view admits the candidate
    trees (blind.candidate_view), every other path keeps blind.build_view."""
    import synthesize, blind
    p = synthesize.agent_proposer(target, N, target.report, model=os.environ.get("VP_MODEL") or None)
    p.instrument_view = lambda: blind.candidate_view(target, cands)
    return p


# ---------------------------------------------------------------- the loop
def held_text(contract):
    """The locations the contract holds at their PoC value because nothing in the program bounds them (extend.HELD_RULE),
    as the reach rule's list of candidates to widen."""
    det = (((contract or {}).get("impact_extension") or {}).get("impact") or {}).get("determined") or []
    held = [d for d in det if d.get("kind") == "held" and "rule" in d]
    if not held:
        return ""
    rows = [(f"argument {d['index']}" if "index" in d else f"region {d['region']} offset {d['off']} width {d['width']}")
            + f" (PoC value {d['captured']}" + (f", read at line {d['line']}" if d.get("line") is not None else "") + ")"
            for d in held[:24]]
    return ("  The contract holds these locations the changes read at their PoC value, because nothing in the program "
            "bounds them (no value is symbolic over its type); a widening states the values a guard needs:\n"
            + "".join(f"    {r}\n" for r in rows))


# ---------------------------------------------------------------- reuse across the patches of one vulnerability
# For patches of the same vulnerability the agent reuses the harnesses, extending them where a
# patch needs more. Every candidate of a task is judged on the one H (C_vul's harness), so an edit accepted for one
# candidate (a stub for a call its patch adds, a widening toward a change, a constraint) is kept where every other
# candidate's run sees it (/opt/vp_locks, mounted into each judge), under the task and H's digest; the next candidate's
# agent is given those edits, applied to its own draft where they apply, and extends them. Its edit is checked as any.
SHARED_ROOT = "/opt/vp_locks/edits"


def shared_dir(target, h_text):
    """The store of the edits accepted for this task's candidates on this H, or None where no shared mount exists."""
    import hashlib
    root = os.environ.get("VP_SHARED_EDITS_ROOT") or SHARED_ROOT
    if not os.path.isdir(os.path.dirname(root.rstrip("/")) or "/"):
        return None
    d = os.path.join(root, f"{target.name}_{hashlib.sha1((h_text or '').encode()).hexdigest()[:16]}")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        return None
    return d


def shared_edits(sd, cand):
    """The edits other candidates' agents had accepted, oldest first: [{"cand", "signal", "agent_diff", "additions",
    "flags", "time"}]."""
    out = []
    for f in sorted(os.listdir(sd)) if sd and os.path.isdir(sd) else []:
        if not f.endswith(".json") or f == f"{cand}.json":
            continue
        try:
            with open(os.path.join(sd, f)) as fh:
                out.append(json.load(fh))
        except (OSError, ValueError):
            continue
    return sorted(out, key=lambda e: e.get("time") or 0)


def record_shared(sd, cand, entry):
    if not sd:
        return
    tmp = os.path.join(sd, f".{cand}.json.tmp")
    with open(tmp, "w") as fh:
        json.dump(entry, fh, default=str)
    os.replace(tmp, os.path.join(sd, f"{cand}.json"))


def apply_diff(draft, diff, work):
    """draft with another candidate's edit applied (patch(1), with fuzz, since each own draft holds its own pre-state),
    or None where it does not apply."""
    import subprocess, tempfile
    d = tempfile.mkdtemp(dir=work)
    src, pf, out = os.path.join(d, "draft.c"), os.path.join(d, "edit.diff"), os.path.join(d, "out.c")
    with open(src, "w") as fh:
        fh.write(draft)
    with open(pf, "w") as fh:
        fh.write(diff)
    r = subprocess.run(["patch", "--fuzz=3", "-s", "-o", out, src, pf], capture_output=True, text=True)
    if r.returncode or not os.path.exists(out):
        return None
    with open(out, errors="replace") as fh:
        return fh.read()


def reuse_text(prior, d_alone, work):
    """The prompt's account of the edits accepted for the other candidates, each with whether it applies to this
    draft, and the draft with the most recent one that applies (or None)."""
    if not prior:
        return "", None
    start, start_from, L = None, None, []
    for e in reversed(prior):
        got = apply_diff(d_alone, e.get("agent_diff") or "", work) if e.get("agent_diff") else None
        if got is not None and start is None:
            start, start_from = got, e["cand"]
        L.append(f"- for {e['cand']} (on {e.get('signal')}), flags {e.get('flags') or []}, additions "
                 f"{json.dumps(e.get('additions') or [], default=str)[:400]}; "
                 + ("it applies to your draft" if got is not None else "it does not apply to your draft as it is")
                 + f":\n```diff\n{_short(e.get('agent_diff') or '', 4000)}\n```")
    head = ("EDITS ACCEPTED FOR THE OTHER PATCHES OF THIS VULNERABILITY (the same H): reuse them, and extend where "
            "this candidate's change needs more; each edit is checked for this candidate as any other.\n")
    if start is not None:
        head += (f"{start_from}'s edit, applied to your draft, is the harness below: start from it.\n```c\n"
                 f"{_short(start, 16000)}\n```\n")
    return head + "\n".join(L[:4]) + "\n", start


def validate_edit(target, ctx, agent, rd, cw=None):
    """The candidate side's admission checks on one edited own harness: the static rules (locked parts, stub form, no
    narrowing), the VP_REACH_PLAN, harness_check's C1-C2 (g_check) and C4 against the candidate's own PoC run. The same function
    is the tool's check after the agent submits (edit) and the agent's own validator before it (check_harness, under
    VP_G2_CTX), so the agent can see what the tool will decide; the tool's run stays the one that decides.
    {"fails", "adds", "checks", "entries", "widened", "unchanged": the reply is the draft with nothing to widen,
    "error": the checker's own failure, "agent": the reply as checked, "restored": the definitions put back}."""
    import contract as contract_mod
    cw = cw or contract_mod.crash_witness
    d_alone, allowed, recs, extent_free = ctx["d_alone"], ctx["allowed"], ctx["recs"], ctx["extent_free"]
    reach_on, vcarve, pcarve, cand_c, poc, N = (ctx["reach_on"], ctx["vcarve"], ctx["pcarve"], ctx["cand_c"],
                                                ctx["poc"], ctx["N"])
    os.makedirs(rd, exist_ok=True)
    agent, restored = restore_recorded(d_alone, agent)
    out = {"fails": [], "adds": [], "checks": {}, "entries": [], "widened": agent, "unchanged": False, "error": None,
           "agent": agent, "restored": restored}
    summarize = list(ctx.get("summarize") or [])         # the callees named for a summary
    fails, adds = static_check(d_alone, agent, allowed, recs, extent_free, rd, target, summarize=summarize)
    if summarize and not fails and not any(a.get("summary") for a in adds):
        fails.append(f"C2: this round asks a summary of {', '.join(summarize)} and the reply defines none; see A CALL "
                     f"TO SUMMARIZE (the program's definition copied unchanged, or a summary stub with its VP_STUB_PLAN "
                     f"entry)")
    entries, rbad = reach_plan(agent) if reach_on else ([], [])
    if reach_on and REACH_PLAN.search(agent or "") and not entries and not rbad:
        fails.append("REACH: the VP_REACH_PLAN holds no entry; one line per location, `argument K: values={...} | "
                     "[lo, hi]; guard=<file:line>` or `region R offset O width W: ...`")
    out.update(fails=fails, adds=adds, entries=entries)
    if reach_on and not fails and not entries and not adds and _same_as_draft(d_alone, agent):
        out["unchanged"] = True
        out["checks"] = {"static": "ok", "unchanged": True}
        return out
    if entries or rbad:
        fails += reach_problems(entries, rbad, pcarve or vcarve, ctx["cand_text"], target.function, ctx["cand"],
                                draft=d_alone)
        if entries and not fails:
            fails += reach_replayed(target, entries, pcarve or vcarve, agent, rd)
        if not fails:
            adds.append({"reach": [{k: (sorted(v) if isinstance(v, set) else v) for k, v in e.items()}
                                   for e in entries]})
    # a symbolic variable for a value the change reads: the same plan-then-the-tool-writes-it shape, and a
    # separate one, because these objects belong to the harness and not to the contract's domain
    pv_held = _ctx_held(ctx)
    pv_entries, pv_bad = patch_var_plan(agent)
    if PATCH_VAR_PLAN.search(agent or "") and not pv_entries and not pv_bad:
        fails.append("PVAR: the VP_PATCH_VAR_PLAN holds no entry; one line per location, `argument K: "
                     "bound=<integer>; reads=<file:line>` or `region R offset O width W: ...`")
    if pv_entries or pv_bad:
        fails += patch_var_problems(pv_entries, pv_bad, pv_held, ctx["cand_text"], target.function)
        if not fails:
            adds.append({"patch_vars": [dict(e) for e in pv_entries]})
    out["patch_vars"] = pv_entries if not fails else []
    checks = {"static": "ok" if not fails else "failed"}
    widened = keep_extent(d_alone, with_reach(agent, entries, pcarve or vcarve) if entries and not fails else agent)
    if pv_entries and not fails:
        widened, pv_wrote = with_patch_vars(widened, pv_entries, pv_held, pcarve or vcarve)
        out["patch_vars_written"] = pv_wrote
    if summarize:
        # the callee is out of the replay for every check and the judged texts: its calls reach the summary
        widened = with_summary(widened, summarize)
    out.update(checks=checks, widened=widened)
    if not fails:
        # a summarized callee is out of the replay by design: compare_calls must not ask for its replay
        g = g_check(target, pcarve or vcarve, with_summary(d_alone, summarize), with_summary(agent, summarize), poc, N,
                    os.path.join(rd, "g_check"), cand_c, sorted(set(recs) - set(summarize)))
        checks["g"] = g.get("result") if g.get("ran") else g.get("message")
        if g.get("error"):
            out["error"] = g["message"]
            return out
        if g.get("ran") and not g["ok"]:
            fails.append(g["message"])
    if not fails:
        ap = os.path.join(rd, "harness_own_alone_agent.c")
        with open(ap, "w") as fh:
            fh.write(widened)
        try:
            w = cw(target, cand_c, N, os.path.join(rd, "c4"), ap, poc=poc)
        except Exception as e:
            w = {"built": False, "why": f"{type(e).__name__}: {str(e)[:160]}"}
        bad = own_harness.check(ctx["ppoc"], w)
        checks["C4"] = "agrees" if bad is None else bad[0]
        if bad is not None:
            fails.append(f"C4: {bad[1]}")
    return out


def edit(target, cand, N, h_text, own, vcarve, pcarve, s_v, cand_c, poc, ppoc, signal, detail, work,
         proposer=None, crash_witness=None, held="", held_recs=(), layout_view=None, mismatch=None):
    """Up to rounds() agent rounds on the candidate's own harness. Returns a record:
    {"accepted": bool, "provenance": {...}, "alone", "product" (paths when accepted), "why"}.
    `mismatch`: the replayed calls named on the mismatch witnesses (mismatch_calls), the call summary round."""
    import contract as contract_mod
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    os.makedirs(work, exist_ok=True)
    prov = {"kind": ANALYSIS, "trigger": signal, "rounds": 0, "calls": 0, "cost_usd": 0.0, "checks": {}}
    rec = {"accepted": False, "provenance": prov}
    if not ppoc or ppoc.get("status") != "ok":
        rec["why"] = "the candidate's PoC run gave no outcome to check an edit against"
        return rec
    with open(target.path(target.vulnerable), errors="replace") as fh:
        vul_text = fh.read()
    with open(cand_c, errors="replace") as fh:
        cand_text = fh.read()
    allowed = [n for n in added_callees(own_harness.program_text(vul_text), own_harness.program_text(cand_text),
                                        target.function) if re.fullmatch(r"[A-Za-z_]\w*", n)]
    try:
        with open(target.path("shim.h"), errors="replace") as fh:
            shim_text = fh.read()
    except OSError:
        shim_text = ""
    allowed = [n for n in allowed if n not in module_provides(shim_text, cand_text)]
    recs = records_of(pcarve)
    # a callee the own replay answers from the candidate's records is modelled already
    replayed = set((own_harness._RR_NAMES.search(h_text).group(1).split(",") if own_harness._RR_NAMES.search(h_text) else []))
    if own.get("alone") and os.path.exists(own["alone"]):
        with open(own["alone"]) as fh:
            m = own_harness._RR_NAMES.search(fh.read())
        replayed |= set(m.group(1).split(",")) if m else set()
    allowed = [n for n in allowed if n not in replayed]
    # the call summary round: the callees the mismatch witnesses name; each gets a havoc key for its open values
    summarize = sorted({m["callee"] for m in (mismatch or []) if m.get("callee")}) if signal == REPLAY_ARG_MISMATCH else []
    if signal == REPLAY_ARG_MISMATCH and not summarize:
        rec["why"] = ("the replayed call that got other arguments could not be named: the candidate's native run on the "
                      "mismatch witnesses recorded none, so there is nothing to summarize")
        return rec
    if mismatch:
        prov["mismatch"] = [{k: m.get(k) for k in ("callee", "seq", "arg", "seen", "recorded", "input")} for m in mismatch[:8]]
    keyed = allowed + [n for n in summarize if n not in allowed]
    layout = None
    if signal == OWN_HARNESS_NOT_LAID:
        if layout_view is None:
            rec["why"] = "the layout round needs the own view H's setup could not lay down, and none was given"
            return rec
        # the layout round: H itself is the draft (no own draft exists), and the agent states where its setup
        # lays each region of the view down; the skeleton draft drafts() would emit lays nothing and is not used
        layout = layout_view
        d_alone, d_product = with_tool(h_text, tool_block([], recs, False)), None
    else:
        try:
            d_alone, d_product = drafts(h_text, own, vcarve, s_v, keyed, recs)
        except own_harness.NotOwn as e:
            rec["why"] = f"no own harness to edit: {e}"
            return rec
    with open(os.path.join(work, "harness_own_draft.c"), "w") as fh:
        fh.write(d_alone)
    extent_free = extent_is_free(h_text, own, vcarve, pcarve, target)
    reach_on = signal in ("CANDIDATE_DELTA_NOT_REACHED", REVIEW)
    if not allowed and not extent_free and not reach_on and signal != REVIEW and layout is None and not summarize:
        # no edit the candidate side admits could change the harness: no agent call
        rec["why"] = ("nothing of the candidate's own part is the agent's to edit (its patch adds no call, its "
                      "run gave its own object, its change is reached): the trigger is not repairable on "
                      "the candidate side")
        return rec
    cands = candidate_files(target, ext)
    if proposer is None:
        import loop as _loop
        if _loop.over_cap():
            # the task's cap counts every agent of every phase, not synthesis's alone
            rec["why"] = (f"the task's agent cost cap is reached (${_loop.spent() + _loop.cost_prior():.2f} of "
                          f"${_loop.cost_cap():.2f}), so this candidate's harness was not edited")
            return rec
        proposer = proposer_for(target, N, cands)
    cw = crash_witness or contract_mod.crash_witness
    requests = summary_requests(target, vcarve, pcarve, target.function, mismatch) if summarize else []
    # the validator's context: the agent's check_harness runs the same checks on its drafts (VP_G2_CTX)
    ctx = {"cand": cand, "N": N, "d_alone": d_alone, "allowed": allowed, "recs": recs, "extent_free": extent_free,
           "reach_on": reach_on, "cand_text": cand_text, "vcarve": vcarve, "pcarve": pcarve, "poc": poc,
           "cand_c": cand_c, "ppoc": ppoc,
           # the locations a VP_PATCH_VAR_PLAN may name. Read with.get everywhere, because
           # tests/test_agent_validator.py builds this context by hand with the thirteen keys above.
           "held_records": list(held_recs or []),
           # the callees named for a summary and their requests
           "summarize": summarize, "requests": requests}
    ctx_path = os.path.join(work, "validator_ctx.pkl")
    try:
        import pickle
        with open(ctx_path, "wb") as fh:
            pickle.dump(ctx, fh)
        os.environ["VP_G2_CTX"] = ctx_path
        os.environ["VP_G2_CAND"] = cand            # run_program's candidate version
    except Exception:
        os.environ.pop("VP_G2_CTX", None)          # the agent's check_harness then says it cannot validate
    sd = shared_dir(target, h_text)
    reuse, _start = reuse_text(shared_edits(sd, cand), d_alone, work)
    history, t_cost = [], 0.0
    for k in range(rounds()):
        rd = os.path.join(work, f"g2_round{k + 1}")
        os.makedirs(rd, exist_ok=True)
        earlier = "".join(f"  round {h['round']}: {h['message'][:400]}\n" for h in history)
        prompt = PROMPT.format(
            fn=target.function, report=_short(json.dumps(target.report or {}, default=str), 1500),
            vul_f=_short(fn_body(vul_text, target.function), 12000), diffs=diffs_text(target, ext), cand=cand,
            cand_f=_short(fn_body(cand_text, target.function), 12000), facts=facts_text(pcarve),
            ppoc=("reproduces the report" if ppoc.get("reproduced") else
                  f"another error ({ppoc.get('kind')})" if ppoc.get("crashed") else "no error"),
            draft=d_alone, signal=signal, detail=_short(detail, 800),
            earlier=("Earlier rounds, refused:\n" + earlier) if earlier else "",
            allowed=", ".join(allowed) or "none: this patch adds no call",
            extent_rule=("- You MAY change the first-line mark /* vp_own_extent N */ (the candidate's object size): "
                         "its own run gave no object of its own." if extent_free else
                         "- The object's extent is the candidate's own run's: do not change it."),
            reach_rule=(REACH_RULE.format(fn=target.function, cand=cand, held=held) if reach_on else
                        LAYOUT_RULE.format(detail=_short(detail, 400), regions=layout_regions_text(layout))
                        if layout is not None else ""),
            # the values the change reads: offered where the static marking holds something to offer
            pvar_rule=(PVAR_RULE.format(fn=target.function, cand=cand) if held else ""),
            # the call summary round: the mismatching calls and the request per callee
            summary_rule=(SUMMARY_RULE.format(calls=mismatch_text(mismatch).strip() or ", ".join(summarize),
                                              block=__import__("harness_check").summary_block(requests))
                          if summarize else ""),
            reuse=reuse)
        n_before = len(getattr(proposer, "usage", []) or [])
        dpath = os.path.join(rd, "harness_own_draft_ref.c")
        with open(dpath, "w") as fh:
            fh.write(d_alone)
        os.environ.update(VP_L_DRAFT=dpath, VP_L_PHASE="own", VP_L_ROUND=str(k + 1),
                          VP_L_POC=bytes(poc or b"").hex())
        reply = proposer.answer(prompt, rd)
        import synthesize as _sy
        prov.setdefault("tool_calls", []).append(_sy.tool_calls_of(os.path.join(rd, "tools"), k + 1))
        usage = (getattr(proposer, "usage", []) or [])[n_before:]
        prov["calls"] += max(1, len(usage))
        t_cost += sum(float(u.get("cost_usd") or 0) for u in usage)
        prov["cost_usd"] = round(t_cost, 4)
        prov["rounds"] = k + 1
        with open(os.path.join(rd, "prompt.txt"), "w") as fh:
            fh.write(prompt)
        with open(os.path.join(rd, "reply.txt"), "w") as fh:
            fh.write(reply or "")
        if reply is None:
            rec["why"] = f"the agent gave no reply ({getattr(proposer, 'unavailable', None) or 'none'})"
            rec["rate_limited"] = getattr(proposer, "rate_limited", None)
            return rec
        import synthesize
        if any(u.get("cost_unknown") for u in usage):
            prov["cost_unknown"] = True
        if reply.startswith("[agent timed out]"):
            history.append({"round": k + 1, "message": "your last call ran out of time without a reply: reply with "
                                                       "the whole harness first, then explore"})
            continue
        agent = synthesize.extract_files(reply).get("harness.c")
        if not agent:
            history.append({"round": k + 1, "message": "the reply holds no harness.c block"})
            continue
        with open(os.path.join(rd, "harness_agent.c"), "w") as fh:
            fh.write(agent)
        if layout is not None:
            lc = layout_check(h_text, layout, agent, d_alone, recs, rd, target, cand_c, poc, ppoc, N, cw)
            prov["checks"] = lc["checks"]
            with open(os.path.join(rd, "check.json"), "w") as fh:
                json.dump({"failures": lc["fails"], "layout": lc["entries"], "checks": lc["checks"]}, fh, indent=1,
                          default=str)
            if lc["fails"]:
                history.append({"round": k + 1, "message": "; ".join(lc["fails"][:8])})
                continue
            alone_p = os.path.join(work, "harness_own_alone_agent.c")
            prod_p = os.path.join(work, "harness_own_product_agent.c")
            with open(alone_p, "w") as fh:
                fh.write(lc["alone"])
            with open(prod_p, "w") as fh:
                fh.write(lc["product"])
            diff = "".join(difflib.unified_diff(h_text.splitlines(True), lc["h2"].splitlines(True),
                                                "harness.c", "harness_layout.c"))
            with open(os.path.join(work, "harness_own_agent.diff"), "w") as fh:
                fh.write(diff)
            record_shared(sd, cand, {"cand": cand, "signal": signal, "time": time.time(),
                                     "additions": [{"layout": lc["entries"]}], "flags": ["LAYOUT_PLAN"],
                                     "agent_diff": diff})
            prov.update(kind=AGENT, checks=dict(lc["checks"], C3="ok", DOMAIN="ok"),
                        additions=[{"layout": lc["entries"]}], flags=["LAYOUT_PLAN"],
                        diff=os.path.join(work, "harness_own_agent.diff"),
                        draft=os.path.join(work, "harness_own_draft.c"))
            rec.update(accepted=True, alone=alone_p, product=prod_p, extent=layout["extent"],
                       shared_extent=layout["shared_extent"])
            return rec
        v = validate_edit(target, ctx, agent, rd, cw)
        fails, adds, checks, entries, widened = v["fails"], v["adds"], v["checks"], v["entries"], v["widened"]
        agent = v["agent"]
        if v["restored"]:
            prov["restored"] = len(v["restored"])
        if v.get("unchanged"):
            if signal == REVIEW:
                # the review found the harness right: the verdict stands, judged on the same harness
                prov.update(kind=AGENT, checks={"last": "reviewed: the agent kept the harness unchanged"})
                rec["why"] = "reviewed: the agent kept the harness unchanged, so the verdict stands"
                rec["reviewed"] = True
                return rec
            # the agent's answer that no value reaches the change: no rerun on an unchanged harness
            prov["checks"] = {"last": "the agent found no value that reaches the change; the harness is unchanged"}
            rec["why"] = "the agent found no value of a held location that reaches the change (harness unchanged)"
            return rec
        if v.get("error"):
            rec["why"] = v["error"]
            prov["checks"] = checks
            history.append({"round": k + 1, "message": v["error"]})
            break                                   # the checker's own failure: no round can pass
        with open(os.path.join(rd, "check.json"), "w") as fh:
            json.dump({"failures": fails, "additions": adds, "checks": checks, "restored": v["restored"]}, fh,
                      indent=1, default=str)
        if fails:
            history.append({"round": k + 1, "message": "; ".join(fails[:8])})
            continue
        # accepted
        product = with_reach(product_of(agent, d_alone, d_product, s_v), entries, pcarve or vcarve)
        if v.get("patch_vars"):
            product, _ = with_patch_vars(product, v["patch_vars"], _ctx_held(ctx), pcarve or vcarve)
        if summarize:
            product = with_summary(product, summarize)   # the alone text was renamed by validate_edit
        alone_p, prod_p = os.path.join(work, "harness_own_alone_agent.c"), os.path.join(work, "harness_own_product_agent.c")
        with open(alone_p, "w") as fh:
            fh.write(widened)
        with open(prod_p, "w") as fh:
            fh.write(product)
        diff = "".join(difflib.unified_diff(d_alone.splitlines(True), widened.splitlines(True),
                                            "harness_own_draft.c", "harness_own_alone_agent.c"))
        with open(os.path.join(work, "harness_own_agent.diff"), "w") as fh:
            fh.write(diff)
        flags = []
        if any(a.get("assume") for a in adds):
            flags.append("agent-dependent")          # a verdict resting on a narrowing of a stub's result
        if any("stub" in a or "past_the_recording" in a for a in adds):
            flags.append("AGENT_STUB_HAVOC")
        if any(a.get("reach") for a in adds):
            flags.append("REACH_WIDENED")             # a location widened toward the change (VP_REACH_PLAN)
        if any(a.get("patch_vars") for a in adds):
            # a value the change reads, made symbolic in THIS harness (VP_PATCH_VAR_PLAN). Deliberately not
            # REACH_WIDENED: these objects are projected out of every count, so the domain and the counter's
            # measure stay the vulnerability contract's, which is what run.py's widened()/domain_counted() key off.
            flags.append("PATCH_VARS_SYMBOLIC")
        if any(a.get("native_value") for a in adds):
            flags.append("C4_ON_AGENT_NATIVE_VALUE")  # the PoC replay took the agent's value for an unrecorded call
        if any(a.get("summary") for a in adds):
            flags.append("CALL_SUMMARY")              # a callee summarized for this candidate
        record_shared(sd, cand, {"cand": cand, "signal": signal, "time": time.time(), "additions": adds, "flags": flags,
                                 "agent_diff": "".join(difflib.unified_diff(d_alone.splitlines(True),
                                                                            agent.splitlines(True),
                                                                            "harness_own_draft.c", "harness.c"))})
        if reuse:
            flags.append("REUSED_EDITS")              # the agent was given the other candidates' accepted edits
        prov.update(kind=AGENT, checks=dict(checks, C3="ok", DOMAIN="ok"), additions=adds, flags=flags,
                    diff=os.path.join(work, "harness_own_agent.diff"),
                    draft=os.path.join(work, "harness_own_draft.c"))
        ext_m = own_harness.EXTENT_MARK.search(widened)
        rec.update(accepted=True, alone=alone_p, product=prod_p,
                   extent=int(ext_m.group(1)) if ext_m else s_v, shared_extent=s_v)
        return rec
    prov["checks"] = {"last": history[-1]["message"][:400] if history else None}
    rec.setdefault("why", f"no edit passed the checks in {prov['rounds']} round(s)")
    return rec


def provenance_line(prov):
    """The CANDIDATE_PROVENANCE line (the contract's own is run.py's PROVENANCE line)."""
    if not prov:
        return "CANDIDATE_PROVENANCE: analysis"
    ch = prov.get("checks") or {}
    shown = ",".join(k for k in ("static", "C3", "DOMAIN", "g", "C4") if k in ch)
    return (f"CANDIDATE_PROVENANCE: {prov.get('kind')} rounds={prov.get('rounds', 0)} calls={prov.get('calls', 0)} "
            f"cost=${prov.get('cost_usd', 0)}" + (f" trigger={prov['trigger']}" if prov.get("trigger") else "")
            + (f" checks={shown}" if prov.get("kind") == AGENT and shown else "")
            + (f" flags={','.join(prov['flags'])}" if prov.get("flags") else ""))
