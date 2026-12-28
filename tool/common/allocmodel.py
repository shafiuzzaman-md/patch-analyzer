"""allocmodel.py -- what the task's real allocator does with a large request, read from the task's
run environment (never from a candidate): ASan's allocator_may_return_null and maximum, and
libFuzzer's single-malloc limit. The runtime (vp_undolog.c, under KLEE) applies it to every request
whose size is symbolic: above ASan's maximum NULL or an abort, at or above libFuzzer's limit the
program's exit, otherwise success."""
from __future__ import annotations
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ASAN_MAX_DEFAULT = 1 << 40          # ASan's x86_64 kMaxAllowedMallocSize
LIBFUZZER_RSS_DEFAULT_MB = 2048     # libFuzzer's -rss_limit_mb default
# the backing B of a block whose size is symbolic (and the first cap of a target's sym_extent): an
# access past it on a path where n is larger is unexplored; one escalation raises it to VP_SYM_CAP_MAX
VP_SYM_CAP = 65536
VP_SYM_CAP_MAX = 16 << 20
# the bytes that back the program's input buffer past the PoC's (input_extent): the widening's scan window
VP_INPUT_SLACK = 16
INPUT_ENTRY = "LLVMFuzzerTestOneInput"

_ASAN = re.compile(r"ASAN_OPTIONS=(\S+)")
_FLAG = re.compile(r"(?<![\w-])-(rss_limit_mb|malloc_limit_mb)=(\d+)")
_LIBFUZZER = re.compile(r"\bfuzzer::|LLVMFuzzerTestOneInput|-fsanitize=[\w,]*fuzzer|"
                        r"(?<![\w-])-(?:rss|malloc)_limit_mb=")


def input_extent(doc):
    """{"ptr", "arg", "name", "poc", "cap"} where carve.json `doc` carves the fuzz entry on a target object that is
    the whole input buffer: argument 0 points at its start, argument 1 is its size, and it is a heap block of exactly
    that size the report sizes the same. Its extent is then the length argument, backed up to cap. Else None."""
    try:
        if doc.get("function") != INPUT_ENTRY or doc.get("split") or doc.get("object_extent"):
            return None
        tr = doc.get("target_region")
        reg = next((r for r in doc.get("regions") or [] if r.get("id") == tr), None)
        args = {int(a["index"]): a for a in doc.get("args") or []}
        p, k, crash = args.get(0), args.get(1), doc.get("crash") or {}
        if tr is None or reg is None or p is None or k is None:
            return None
        size = int(reg["size"])
        if p.get("kind") != "ptr" or p.get("to_region") != tr or int(p.get("to_off") or 0) != 0:
            return None
        if k.get("kind") != "int" or k.get("value") is None or int(str(k["value"]), 0) != size:
            return None
        if reg.get("alloc_kind") != "heap" or reg.get("read_only") or reg.get("truncated") or reg.get("sym_extent") \
                or int(reg.get("alloc_size") or size) != size:
            return None
        if crash.get("kind") != "heap-buffer-overflow" or int(crash.get("object_size") or 0) != size:
            return None
    except (TypeError, ValueError, AttributeError, KeyError):
        return None
    return {"ptr": 0, "arg": 1, "name": str(k.get("name") or ""), "poc": size, "cap": size + VP_INPUT_SLACK}


def input_extent_record(ie):
    """The object extent record of an input extent (carve_plan.json, the contract), {} for none."""
    if not ie:
        return {}
    return {"object_size": int(ie["cap"]), "sym_extent": True, "input_extent": dict(ie),
            "sym_site": "the input buffer's length, argument %d%s"
                        % (int(ie["arg"]), " (%s)" % ie["name"] if ie.get("name") else "")}


def asan_options(text):
    """The last ASAN_OPTIONS=... in `text` as {name: value}, {} where none."""
    found = _ASAN.findall(text or "")
    if not found:
        return {}
    out = {}
    for kv in found[-1].strip("'\"").split(":"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            out[k.strip()] = v.strip().strip("'\"")
    return out


def family_asan(name):
    """The ASAN_OPTIONS of the PoC run the task's image family performs (capture.IMAGE_FAMILIES), or
    {} for a task with no image family (ASan's defaults then)."""
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), "contract_synthesis"))
    try:
        import capture
    except Exception:
        return {}
    pre = re.match(r"[a-z]*", name or "").group(0)
    if pre not in getattr(capture, "IMAGE_FAMILIES", {}):
        return {}
    return asan_options(getattr(capture, "_ARVO_ASAN", ""))


def _int(v, default):
    try:
        return int(str(v).strip(), 0)
    except (TypeError, ValueError):
        return default


def rule_from(asan, crash_text):
    """The rule from ASAN_OPTIONS ({name: value}) and the task's crash report text."""
    asan = dict(asan or {})
    asan.update(asan_options(crash_text))               # what the task's own run printed wins
    null = _int(asan.get("allocator_may_return_null"), 0) != 0
    mb = _int(asan.get("max_allocation_size_mb"), 0)
    amax = (mb << 20) if mb > 0 else ASAN_MAX_DEFAULT
    flags = {k: int(v) for k, v in _FLAG.findall(crash_text or "")}
    fuzzer = bool(_LIBFUZZER.search(crash_text or ""))
    limit_mb = 0
    if fuzzer:
        limit_mb = flags.get("malloc_limit_mb") or flags.get("rss_limit_mb", LIBFUZZER_RSS_DEFAULT_MB)
    return {"may_return_null": null, "asan_max": amax, "fuzzer_limit_mb": limit_mb,
            "cap": _int(os.environ.get("VP_SYM_CAP"), VP_SYM_CAP),
            "from": ("ASAN_OPTIONS " + ("given" if asan else "defaults")
                     + (", libFuzzer flags" if fuzzer else ""))}


def rule(target):
    """The rule for a targetspec.Target: its image family's ASAN_OPTIONS and its task/crash.txt."""
    crash = ""
    for p in (os.path.join(getattr(target, "directory", "") or "", "task", "crash.txt"),):
        try:
            with open(p, errors="replace") as fh:
                crash = fh.read()
            break
        except OSError:
            pass
    return rule_from(family_asan(getattr(target, "name", "")), crash)


def defines(r):
    """The runtime's defines (vp_undolog.c) for rule `r`."""
    return [f"VP_ALLOC_NULL={1 if r['may_return_null'] else 0}",
            f"VP_ALLOC_MAX={r['asan_max']}ULL",
            f"VP_ALLOC_EXIT={(r['fuzzer_limit_mb'] << 20) if r['fuzzer_limit_mb'] else 0}ULL",
            f"VP_SYM_CAP={r['cap']}"]


def describe(r):
    """One line: what a symbolic request of n bytes gets."""
    above = "NULL" if r["may_return_null"] else "an ASan abort (unexplored)"
    lim = (f"; n >= {r['fuzzer_limit_mb']} MiB: the program exits (libFuzzer malloc limit, unexplored)"
           if r["fuzzer_limit_mb"] else "")
    return (f"n > {r['asan_max']} bytes: {above} (allocator_may_return_null="
            f"{1 if r['may_return_null'] else 0}){lim}; otherwise success, backed by {r['cap']} bytes "
            f"[{r['from']}]")


# The allocators whose call, during F, handing F the target object makes it an allocation F's run
# makes (probes.interpose_allocator's names)
ALLOCATORS = ("malloc", "calloc", "realloc", "xmalloc", "xcalloc", "xrealloc",
              "hz_xmalloc", "hz_xcalloc", "hz_xrealloc")


TAIL_MAX = 16          # a header/terminator constant between the size argument and the object's end
# arena/pool allocators: the object is the request, which ends at no allocation boundary of its own
_ARENA = ("objalloc", "obstack", "_obstack", "mempool", "pool_alloc", "palloc", "talloc",
          "slab", "arena", "bump", "region_alloc")


def _le_int(h):
    try:
        b = bytes.fromhex((h or "").strip())
    except ValueError:
        return None
    return int.from_bytes(b, "little") if b else None


def alloc_backtrace_model(target):
    """'arena' if the PoC crash's allocation backtrace shows an arena/pool frame, else 'direct'
    (a thin malloc wrapper, whose object always ends at a real allocation boundary)."""
    import re
    crash = ""
    try:
        with open(os.path.join(getattr(target, "directory", "") or "", "task", "crash.txt"),
                  errors="replace") as fh:
            crash = fh.read()
    except OSError:
        return "direct"
    m = re.search(r"allocated by thread.*?(?:\n\n|freed by|\Z)", crash, re.S)
    seg = (m.group(0) if m else crash).lower()
    return "arena" if any(a in seg for a in _ARENA) else "direct"


def program_alloc_site(target):
    """A program-specific allocator the carve shows handed F the target block, modeled from carve
    evidence only. Returns {function, line, seq, callee, size_arg, head, tail, model} or None where the
    callee is a libc allocator (carve_site covers those), the region is not an owned heap block, or the
    size mapping is not uniquely evidenced (off + size_arg + tail == alloc_size, tail in [0, TAIL_MAX],
    the size argument an int, not a pointer). tail is the header/terminator constant; model is from the
    PoC crash's allocation backtrace (an arena object is its request, which the sanitizer bounds only
    where the arena gave it an allocation of its own; run.py flags the verdict)."""
    import json
    try:
        with open(os.path.join(getattr(target, "directory", "") or "", "carve.json")) as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    reg = next((r for r in d.get("regions") or [] if r.get("id") == d.get("target_region")), None) or {}
    cal = reg.get("callee") or {}
    name, k = cal.get("name"), cal.get("seq")
    if not name or name in ALLOCATORS or k is None or cal.get("arg") is not None or cal.get("off"):
        return None
    if reg.get("alloc_kind") != "heap" or not reg.get("ownership"):
        return None
    recs = ((d.get("calls") or {}).get("records") or {}).get(name) or []
    rec = next((r for r in recs if int(r.get("seq", -1)) == int(k)), None)
    if not rec or not rec.get("line"):
        return None
    b = rec.get("block") or {}
    off = int(b.get("off") or 0)
    alloc_size = int(reg.get("alloc_size") or b.get("size") or 0)
    if alloc_size <= 0:
        return None
    cand = []
    for ai_s, hexv in (rec.get("args") or {}).items():
        v = _le_int(hexv)
        if v is None or v >= (1 << 40):        # a pointer-looking value is not a size
            continue
        tail = alloc_size - off - v
        if 0 <= tail <= TAIL_MAX:
            cand.append((int(ai_s), tail))
    if len(cand) != 1:
        return None                            # unevidenced or ambiguous
    ai, tail = cand[0]
    line = int(rec["line"])
    seq = sum(1 for r in recs if int(r.get("seq", -1)) < int(k) and int(r.get("line") or 0) == line)
    return {"function": getattr(target, "function", None), "line": line, "seq": seq, "callee": name,
            "size_arg": ai, "head": off, "tail": tail, "model": alloc_backtrace_model(target)}


def carve_site(target):
    """The target's allocation site where the PoC run's carve says an allocator's return handed F the
    target object (carve.json: the target region's callee, its recorded call's line), else None. seq
    counts that callee's earlier calls on the same line, the site's own count (vp__target_call)."""
    import json
    try:
        with open(os.path.join(getattr(target, "directory", "") or "", "carve.json")) as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    reg = next((r for r in d.get("regions") or [] if r.get("id") == d.get("target_region")), None)
    cal = (reg or {}).get("callee") or {}
    name, k = cal.get("name"), cal.get("seq")
    if name not in ALLOCATORS or k is None or cal.get("arg") is not None or cal.get("off"):
        return None
    recs = ((d.get("calls") or {}).get("records") or {}).get(name) or []
    rec = next((r for r in recs if int(r.get("seq", -1)) == int(k)), None)
    if not rec or not rec.get("line"):
        return None
    line = int(rec["line"])
    seq = sum(1 for r in recs if int(r.get("seq", -1)) < int(k) and int(r.get("line") or 0) == line)
    return {"function": getattr(target, "function", None), "line": line, "seq": seq, "callee": name}


def alloc_calls(ll, fn, callee):
    """How many calls of `callee` (or its runtime name, probes.interpose_allocator) the IR function `fn`
    makes."""
    names = {callee, {"malloc": "vp_malloc", "calloc": "vp_calloc", "realloc": "vp_realloc",
                      "xmalloc": "vp_xmalloc", "xcalloc": "vp_xcalloc", "xrealloc": "vp_xrealloc"}.get(
                         re.sub(r"^hz_", "", callee or ""), "")}
    call = re.compile(r"\bcall\b[^\n]*@(" + "|".join(re.escape(x) for x in names if x) + r")\(")
    n, inside = 0, False
    for ln in (ll or "").split("\n"):
        if ln.startswith("define"):
            inside = re.search(r'@"?' + re.escape(fn or "") + r'"?\(', ln) is not None
        elif ln.startswith("}"):
            inside = False
        elif inside and call.search(ln):
            n += 1
    return n


def map_site(site, vul_text, cnd_text):
    """The target's allocation site (alloc_site: function, line, seq, read off the vulnerable run) in
    a candidate's source: the line moved by the lines the patch added or removed above it, or None
    where the call's own line was changed (the site cannot be mapped: UNDECIDED for that candidate)."""
    import difflib
    if not site or vul_text == cnd_text:
        return site
    line = int(site.get("line") or 0)
    a, b = vul_text.split("\n"), cnd_text.split("\n")
    for tag, i1, i2, j1, _j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if i1 < line <= i2:
            return dict(site, line=j1 + (line - i1)) if tag == "equal" else None
    return None
