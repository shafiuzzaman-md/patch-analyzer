#!/usr/bin/env python3
"""allocator.py -- the object a program's own allocator carved out of the block ASan reports.

ASan sees one allocation where a program's own allocator carves many objects out of one
block, so the carve's target region is the whole block, and an access past the indexed
object that stays inside the block never reaches the checker.

The agent names the object, the program sizes it, the tool checks it:

  asks / step the trigger and the round's next move, no agent
  prompt / parse the question, and the one JSON object that answers it
  allocator.json the answer, in the target's directory: whether the block is the
                      allocator's, and C expressions for the object's address and size,
                      which capture.py evaluates at F's entry on the carved call

materialize.extent_rejection checks what the program measured, and materialize.split_carve
makes the measured object the sink object.
"""
from __future__ import annotations
import json, os

FILE = "allocator.json"

# A spliced expression stays one C expression: no statement, block, comment or directive.
_NOT_IN_EXPR = ("\n", "\r", ";", "{", "}", "/*", "*/", "//", "#", "\\")
_EXPR_MAX = 400


def path(target_dir):
    return os.path.join(target_dir, FILE)


def load(target_dir):
    """allocator.json from the target's directory, or None where it is absent or not an answer."""
    try:
        with open(path(target_dir)) as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return None
    return rec if isinstance(rec, dict) and isinstance(rec.get("custom_allocator"), bool) else None


def save(target_dir, rec):
    with open(path(target_dir), "w") as fh:
        json.dump(rec, fh, indent=1)
        fh.write("\n")
    return path(target_dir)


def expression_fault(e):
    """Why `e` cannot be spliced into the probe as one C expression, or None."""
    if not isinstance(e, str) or not e.strip():
        return "it is empty"
    bad = next((s for s in _NOT_IN_EXPR if s in e), None)
    if bad is not None:
        return "it holds %r, and it must be one C expression on one line" % bad
    if e.count("(") != e.count(")"):
        return "its parentheses do not balance"
    if len(e) > _EXPR_MAX:
        return "it is longer than %d characters" % _EXPR_MAX
    return None


def requested(target_dir):
    """The expressions the capture evaluates at F's entry, {pointer, size, evidence}, where
    allocator.json says the block is the program's own allocator's; else None."""
    rec = load(target_dir)
    if not rec or rec["custom_allocator"] is not True:
        return None
    if expression_fault(rec.get("pointer")) or expression_fault(rec.get("size")):
        return None
    return {"pointer": rec["pointer"], "size": rec["size"], "evidence": rec.get("evidence") or ""}


def asks(carve, plan):
    """The trigger's carve half: the indexed array starts inside the target region at an
    offset > 0, the region is a heap allocation, and the carve measured no object extent."""
    ix = plan.get("index") or {}
    region = carve.regions.get(carve.target_region) or {}
    return (int(ix.get("array_base_off") or 0) > 0 and region.get("alloc_kind") == "heap"
            and "object_extent" not in carve.d)


def evaluates(ext, rec):
    """Whether the carve's object_extent is the evaluation of allocator.json's expressions."""
    return ext.get("pointer") == rec.get("pointer") and ext.get("size_expr") == rec.get("size")


# A round signal that refutes a "no": with the whole block as the indexed object, the reported
# input run through the harness does not give the sanitizer's report.
REFUTES_NO = ("SANITIZER_NOT_REPRODUCED",)
REFUTED_WHY = ("with the whole reported block as the indexed object (your answer false), the "
               "reported input run through the harness does not give the sanitizer's report")


CONTRADICTS = "CARVE_CONTRADICTS_ANSWER"     # a label of the question's feedback, not a round signal


def contradiction(carve, plan):
    """Why a "no" cannot stand against the carve, or None: the indexed array starts inside the reported
    block at an offset above zero, and a pointer argument of F points into the same block before the array, so
    the block holds an object of F's besides the array."""
    ix = plan.get("index") or {}
    base = int(ix.get("array_base_off") or 0)
    if base <= 0:
        return None
    tr = carve.target_region
    for a in carve.d.get("args") or []:
        if a.get("kind") == "ptr" and a.get("to_region") == tr and 0 <= int(a.get("to_off") or 0) < base:
            size = (carve.regions.get(tr) or {}).get("size")
            return ("your answer false does not fit the carve: on the crashing run the argument %s of the function "
                    "points %d bytes into the reported %s-byte block and the array the faulting access indexes starts "
                    "%d bytes into the same block, so the block holds the object %s points to and the indexed array "
                    "as separate objects; a single object with the array as a field is the answer only where the "
                    "array's declaration is a field of that object's type, which the evidence must cite"
                    % (a.get("name") or "#%s" % a.get("index"), int(a.get("to_off") or 0), size, base,
                       a.get("name") or "it"))
    return None


def citation_fault(ans, resolve=None):
    """Why an answer's evidence does not stand as a citation, or None: it names no file:line, or the one
    it names is not a line of the program's tree (`resolve`, evidence.resolve bound to the target, where the
    tree is at hand)."""
    import re
    ev = (ans or {}).get("evidence") or ""
    m = re.search(r"[\w./+-]+\.[ch](?:pp)?\s*:\s*\d+", ev)
    if not m:
        return ("the evidence names no file:line; cite the allocation site, the line of the program where the "
                "indexed array (or the block, for an answer false) is allocated")
    if resolve is not None:
        hit, why = resolve(m.group(0))
        if hit is None:
            return "the evidence's citation %s does not resolve: %s; cite the allocation site" % (m.group(0), why)
    return None


def step(carve, plan, target_dir, rejected=False, refuted=False):
    """(move, allocator.json) for this round: "ask" the agent, "recapture" so the program
    evaluates allocator.json, "validate" the carve's measured extent, or keep the "block" as
    the sink object, as with no allocator. `rejected`: the last round refused an extent.
    `refuted`: the last round, with the block as the sink, did not reproduce the report
    (REFUTES_NO); a "no" is then asked once more, with that result."""
    rec = load(target_dir)
    ext = carve.d.get("object_extent")
    if rejected:
        return "ask", rec
    if rec is None:
        if ext is not None:
            return "validate", rec
        return ("ask" if asks(carve, plan) else "block"), rec
    if rec["custom_allocator"] is not True:
        again = ((refuted or contradiction(carve, plan)) and not rec.get("refuted") and asks(carve, plan))
        return ("ask" if again else "block"), rec
    if ext is None or not evaluates(ext, rec):
        return "recapture", rec
    return "validate", rec


# --------------------------------------------------------------------------- #
# The question and its answer.
# --------------------------------------------------------------------------- #

PROMPT = """You are helping a symbolic execution engine bound the object a C function reads.
You are not fixing anything, and you will not be shown any fix.

A sanitizer reported an out-of-bounds access in {fn}. The engine carved the program's
memory at the entry of {fn} on the crashing run, and the object it checks the access
against is the allocation the sanitizer reported. That is right only if the allocation
is the indexed object itself.

THE CRASH REPORT
{report}

THE FUNCTION
  {signature}

THE FAULTING ACCESS (line {line}, the function's text up to it)
```c
{excerpt}
```

WHAT THE ENGINE MEASURED ON THE CRASHING RUN
  The allocation the sanitizer reported is {block} bytes.
  The array the faulting access indexes starts {base_off} bytes into it.
  Its elements are {stride} bytes apart, and the index was {index}.
{tools}
THE QUESTION
  Is that {block}-byte allocation a block of the program's own allocator (a pool, arena,
  chunk or region allocator) that holds several objects, the indexed array being one of
  them? Read how the program allocates the array, and say no where the block is the
  array's own allocation or a single object with the array as one of its fields.

  If it is, give two C expressions, valid at the entry of {fn} with its parameters in
  scope and the program's headers available:
    pointer   the address of the indexed object, normally the base the access indexes
    size      the object's size in bytes as the program's allocator records it; prefer
              the allocator's own query for an object's size to recomputing it
  and evidence, the file:line where the program allocates the object or records its size.
  The program evaluates both on the crashing run and the engine checks the result
  against what it measured, so give expressions, not numbers.
{feedback}
REPLY
  One JSON object and nothing else, either
    {{"custom_allocator": true, "pointer": "...", "size": "...", "evidence": "file:line"}}
  or
    {{"custom_allocator": false, "evidence": "file:line"}}
  The evidence is checked: it must name a line of the program (the allocation site)."""

TOOLS = ("  The program's tree is yours to read through the tools mcp__src__read, mcp__src__grep\n"
         "  and mcp__src__glob (paths relative to its root).\n")

REFUSED = """
YOUR LAST ANSWER WAS NOT ACCEPTED
  {signal}: {why}
  detail: {detail}
{answers}"""


def prompt(fn, signature, report, line, excerpt, block, base_off, stride, index,
           tools=False, refused=None):
    """The allocator question. `refused` is (signal, its text, the last refusal's detail,
    [the answers refused so far, each with its `why`]), the latest last."""
    feedback = ""
    if refused:
        signal, why, detail, answers = refused
        rows = [("  custom_allocator false (%s): %s\n" % ((a.get("evidence") or "")[:300], a.get("why"))
                 if a.get("custom_allocator") is False else
                 "  pointer `%s`, size `%s`: %s\n" % (a.get("pointer"), a.get("size"), a.get("why")))
                for a in answers[-4:]]
        feedback = REFUSED.format(signal=signal, why=why, detail=detail,
                                  answers=("  answers refused so far:\n" + "".join(rows)) if rows else "")
    return PROMPT.format(fn=fn, signature=signature, report=report.strip(), line=line,
                         excerpt=excerpt.rstrip(), block=block, base_off=base_off,
                         stride=stride, index=index, tools=TOOLS if tools else "",
                         feedback=feedback)


def parse(reply):
    """(answer, why): the first JSON object in the reply that carries custom_allocator, as
    {custom_allocator, pointer, size, evidence}, or None and why there is no answer."""
    dec = json.JSONDecoder()
    text = reply or ""
    i = text.find("{")
    while i >= 0:
        try:
            obj, _end = dec.raw_decode(text, i)
        except ValueError:
            obj = None
        if isinstance(obj, dict) and "custom_allocator" in obj:
            return _answer(obj)
        i = text.find("{", i + 1)
    return None, "the reply holds no JSON object with custom_allocator"


def _answer(obj):
    custom = obj.get("custom_allocator")
    if not isinstance(custom, bool):
        return None, "custom_allocator is %r, not true or false" % (custom,)
    evidence = obj.get("evidence")
    ans = {"custom_allocator": custom, "evidence": evidence if isinstance(evidence, str) else ""}
    if not custom:
        return ans, None
    for k in ("pointer", "size"):
        why = expression_fault(obj.get(k))
        if why:
            return None, "the %s expression %s" % (k, why)
        ans[k] = obj[k].strip()
    return ans, None


# --------------------------------------------------------------------------- #
# The facts the question carries, read from the program's own files.
# --------------------------------------------------------------------------- #

def sanitizer_report(text, cap=120):
    """The sanitizer's report out of a crash log, from its ERROR line through SUMMARY with the
    access and allocation stacks, at most `cap` non-blank lines."""
    lines = (text or "").splitlines()
    i = next((k for k, l in enumerate(lines) if "ERROR: AddressSanitizer" in l), 0)
    j = next((k for k in range(i, len(lines)) if lines[k].startswith("SUMMARY:")), len(lines) - 1)
    return "\n".join([l for l in lines[i:j + 1] if l.strip()][:cap])


def excerpt(module, fn, fault, before=30):
    """(signature, text): F's header on one line, and F's lines from its header (at most
    `before` lines above the fault) to the faulting line, numbered as the program's file
    numbers them, which the module keeps after its `#line 1` marker."""
    import from_task
    lines = module.split("\n")
    mark = next((i for i, l in enumerate(lines) if l.startswith("#line 1 ")), -1)
    shift = mark + 1 if mark >= 0 else 0          # module line = the file's line + shift
    a, _b, header = from_task.function_by_name(lines, fn)
    lo, hi = max(a, int(fault) + shift - before), min(int(fault) + shift, len(lines))
    rows = ["%6d  %s" % (k - shift, lines[k - 1]) for k in range(lo, hi + 1)]
    return " ".join(header.split()), ("" if lo == a else "   ...\n") + "\n".join(rows)
