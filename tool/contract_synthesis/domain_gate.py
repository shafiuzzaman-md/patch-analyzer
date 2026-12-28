#!/usr/bin/env python3
"""domain_gate.py -- the domain agent's input plan and the gate it passes before the harness agent starts.

The vulnerability domain is fixed by the vulnerable version: a patch-blind agent chooses
which locations of F's entry state the task's N input bytes stand for (VP_INPUT_PLAN), and the tool checks the
choice before any harness is written on it. The checks run the vulnerable module natively through a harness
emitted from the plan (materialize.emit_harness), each location varied alone over fixed values from the PoC's:
  D1  every location is a byte of F's entry state the input can stand for: a byte of a region, block or output the
      carve holds (not a pointer or code word, whose value is an address that moves between runs, and not read-only
      data), a byte of one of F's integer parameters, or a byte of a recorded call's first return; named once;
  D2  every location changes what F does: M's outcome or how far the checked accesses reach, varied alone or
      together with the others (the whole domain where it has at most two bytes, a sample of a larger one);
  D3  the PoC's own values (the carve's bytes at those locations) fail M natively, so the PoC is in the domain and
      reproduces the report;
  D5  the domain separates: some input fails M and some returns cleanly.
D4 (each constraint supported by the vulnerable version) is the evidence checks' (evidence.py, harness_check) and
D6 (a clean witness an input of the real program reaches) is run_program's; neither is decided here.

    check(target, carve, locs, n, closure_text, work, base=None) -> {"ok", "checks", "message", "poc", ...}
    probe(target, carve, locs, closure_text, work, base=None)    -> per-location sensitivity
    parse(reply) -> [(region, off)] or None
"""
from __future__ import annotations
import json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))

# the values each location takes besides the PoC's and its neighbours (synthesize.PROBE_VALUES)
VALUES = (0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x41, 0x7f, 0x80, 0xc0, 0xfe, 0xff)
MAX_PROBE = 256
# the plan keys that decide how the harness places the object, carried from the analysis's plan (synthesize.probed)
# arg_pairs and count_bounds too, so a length or count the analysis bounded keeps its bound under the agent's plan;
# ret_rules for the callee returns the agent's plan names, cursor_rules for its offsets into the
# target object, counter_rules for a counter that decides the faulting access, extent_rules for
# the target object's length or count, arg_offset_rules for an integer argument that is an offset into a
# carved object
CARRIED = ("layout", "oracle", "sink_local", "reads_through", "local_size", "global_bytes", "arg_pairs",
           "count_bounds", "ret_rules", "cursor_rules", "counter_rules", "extent_rules", "arg_offset_rules")
RULE = "domain agent (gate D1-D3, D5)"
# the inputs the gate runs the locations together on: every one up to this many, else a sample of SAMPLE
WHOLE, SAMPLE = 65536, 4096
# D7: the most deciding bytes a plan may name, so its exploration and its count stay tractable
MAX_BYTES = int(os.environ.get("VP_DOMAIN_MAX_BYTES") or 8)
# the gated plan of a run at another width, beside the target, for the run at the plan's own width and the runner
WIDTH_FILE = "domain_width.json"


def save_width(target, n_from, rec):
    """Record a gated plan whose width differs from the run's N, for synthesis at that width and the runner."""
    with open(target.path(WIDTH_FILE), "w") as fh:
        json.dump({"n": len(rec["locs"]), "from": int(n_from), "rec": rec}, fh, indent=1, default=str)


def load_width(target, n):
    """The gated plan an earlier run recorded for width `n`, or None."""
    try:
        with open(target.path(WIDTH_FILE)) as fh:
            d = json.load(fh)
    except (OSError, ValueError, AttributeError, TypeError):
        return None
    rec = d.get("rec") or {}
    return rec if rec.get("ok") and len(rec.get("locs") or []) == int(n) and int(d.get("n") or 0) == int(n) else None


def held_width(target):
    """The whole width record as stored, with no ok filter, or None (the marked branch must not
    overwrite a gate-admitted plan recorded for another width)."""
    try:
        with open(target.path(WIDTH_FILE)) as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def width_of(target):
    """The width the gate admitted for this target (domain_width.json), or None."""
    try:
        with open(target.path(WIDTH_FILE)) as fh:
            return int(json.load(fh)["n"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def is_arg(l):
    return isinstance(l, tuple) and len(l) == 3 and l[0] == "arg"


def is_ret(l):
    return isinstance(l, tuple) and len(l) == 3 and l[0] == "ret"


def _ret_record(carve, callee):
    """The PoC run's first recorded call of `callee` with a return value, or None."""
    recs = ((carve.d.get("calls") or {}).get("records") or {}).get(callee) or []
    return next((r for r in recs if r.get("ret")), None)


def _ret_record_named(carve, callee):
    """_ret_record, or a ValueError naming the callee: a plan recorded against another capture (the impact carve
    records no calls) can name a return this carve never recorded."""
    rec = _ret_record(carve, callee)
    if rec is None:
        raise ValueError(f"the carve has no recorded call of {callee} with a return value, which the plan names "
                         f"as an input location (D1)")
    return rec


def _ret_is_address(carve, rec):
    """Whether a recorded return is an address rather than a value: the capture resolved it into a block
    of the carved state, or its eight bytes read as a user-space address of the PoC run. D1 already
    refuses a region word on this ground; a return is tested too, or a domain could hold
    recording-run addresses and the harness would fault on the first dereference, before the reported
    access, on every input."""
    if (rec.get("block") or {}).get("size") is not None:
        return True
    raw = bytes.fromhex(rec.get("ret") or "")
    v = int.from_bytes(raw, "little") if len(raw) == 8 else 0
    return (1 << 44) <= v < (1 << 47)


def poc_byte(carve, l):
    """The PoC run's value of location l."""
    if is_arg(l):
        return (int(carve.arg(l[1])["value"]) >> (8 * l[2])) & 0xFF
    if is_ret(l):
        raw = bytes.fromhex(_ret_record_named(carve, l[1])["ret"])
        return raw[l[2]] if l[2] < len(raw) else 0
    return carve.region_bytes(l[0])[l[1]]


def label(l):
    """A location as the agent names it."""
    if is_arg(l):
        return "argument %d byte %d" % (l[1], l[2])
    if is_ret(l):
        return "the return of %s byte %d" % (l[1], l[2])
    return "region %s offset %d" % l


def enabled(env=None):
    """VP_DOMAIN_AGENT=1: the domain agent chooses the input locations, and the gate checks them."""
    return (env if env is not None else os.environ).get("VP_DOMAIN_AGENT") == "1"


def signature_of(target):
    """F's signature as the harness emitter takes it (synthesize.CarveProposer._signature)."""
    d = {}
    sf = getattr(target, "spec_file", "")
    if sf and os.path.exists(sf):
        try:
            with open(sf) as fh:
                d = json.load(fh)
        except ValueError:
            d = {}
    return {"ret": target.ret, "params": [[t, n] for t, n in target.params],
            "tags": (d.get("signature") or {}).get("tags") or [],
            "headers": list(getattr(target, "headers", None) or [])}


def _key(r):
    """A region id as the carve keys it: an int for a carved region, the string id of a replay block or output."""
    if isinstance(r, int):
        return r
    s = str(r).strip()
    return int(s) if s.isdigit() else s


def parse(reply):
    """The plan in the agent's reply: the last ```json block holding {"input_plan": [...]}, each entry
    {"region": R, "off": O}, {"arg": K, "byte": B} or {"ret": callee, "byte": B}, as [(region, off),
    ("arg", K, B), ("ret", callee, B)], or None."""
    got = None
    for block in re.findall(r"```json\s*\n(.*?)```", reply or "", re.S):
        try:
            d = json.loads(block)
        except ValueError:
            continue
        if isinstance(d, dict) and isinstance(d.get("input_plan"), list):
            try:
                got = [("arg", int(x["arg"]), int(x.get("byte") or 0)) if "arg" in x else
                       ("ret", str(x["ret"]), int(x.get("byte") or 0)) if "ret" in x else
                       (_key(x["region"]), int(x["off"])) for x in d["input_plan"]]
            except (KeyError, TypeError, ValueError):
                continue
    return got


def _words(carve, r):
    """The offsets of region r's pointer and code words (8 bytes each)."""
    if isinstance(r, int):
        reg = carve.regions.get(r) or {}
        return {int(x["off"]) + k for x in (reg.get("pointers") or []) + (reg.get("unresolved_pointers") or [])
                + (reg.get("functions") or []) for k in range(8)}
    import materialize
    b = carve.blocks.get(r) or {}
    return materialize.opaque_words(carve.region_bytes(r) or b"", int(b.get("addr") or 0) if b else 0)


def d1(carve, locs, n=None):
    """D1's failures for the locations, and D7's (the width), [] where they stand. The width is the plan's own: as
    many deciding bytes as the decision needs, at most MAX_BYTES; `n`, the run's default, does not bound it."""
    out = []
    if not locs:
        out.append("D1: the plan names no location")
    if len(locs) > MAX_BYTES:
        out.append(f"D7: the plan names {len(locs)} location(s); at most {MAX_BYTES} keep the exploration and the "
                   f"count tractable")
    if len(set(locs)) != len(locs):
        out.append("D1: a location is named twice")
    for l in locs:
        if is_arg(l):
            a = next((x for x in carve.d.get("args") or [] if int(x.get("index", -1)) == l[1]), None)
            if a is None or a.get("kind") != "int":
                out.append(f"D1: argument {l[1]} is not one of F's integer parameters in the carve")
            elif not 0 <= l[2] < 8:
                out.append(f"D1: argument {l[1]} byte {l[2]} is past its 8 bytes")
            continue
        if is_ret(l):
            rec = _ret_record(carve, l[1])
            if rec is None:
                out.append(f"D1: {l[1]} is shim.h's own routine, which runs as code over its operands; its return is no "
                           f"input location (name the bytes it reads)" if str(l[1]).startswith("shim_") else
                           f"D1: {l[1]} has no recorded call with a return value")
            elif not 0 <= l[2] < len(bytes.fromhex(rec["ret"])):
                out.append(f"D1: {l[1]}'s return has {len(bytes.fromhex(rec['ret']))} byte(s), not byte {l[2]}")
            elif _ret_is_address(carve, rec):
                b = (rec.get("block") or {}).get("size")
                out.append(f"D1: {l[1]}'s recorded return is an address, whose value moves between runs"
                           + (f"; it points into a carved block of {b} byte(s), whose bytes a plan may name "
                              f"instead" if b is not None else ""))
            continue
        r, o = l
        known = (isinstance(r, int) and r in carve.regions) or r in carve.blocks or r in carve.outs
        if not known:
            out.append(f"D1: region {r} is not in the carve" + (
                '; an argument of F is named {"arg": K, "byte": B} and a recorded return {"ret": "<callee>", "byte": B}, '
                'not as a region' if str(r) in ("arg", "args", "ret", "param") else ""))
            continue
        raw = carve.region_bytes(r) or b""
        if not 0 <= o < len(raw):
            out.append(f"D1: region {r} offset {o} is past the {len(raw)} carved byte(s)")
        elif o in _words(carve, r):
            out.append(f"D1: region {r} offset {o} is in a pointer or code word, whose value is an address that "
                       f"moves between runs")
        elif isinstance(r, int) and (carve.regions[r] or {}).get("read_only"):
            out.append(f"D1: region {r} is read-only data, whose bytes the program never changes")
    return out


CARRIED_FILE = "carve_carried.json"


def carry(carve, plan):
    """Record `plan`'s CARRIED keys on `carve` for plan_for calls that pass no base; returns them."""
    carve.carried = {k: plan[k] for k in CARRIED if k in (plan or {})}
    return carve.carried


def carried(carve):
    """The CARRIED keys synthesis recorded for `carve`: its own (carry), else CARRIED_FILE's beside it (another
    process: the agent's tools); {} where neither is."""
    own = getattr(carve, "carried", None)
    if own is not None:
        return dict(own)
    try:
        with open(os.path.join(carve.root, CARRIED_FILE)) as fh:
            rec = json.load(fh)
    except (OSError, ValueError, AttributeError, TypeError):
        return {}
    return {k: v for k, v in rec.items() if k in CARRIED} if isinstance(rec, dict) else {}


def plan_for(carve, locs, n, base=None):
    """The plan whose input bytes stand for `locs`, the PoC's values the carve's bytes there (synthesize.probed_plan).
    With no `base`, the carried keys are the ones synthesis recorded for the carve (carried)."""
    import materialize
    b = {k: v for k, v in (carried(carve) if base is None else base).items() if k in CARRIED}
    b.setdefault("layout", "OWN")
    parts, rets, seqs = [], {}, {}
    for l in locs:
        if is_arg(l):
            parts.append({"kind": "arg", "index": l[1], "byte": l[2]})
        elif is_ret(l):
            parts.append({"kind": "ret", "callee": l[1], "byte": l[2]})
            rec = _ret_record_named(carve, l[1])
            rets[l[1]] = 8 * len(bytes.fromhex(rec["ret"]))
            seqs[l[1]] = int(rec["seq"])
        else:
            parts.append({"kind": "region", "region": l[0], "off": l[1]})
    rb = [x for x in b.get("ret_rules") or [] if x.get("callee") in rets]
    if rb:
        b["ret_bounds"] = rb
    named = {(int(l[0]), int(l[1])) for l in locs if not is_arg(l) and not is_ret(l)}
    have = list(b.get("count_bounds") or [])
    cb = [x for x in (b.get("cursor_rules") or []) + (b.get("counter_rules") or []) + (b.get("extent_rules") or [])
          if any((int(x["region"]), int(x["off"]) + i) in named for i in range(int(x["width"])))
          and not any(int(y["region"]) == int(x["region"]) and int(y["off"]) == int(x["off"]) for y in have)]
    if cb:
        b["count_bounds"] = have + cb
    first = next((l for l in locs if not is_arg(l) and not is_ret(l)), None)
    # one part per location, each placement guarded by its position: N covers them or the guards past it are dead
    return dict(b, n=max(int(n), len(locs)), assume=None, rz=materialize._vp_rz(), callee_returns=rets,
                callee_return_seq=seqs,
                parts=parts, poc=[poc_byte(carve, l) for l in locs],
                leaves=[], determined_leaves=[], unresolved_leaves=[],
                decide_region=first[0] if first else None, decide_off=first[1] if first else 0, decide_len=0,
                probed=True, domain_rule=RULE,
                reason="the domain agent's input plan, checked by the gate (D1-D3, D5): %d input byte(s) at %s"
                       % (len(locs), ", ".join(label(l) for l in locs)))


def probe(target, carve, locs, closure_text, work, base=None):
    """{"poc": record of the PoC's values, "locs": {(r, o): {"violate", "clean", "fault", "reach"}}}: each location
    varied alone over VALUES (and the PoC's value +-1, ^1), the rest at the PoC's, run natively through the harness
    emitted from the plan. Raises on a build or replay failure."""
    import materialize, contract as C
    from engine import write_text
    os.makedirs(work, exist_ok=True)
    plan = plan_for(carve, locs, len(locs), base)
    text = materialize.emit_harness(carve, plan, closure_text, signature_of(target), blob_dir=os.path.abspath(work))
    materialize.write_region_blobs(carve, os.path.abspath(work))
    hpath = os.path.join(work, "harness_domain.c")
    write_text(hpath, text)
    binary, _ = C._build_replay_sink(target, hpath, len(locs), os.path.join(work, "replay"))
    poc = bytes(plan["poc"])
    lines, keys = [poc.hex()], [None]
    for i, l in enumerate(locs):
        b = poc[i]
        for v in sorted((set(VALUES) | {b ^ 1, (b + 1) & 0xFF, (b - 1) & 0xFF}) - {b}):
            lines.append((poc[:i] + bytes([v]) + poc[i + 1:]).hex())
            keys.append((l, v))
    singles = len(lines)
    n = len(locs)
    if 256 ** n <= WHOLE:
        together = [i.to_bytes(n, "big") for i in range(256 ** n)]
    else:
        import random
        rnd = random.Random(int.from_bytes(poc, "big") ^ n)      # the same sample for the same plan
        together = [bytes(rnd.randrange(256) for _ in range(n)) for _ in range(SAMPLE)]
    lines += [x.hex() for x in together]
    recs = list(C._replay_lines(binary, lines, os.path.join(work, "run"), full=True))
    p0 = recs[0] if recs else None
    reach0 = (int(p0.in_obj), int(p0.off_obj)) if p0 is not None else None
    out = {l: {"violate": [], "clean": [], "fault": [], "reach": 0} for l in locs}
    # the locations together: how many inputs fail M or return cleanly, and, over the whole domain, the locations
    # whose value alone flips M's outcome between two inputs that agree everywhere else
    tog = {"inputs": len(together), "whole": 256 ** n <= WHOLE, "violate": 0, "clean": 0, "fault": 0,
           "clean_example": None}
    outcome = {}
    for x, rec in zip(together, recs[singles:]):
        if rec is None or rec.excluded:
            continue
        o = "violate" if rec.declared else "fault" if rec.faulted else "clean"
        tog[o] += 1
        if o == "clean" and tog["clean_example"] is None:
            tog["clean_example"] = x.hex()
        outcome[x] = o
    flips = set()
    if tog["whole"]:
        for x, o in outcome.items():
            for j in range(n):
                if j in flips:
                    continue
                for v in range(256):
                    y = x[:j] + bytes([v]) + x[j + 1:]
                    if outcome.get(y, o) != o:
                        flips.add(j)
                        break
    tog["flips"] = [locs[j] for j in sorted(flips)]
    for k, rec in zip(keys[1:], recs[1:singles]):
        if rec is None or rec.excluded:
            continue
        l, v = k
        if rec.declared:
            out[l]["violate"].append(v)
        elif rec.faulted:
            out[l]["fault"].append(v)
        else:
            out[l]["clean"].append(v)
        if reach0 is not None and (int(rec.in_obj), int(rec.off_obj)) != reach0:
            out[l]["reach"] += 1
    return {"poc": None if p0 is None else {"declared": int(p0.declared), "faulted": int(p0.faulted),
                                            "excluded": int(p0.excluded), "in_obj": int(p0.in_obj),
                                            "off_obj": int(p0.off_obj)},
            "poc_bytes": poc.hex(), "locs": out, "together": tog, "harness": hpath}


def check(target, carve, locs, n, closure_text, work, base=None):
    """The gate over a plan (its width its own; `n` the run's default): {"ok", "checks": {D1, D2, D3, D5: {"ok",
    "detail"}}, "message", "probe"}. D2 to D5 run only where D1 and D7 pass."""
    checks = {}
    f1 = d1(carve, locs, n)
    checks["D1"] = {"ok": not f1, "detail": "; ".join(f1) or "every location is a carved byte the input can stand for"}
    if f1:
        return _result(checks, None)
    try:
        pr = probe(target, carve, locs, closure_text, work, base)
    except Exception as e:
        checks["D3"] = {"ok": False, "detail": f"D3: the plan's harness did not run natively: {str(e)[:400]}"}
        return _result(checks, None)
    p0 = pr["poc"]
    d3 = bool(p0 and p0["declared"] and not p0["excluded"])
    checks["D3"] = {"ok": d3, "detail": (f"the PoC's values {pr['poc_bytes']} fail M natively" if d3 else
                    f"D3: the PoC's values {pr['poc_bytes']} at these locations do not fail M natively "
                    + ("(no record)" if not p0 else "(it faulted off the checked object)" if p0["faulted"]
                       else "(it returned cleanly)") + "; the domain must hold the PoC and reproduce the report")}
    dead, sens = [], []
    tog = pr.get("together") or {}
    for l, s in pr["locs"].items():
        m_sens = bool(s["clean"]) and d3 or bool(s["violate"]) and not d3 or l in (tog.get("flips") or [])
        if m_sens:
            sens.append(l)
        if not m_sens and not s["reach"]:
            dead.append(l)
    checks["D2"] = {"ok": not dead and bool(sens),
                    "detail": ("D2: " + (f"{len(dead)} location(s) change nothing F does, first {label(dead[0])} "
                                         f"(varied alone or with the others, M's outcome and the checked accesses' "
                                         f"reach stay the PoC's)" if dead else
                                         "no location changes M's outcome")
                               if dead or not sens else
                               f"{len(sens)} of {len(locs)} location(s) change M's outcome, the rest how far the "
                               f"checked accesses reach")}
    clean_any = any(s["clean"] for s in pr["locs"].values()) or bool(tog.get("clean"))
    checks["D5"] = {"ok": d3 and clean_any,
                    "detail": ("some input fails M (the PoC's) and some returns cleanly" if d3 and clean_any else
                               "D5: no input returns cleanly, varied alone or together (%s): the domain does not "
                               "separate the inputs on which M fails from those on which it holds"
                               % ("every input of the domain" if tog.get("whole") else
                                  "%d sampled inputs" % (tog.get("inputs") or 0)) if d3 else
                               "D5: the PoC does not fail M here (D3)")}
    return _result(checks, pr)


def _result(checks, pr):
    ok = all(c["ok"] for c in checks.values()) and set(checks) >= {"D1", "D2", "D3", "D5"}
    fails = [c["detail"] for c in checks.values() if not c["ok"]]
    return {"ok": ok, "checks": checks, "probe": pr,
            "message": "the gate passes: " + "; ".join(c["detail"] for c in checks.values()) if ok
            else "; ".join(fails)}


def render(res, locs):
    """The gate's result as the agent reads it, with each location's probe."""
    o = [("PASS" if res["ok"] else "FAIL") + ": " + res["message"]]
    pr = res.get("probe") or {}
    tog = pr.get("together") or {}
    if tog:
        o.append(f"  together ({'every input of the domain' if tog.get('whole') else str(tog.get('inputs')) + ' sampled inputs'}"
                 f"): M fails on {tog['violate']}, returns cleanly on {tog['clean']}, faults off the object on "
                 f"{tog['fault']}" + (f" (clean e.g. {tog['clean_example']})" if tog.get("clean_example") else "")
                 + (f"; the value alone flips M at {', '.join(label(l) for l in tog['flips'])}" if tog.get("flips") else ""))
    for l in locs:
        s = (pr.get("locs") or {}).get(l)
        if s is None:
            continue
        o.append(f"  {label(l)}: M fails on {len(s['violate'])}, returns cleanly on {len(s['clean'])}, "
                 f"faults off the object on {len(s['fault'])} of the values tried alone; the checked accesses' reach "
                 f"changes on {s['reach']}" + (f" (clean e.g. 0x{s['clean'][0]:02x})" if s["clean"] else ""))
    return "\n".join(o)


def strip_patches(facts_md):
    """facts.md without its patches section: the domain agent is patch-blind."""
    return re.sub(r"\n## The patches\b.*?(?=\n## The objects|\Z)", "\n", facts_md or "", flags=re.S)


def prompt(target, n, facts_md, analysis, history):
    """The domain agent's prompt: patch-blind facts, the analysis's own choice with the gate's reading of it (a fact,
    not a rule), and the gate's reading of the agent's earlier plans."""
    rep = getattr(target, "report", None) or {}
    fr = rep.get("frame") or [None, None, None, None]
    o = [f"You choose the input domain of a vulnerability contract for {target.function}. Patch verification will "
         f"later compare patches on this domain, but you see no patch: the domain is fixed by the vulnerable "
         f"program, its PoC run and its crash report alone.",
         "",
         f"M, the checker: the access at {fr[2]}:{fr[3]} ({rep.get('kind')}, {rep.get('access')}) must stay inside "
         f"the object it reaches. The harness starts {target.function} from its entry state on the PoC run (the "
         f"carve), and each input byte stands for one byte of that state: a byte of a carved "
         f"region, of a block a replayed call handed back, of one of {target.function}'s integer parameters, or of a "
         f"recorded call's first return. Every other byte keeps the PoC run's value.",
         "",
         f"Choose the locations whose values decide whether the access at the reported line stays inside its "
         f"object: the bytes its index, length or pointer offset is computed from (data dependence), and the bytes of "
         f"the guards that decide whether the line is reached and with what (control dependence: the slice's "
         f"guards). Prefer the low bytes of a count or length that sizes the access. A byte F never reads, a "
         f"pointer word, or a byte that changes nothing is not a domain. Name as many bytes as the decision needs, "
         f"at most {MAX_BYTES}: a guard over an 8-byte bitmask needs the bitmask's bytes that decide it, and a 4-byte "
         f"count its 4 bytes where its high bytes matter (the run's default is {n}, not a bound). The verdict will "
         f"hold under your choice, "
         f"and the choice is stated with it, so choose what a reader would accept as the inputs of this "
         f"vulnerability.",
         "",
         "The gate checks the plan, and the tool runs it again on the plan you answer with:",
         "  D1 each location is a carved byte (not a pointer or code word, not read-only), named once;",
         f"  D7 at most {MAX_BYTES} locations;",
         "  D2 each location changes M's outcome or how far the checked accesses reach, varied alone or with the "
         "others (the gate runs every input of a domain of up to two bytes, and a sample of a larger one);",
         "  D3 the PoC's own values at the locations fail M natively (the PoC is in the domain);",
         "  D5 some input fails M and some returns cleanly.",
         "Tools: slice, read_source, callers, recorded_calls, callee_effects, run_program (the real program on an "
         "input you write), sensitivity (which bytes of a region decide M, varied alone), and check_domain (the "
         "gate itself on a plan). Use sensitivity to find candidates and check_domain before you answer.",
         ""]
    if analysis:
        o += ["The analysis's own choice (a fact, not a rule; its rule scans the bytes the faulting access reads "
              "and does not follow guards):", analysis, ""]
    for h in history:
        o += [f"Your plan in round {h['round']}: " + ", ".join(label(l) for l in h["locs"] or []),
              h["gate"], ""]
    o += ["Reply with your reasoning, then one ```json block, exactly:",
          '{"input_plan": [{"region": R, "off": O, "why": "<what it is, and the line or guard that reads it>"}, ...]}',
          f"with one entry per deciding byte (at most {MAX_BYTES}), region as the carve names it (a number, or the id "
          f"of a replayed block).",
          f'An entry for byte B (0 the lowest) of {target.function}\'s integer parameter K is {{"arg": K, "byte": B}}, '
          f'for example {{"arg": 1, "byte": 0, "why": "..."}}, and one for byte B of a call\'s first recorded return is '
          f'{{"ret": "<callee>", "byte": B}}. "region" is never "arg": a region\'s role in the facts (target, arg, path) '
          f"is not its name.",
          "", "# The facts (patch-blind)", strip_patches(facts_md)]
    return "\n".join(o)
