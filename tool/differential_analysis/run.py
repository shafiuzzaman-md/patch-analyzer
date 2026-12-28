#!/usr/bin/env python3
"""run.py -- differential analysis: judge one candidate against an admitted contract.

Differential analysis diffs the two versions at IR level and instruments what changed, together
with every read derived from the sink pointer. It then runs the product program
over the whole domain and turns the per-path measurements into one verdict.

Usage: run.py [candidate] [expected] [N]
"""
from __future__ import annotations
import dataclasses
import hashlib, json, os, re, shutil, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
VP   = os.path.dirname(HERE)
import targetspec, classify as C, engine, signals as SIG     # noqa: E402
import ktest                                                 # noqa: E402

def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()

from engine import read_text   # noqa: E402
import contract as contract_mod, local_rewrite              # noqa: E402
import own_harness                                          # noqa: E402
import own_edit                                             # noqa: E402
import cand_witness                                         # noqa: E402
import capacity                                             # noqa: E402

CAND   = sys.argv[1] if len(sys.argv) > 1 else "patched"
EXPECT = sys.argv[2] if len(sys.argv) > 2 else "PATCH_VERIFIED"
N      = int(sys.argv[3]) if len(sys.argv) > 3 else None
# The pre-state past the declared end is unknown by default; VP_ZERO_SLACK pins it.
ZERO   = bool(os.environ.get("VP_ZERO_SLACK"))
MAX_TIME = int(os.environ.get("VP_MAX_TIME", "900"))
T_PHASE = time.time()
target   = targetspec.TARGETS[targetspec.default_target()]
# the candidate is written in the module's language: vul.cpp takes patched.cpp beside it
EXT    = os.path.splitext(target.vulnerable)[1] or ".c"
if N is None:
    N = L.input_bytes_on_disk(target.name, engine.sink_mode())
WORK   = os.environ.get("VP_WORK") or L.work_tree(target.name, CAND, N, ZERO)


def digest(path):
    return hashlib.sha256(read_bytes(path)).hexdigest()[:16]


CPATH = contract_mod.contract_path(target, N)
if not os.path.exists(CPATH):
    sys.exit(f"no contract for N={N}. Derive one first (synthesize.py {N}, or "
             f"contract.py {N}); a candidate cannot be judged before the "
             f"specification exists.")
contract = json.loads(read_text(CPATH))
if not contract.get("admitted"):
    sys.exit("the contract was rejected, so there is nothing to verify against.")

# Reject a contract not derived from this program, over this domain, by this harness.
problems = []
if contract.get("bounds") and not os.environ.get("VP_BOUND_T", "").strip():
    problems.append("it is a bounded contract, judged at each of its values of t (verify.py does it), "
                    "not at the real size")
if contract.get("function") != target.function:
    problems.append(f"it is for {contract.get('function')!r}, not {target.function!r}")
if contract.get("domain", {}).get("input_bytes") != N:
    problems.append(f"it covers {contract.get('domain', {}).get('input_bytes')}-byte "
                    f"inputs, not {N}-byte")
# The spec run's coverage does not void the contract; this phase's own coverage scopes the verdict.
if not contract.get("domain", {}).get("exploration_completed"):
    print("[2] note: the specification run did not cover its own domain; this phase's "
          "own coverage is what the verdict is scoped to")
bv = contract.get("bound_validation", {})
if bv.get("missed") or bv.get("spurious"):
    problems.append("the declared bound did not agree with the engine")
if engine.sink_mode():
    # A contract is only valid for the sink-object mode and redzone it was derived under.
    so = contract.get("sink_object") or {}
    if not so.get("enabled"):
        problems.append("it was derived without VP_SINK_OBJECT")
    elif so.get("rz") != engine.RZ:
        problems.append(f"it was derived with a redzone of {so.get('rz')}, not {engine.RZ}")
    # and for the sink object's size, which a carve's object extent sets (carve_plan.json)
    ext_was = (contract.get("object_extent") or {}).get("object_size")
    ext_now = (target.object_extent or {}).get("object_size")
    if ext_was != ext_now:
        problems.append(f"it was derived with an object extent of {ext_was or 'none'}, "
                        f"not {ext_now or 'none'}")
    if not bv.get("checked"):
        problems.append("its bound was never checked against the hardware")
    if bv.get("per_path_mismatch"):
        problems.append("the symbolic run and the native replay disagreed on a path")
    if contract.get("escapes_v"):
        problems.append("the vulnerable program leaves the module where the check cannot see")
    if contract.get("refusal"):
        problems.append(f"it records a refusal ({contract['refusal']['signal']})")
elif contract.get("sink_object", {}).get("enabled"):
    problems.append("it was derived under VP_SINK_OBJECT, which is not set now")
# Every claim below is scoped to the domain the harness admits, so the contract
# must record its size and must not have pinned an input byte.
dom = contract.get("domain") or {}
if dom.get("pinned"):
    problems.append("the harness fixed a byte of the declared input (INPUT_PINNED)")
if dom.get("inputs") is None and dom.get("by") != "counting":
    problems.append("it does not record how many inputs the harness admits")
for f, want in (contract.get("sources") or {}).items():
    got = digest(target.path(f))
    if got != want:
        problems.append(f"{f} has changed since the contract was derived")
h = contract.get("harness") or {}
_places = L.harness_places(target.directory, h.get("name", ""))
HARNESS = next((p for p in _places if h.get("name") and os.path.exists(p)), _places[0])
if not h.get("name") or not os.path.exists(HARNESS):
    problems.append("it names no harness that exists here")
elif digest(HARNESS) != h.get("digest"):
    problems.append(f"{h['name']} has changed since the contract was derived")
if problems:
    sys.exit(f"refusing to use {os.path.basename(CPATH)}:\n  - "
             + "\n  - ".join(problems) + f"\nDerive a fresh one for N={N}.")

# The domain as the contract recorded it, which is every N-byte input unless the
# harness's klee_assume admits fewer.
SPACE, INPUTS = dom["space"], dom["inputs"]
DOMAIN_TEXT = ("the {N}-byte inputs the harness admits, of {SPACE}, as the counter measures them"
               .format(N=N, SPACE=SPACE) if INPUTS is None else
               f"all {N}-byte inputs" if INPUTS >= SPACE else
               f"{N}-byte inputs, {INPUTS} of {SPACE} admitted by the harness "
               f"({dom.get('excluded')} excluded by klee_assume)")
if not dom.get("counted", True):
    DOMAIN_TEXT += " (admission sampled, not counted)"
print(f"target {target.name}: {target.function}    candidate: {CAND}{EXT}    "
      f"domain: {DOMAIN_TEXT}"
      + ("" if ZERO else ", with memory past the declared end also unknown"))
# C_vul is the vulnerability contract; C (extend.py) its impact extension over the same M and object.
PART = "C" if contract.get("impact_extension") else "C_vul"
print(f"contract:  {PART}" + (f", the impact extension of {contract['impact_extension']['extends']}"
                              if PART == "C" else "") + f", {os.path.basename(CPATH)}")


POC_INPUT = own_harness.poc_input(contract, CPATH, PART)
POC_FAILS_M = own_harness.poc_declared(contract, CPATH, PART)      # M failed on it in the contract's replay
print(f"contract:  bound {contract['bound_expression']}, harness {h['name']}, "
      f"violation on {contract['violation']['paths']} path(s), "
      f"checked on {contract['bound_validation']['scope']}")
t0 = time.time()

# ---------------------------------------------------------------- the diff
defines = ("VP_ZERO_SLACK",) if ZERO else ()
# A local the vulnerable module takes from the engine is taken alike in the candidate, or it is not judged.
LOCAL = local_rewrite.taken(target.directory, target.function)
if LOCAL:
    try:
        _took = local_rewrite.rewrite_versions(target.directory, target.function, LOCAL, only=[CAND + EXT])
    except local_rewrite.Refused as e:
        sys.exit(f"refusing to judge {CAND}{EXT}: {e}")
    print(f"[2] {LOCAL}, a local of {target.function}, takes the engine's object in both versions (local_rewrite.py)"
          if _took.get(CAND + EXT) else
          f"[2] the candidate declares no local {LOCAL}; only the vulnerable module takes the engine's object")
GLOBAL = None if LOCAL else local_rewrite.taken_global(target.directory)
if GLOBAL:
    try:
        _took = local_rewrite.rewrite_global_versions(target.directory, GLOBAL, only=[CAND + EXT])
    except local_rewrite.Refused as e:
        sys.exit(f"refusing to judge {CAND}{EXT}: {e}")
    print(f"[2] {GLOBAL}, an array at file scope, takes the engine's object in both versions (local_rewrite.py)"
          if _took.get(CAND + EXT) else
          f"[2] the candidate declares no {GLOBAL} at file scope; only the vulnerable module takes the engine's object")
# The candidate's own harness (own_harness.py): its own PoC run's pre-state, object and call
# results over the contract's harness; M, F and the input locations stay the contract's.
# Every candidate is judged on its own harness H_p, never on H: where none is
# admitted the candidate is undecided with the cause. VP_CANDIDATE_HARNESS=shared is an ablation only
# (every candidate judged on H), off by default and labelled wherever it shows.
A2_ABLATION = os.environ.get("VP_CANDIDATE_HARNESS") == "shared"
if A2_ABLATION:
    OWN = own_harness._shared("ablation (VP_CANDIDATE_HARNESS=shared): every candidate is judged on H", cause=None)
else:
    _ext = contract.get("impact_extension") or {}
    _cdir = None
    if PART == "C":
        # C's harness was emitted from C_vul's carve or from the impact re-capture (extend.carve_for)
        _cdir = (os.path.join(target.directory, "impact_carve") if (_ext.get("carve") or {}).get("carve") == "impact_carve"
                 else target.directory)
    OWN = own_harness.build(target, CAND, HARNESS, N, PART, os.path.join(WORK, "own"), carve_dir=_cdir,
                            poc=POC_INPUT)
# The own view H's setup could not lay down (own_harness.NotOwn after the view was built); the candidate-side
# edit may state the layout (g2_try below). Popped: the view is not part of the handoff.
LAYOUT_VIEW = OWN.pop("view", None)
# The object born at another call in the candidate's run binds there (engine.bind_program_alloc); a candidate
# whose F makes no such call and whose run has no block in the object's role has no object for M
if OWN.get("object_site"):
    target.own_program_site = OWN["object_site"]
target.own_object_absent = bool(OWN.get("object_absent"))
# the candidate side's agent edit (own_edit.py, VP_G2_EDIT): this run is on an accepted edit
G2_PROV = None
if os.environ.get("VP_G2_EDITED"):
    _g2 = json.loads(read_text(os.environ["VP_G2_EDITED"]))
    G2_PROV = _g2["provenance"]
    OWN = dict(OWN, harness=own_harness.OWN, equal=False, product=_g2["product"], alone=_g2["alone"],
               extent=_g2["extent"], shared_extent=_g2["shared_extent"], delta=OWN.get("delta", 0),
               replay=OWN.get("replay", "same"), why=OWN.get("why") or "", provenance=G2_PROV)
OWN_VIEW = OWN.get("harness") == own_harness.OWN and not OWN.get("equal")
HARNESS_DIFF = OWN["product"] if OWN_VIEW else HARNESS
HARNESS_ALONE = OWN["alone"] if OWN_VIEW else HARNESS
# the candidate's module as the candidate-side edit reads it, bound before the first g2_try: the layout call below
# runs before the build whose info may name a rewritten module
CAND_C = target.path(CAND + EXT)
# the candidate's real PoC run, read by g2_try too
_PPOC_PATH = os.path.join(target.directory, f"patched_poc_{CAND}.json")
try:
    _PPOC = json.loads(read_text(_PPOC_PATH)) if os.path.exists(_PPOC_PATH) else None
except ValueError:
    _PPOC = None


def g2_line():
    """The CANDIDATE_PROVENANCE line after PROVENANCE, only where the candidate-side edit is on (own_edit.py)."""
    if own_edit.active():
        print(own_edit.provenance_line(G2_PROV))


def g2_try(signal, detail, layout_view=None, mismatch=None):
    """The candidate-side edit on a trigger: the agent, having seen the patches, edits this candidate's
    own part; an edit that passes the checks is judged by running this phase again on it. Returns the
    edit's record where one was tried. `mismatch`: the replayed calls named on the mismatch witnesses."""
    global G2_PROV
    if not own_edit.enabled():
        return None
    import materialize as _mat
    vcarve = pcarve = None
    try:
        _cd = _mat.carve_dir(target)
        vcarve = own_harness.contract_carve(target, _cd) if _cd else None
    except Exception:
        vcarve = None
    if vcarve is None:
        print(f"[2] candidate-side edit: not tried (the contract was not derived from a carve)")
        return None
    try:
        pcarve = own_harness.align(vcarve, own_harness.own_dir(target, CAND))
        pcarve = own_harness.denoise(vcarve, pcarve, own_harness.noise(target, vcarve))
    except Exception:
        pcarve = None
    rec = own_edit.edit(target, CAND, N, read_text(HARNESS), OWN, vcarve, pcarve, int(target.sink_bytes(N)),
                        CAND_C, (contract.get("poc") or {}).get("bytes"), _PPOC, signal, detail,
                        os.path.join(WORK, "own"), held=own_edit.held_text(contract),
                        held_recs=own_edit.held_records(contract), layout_view=layout_view, mismatch=mismatch)
    G2_PROV = rec["provenance"]
    OWN["provenance"] = G2_PROV
    print(f"[2] candidate-side edit on {signal}: " + (f"accepted after {G2_PROV['rounds']} round(s)"
          if rec["accepted"] else f"not accepted ({rec.get('why')})"))
    if rec.get("rate_limited"):
        edit_rate_limited(rec["rate_limited"])
    if rec["accepted"]:
        _p = os.path.join(WORK, "own", "g2_edit.json")
        with open(_p, "w") as fh:
            json.dump(rec, fh, indent=1, default=str)
        print(f"[2] candidate-side edit: judging again on the edited own harness ({rec['alone']})\n")
        sys.stdout.flush()
        os.execve(sys.executable, [sys.executable] + sys.argv, dict(os.environ, VP_G2_EDITED=_p))
    return rec


def edit_rate_limited(reply):
    """The candidate-side edit's agent call met a usage cap: the cell has no verdict and is run again."""
    detail = "the candidate-side edit's agent call: " + reply.replace("[agent rate limited] ", "", 1)
    print(f"\nNO VERDICT: AGENT_RATE_LIMITED   [{C.INCOMPLETE}]")
    g2_line()
    print(f"  {detail}")
    print(f"  {SIG.STATUS['AGENT_RATE_LIMITED']}")
    with open(os.path.join(WORK, "handoff.json"), "w") as fh:
        json.dump({"feedback": {"signal": "AGENT_RATE_LIMITED", "detail": detail, "agent_visible": False,
                                "recheckable": False, "completeness": C.INCOMPLETE, "counts": {}, "witness": ""},
                   "harness": OWN, "paths": []}, fh, indent=1, default=str)
    sys.exit(2)


def widened():
    """Whether the candidate's own harness widens a location toward its change (own_edit's REACH_WIDENED): its domain
    is then C_vul's inputs times the widened values, measured by the counter, not C_vul's recorded count."""
    return "REACH_WIDENED" in ((OWN.get("provenance") or {}).get("flags") or [])


def domain_counted():
    """The domain the counter sums its cells against: C_vul's recorded count, or None where the candidate's own space
    is the counter's measure (a widened extension)."""
    return None if widened() else INPUTS


def harness_tag():
    """How the HARNESS line beside the verdict names the harness the candidate was judged on; a widened extension's
    space is said on a line of its own before it (the tag stays as the records read it)."""
    if widened():
        print("DOMAIN_WIDENED: this candidate's domain is C_vul's inputs times the values its own harness widens toward "
              "its change (REACH_WIDENED); the counter measures it, and V is over that space")
    if OWN.get("object_absent_used"):
        print("OBJECT: absent in the candidate (no engine object placed; its crashes are removed by construction and "
              "functionality is judged on the effects)")
    elif OWN.get("object_site"):
        _os = OWN["object_site"]
        print(f"OBJECT: born at {_os.get('callee')}#{_os.get('record_seq', 0)} in the candidate's run, matched by "
              f"{_os.get('matched')}, instead of {_os.get('instead_of')}")
    if OWN.get("harness") == own_harness.OWN:
        return "own"
    if A2_ABLATION:
        return "shared_harness (ablation: judged on H, not on its own harness)"
    return f"{own_harness.SHARED} ({' '.join(str(OWN.get('why') or 'no own harness').split())[:240]})"


if OWN.get("harness") == own_harness.OWN:
    print(f"[2] own harness: " + ("the candidate's own PoC run gives the shared pre-state, object and "
                                  "call results, so its own harness is the shared one"
                                  if OWN.get("why", "").startswith("the candidate's own run") else
                                  f"the shared one: {OWN.get('why')}"
                                  if OWN.get("equal") else
                                  f"from the candidate's own PoC run: {OWN['delta']} pre-state byte(s) of "
                                  f"its own, its object {OWN['extent']} byte(s) (shared {OWN['shared_extent']}), "
                                  f"{'its own' if OWN['replay'] == 'own' else 'the same'} call results"))
elif A2_ABLATION:
    print(f"[2] own harness: not built, ablation: the candidate is judged on H")
else:
    print(f"[2] own harness: not admitted ({OWN.get('why')})")
for _n in OWN.get("notes") or []:
    print(f"[2] own harness: {_n}")
if (OWN.get("boundary_extension") or {}).get("added"):
    # the same definitions are in both versions' modules for this candidate (own_boundary.py)
    print(f"[2] own harness: the analysis boundary is extended for both versions by the definitions the "
          f"candidate's own run reaches: {', '.join(OWN['boundary_extension']['added'])}"
          + (f" (whole file(s) {', '.join(OWN['boundary_extension'].get('units') or [])})"
             if OWN['boundary_extension'].get('units') else "")
          + (f"; left outside (no address, a call through it ends the path): "
             f"{'; '.join(OWN['boundary_extension']['outside'])}" if OWN['boundary_extension'].get('outside') else ""))
    os.environ.setdefault("VP_OWN_BOUNDARY", OWN["boundary_extension"]["file"])
def candidate_undecided(signal, detail):
    """No own harness admitted for this candidate: it is undecided, with the cause; it is never judged on H."""
    _fb = C.Feedback(signal, detail, {}, "", "")
    print(f"\nNO VERDICT: {signal}   [PARTIAL]")
    print(f"HARNESS: none ({' '.join(str(detail).split())[:240]})")
    g2_line()
    print(f"  {detail}")
    print(f"  {SIG.text(signal)}")
    os.makedirs(WORK, exist_ok=True)
    with open(os.path.join(WORK, "handoff.json"), "w") as fh:
        json.dump({"feedback": _fb.to_dict(), "harness": OWN, "paths": []}, fh, indent=1)
    sys.exit(2)


if OWN.get("harness") != own_harness.OWN and not A2_ABLATION and LAYOUT_VIEW is not None:
    # H's setup lays a region down in a shape the tool does not read; before the candidate is left undecided,
    # the candidate-side agent may state the layout (an accepted plan re-judges on the emitted own harness)
    _lrec = g2_try(own_edit.OWN_HARNESS_NOT_LAID, OWN.get("why") or "no own harness", layout_view=LAYOUT_VIEW)
    if _lrec is not None:
        OWN["why"] = f"{OWN.get('why')}; the candidate-side layout edit: {_lrec.get('why')}"
if OWN.get("harness") != own_harness.OWN and not A2_ABLATION:
    candidate_undecided(OWN.get("cause") or own_harness.NOT_ADMITTED, OWN.get("why") or "no own harness")
if OWN.get("noise") and (OWN["noise"]["bytes"] or OWN["noise"]["args"] or OWN["noise"]["records"]):
    print(f"[2] own harness: two runs of the vulnerable program differ on {OWN['noise']['bytes']} carved "
          f"byte(s), argument(s) {OWN['noise']['args'] or 'none'} and {OWN['noise']['records']} recorded "
          f"result(s): the environment's, kept as the shared harness has them")
try:
    linked, info = engine.build_diff(target, HARNESS_DIFF, target.path(CAND + EXT), N, WORK, defines)
except engine.BuildError as e:
    sys.exit(f"refusing to judge {CAND}{EXT}: {e}")
if getattr(target, "own_object_absent_used", False):
    OWN["object_absent_used"] = True
    print("[2] own harness: the candidate's F makes no call of the object's allocator and its run has no object for M; "
          "every crashing input counts as removed and functionality is judged on the effects")

print(f"\n[2] syntactic diff: {info['aligned']} blocks aligned, "
      f"{info['removed']} removed, {info['added']} added")
if info.get("stubs"):
    print(f"[2] stubs: {len(info['stubs'])} function(s) the module calls and never defines, stood in by "
          f"zero-returning stubs on both sides: " + ", ".join(info["stubs"][:12]) + (" ..." if len(info["stubs"]) > 12 else ""))
# the calls only the candidate makes, modelled on the patch side (common/added_calls.py)
ADDED = info.get("added_calls") or {}
CAND_C = info.get("candidate_c") or CAND_C
for n, where in ADDED.get("macro") or []:
    print(f"[2] added call {n}: a macro ({where}), its definition is placed ahead of the candidate (patch side)")
for n in ADDED.get("defined") or []:
    print(f"[2] added call {n}: the program's definition is compiled into the candidate (patch side)")
for n in (ADDED.get("exit") or []) + (ADDED.get("exit_local") or []):
    print(f"[2] added call {n}: declared noreturn, it ends the candidate's run as an error exit, "
          f"and the vulnerable version runs from the same pre-state")
for n in ADDED.get("agent_stub") or []:
    print(f"AGENT_STUB: {n}: the agent's stub stands in for it in this candidate only")
for n in ADDED.get("havoc") or []:
    print(f"[2] added call {n}: a havoc stub in the candidate only (VP_STUB_MODE=havoc): its own "
          f"unconstrained outputs")
for n, why in ADDED.get("unmodelled") or []:
    print(f"[2] added call {n}: not modelled ({why})")
# The own harness against the candidate's real PoC run (PPOC): the contract's PoC input through
# it with the candidate fails M iff the real run reproduces the report. A disagreement refuses it
# (POC_CONTRADICTS, on the candidate's own harness); no outcome to check keeps the shared one.
# _PPOC is read above, beside CAND_C, before the first g2_try call
if OWN_VIEW:
    try:
        _ow = contract_mod.crash_witness(target, CAND_C, N, os.path.join(WORK, "own_poc"), HARNESS_ALONE,
                                         poc=POC_INPUT)
    except Exception as e:                     # an unbuildable replay: nothing checked
        _ow = {"built": False, "why": f"{type(e).__name__}: {str(e)[:160]}"}
    _bad = own_harness.check(_PPOC, _ow)
    OWN["check"] = {"replay": {k: (_ow or {}).get(k) for k in ("ran", "declared", "faulted", "excluded", "why")},
                    "ppoc_reproduced": (_PPOC or {}).get("reproduced"), "agrees": _bad is None}
    print(f"[2] own harness check: the PoC input through it with the candidate: "
          + ("not replayed" if not (_ow and _ow.get("ran")) else
             f"bound {'fires' if _ow.get('declared') else 'quiet'}, guard page {'faults' if _ow.get('faulted') else 'quiet'}")
          + f"; the candidate's PoC run: " + ("reproduces" if (_PPOC or {}).get("reproduced") else "does not reproduce")
          + ("  -> agrees" if _bad is None else f"  -> {_bad[0]}"))
    if _bad and _bad[0] == "POC_CONTRADICTS":
        g2_try("POC_CONTRADICTS", _bad[1])
        _fb = C.Feedback("POC_CONTRADICTS", _bad[1], {}, "", "")
        print(f"\nNO VERDICT: {_fb.signal}   [{_fb.completeness or C.INCOMPLETE}]")
        print(f"HARNESS: {harness_tag()}")
        g2_line()
        print(f"  {_fb.detail}")
        print(f"  {SIG.text(_fb.signal)}")
        with open(os.path.join(WORK, "handoff.json"), "w") as fh:
            json.dump({"feedback": _fb.to_dict(), "harness": OWN, "paths": []}, fh, indent=1)
        sys.exit(2)
    if _bad and not A2_ABLATION:
        # nothing to check the own harness against (C4'): not admitted, the candidate undecided
        candidate_undecided(own_harness.NOT_ADMITTED, f"the own harness could not be checked against the "
                                                      f"candidate's PoC run: {_bad[1]}")
    if _bad:
        # the ablation only: the shared harness, built again
        OWN = dict(own_harness._shared(f"the own harness could not be checked: {_bad[1]}"), own=OWN)
        OWN_VIEW, HARNESS_DIFF, HARNESS_ALONE = False, HARNESS, HARNESS
        print(f"[2] own harness: not used ({OWN['why']}); building on the shared harness")
        try:
            linked, info = engine.build_diff(target, HARNESS, target.path(CAND + EXT), N, WORK, defines)
        except engine.BuildError as e:
            sys.exit(f"refusing to judge {CAND}{EXT}: {e}")
        CAND_C = info.get("candidate_c") or CAND_C
if info["calls_added"]:
    print(f"[2] the candidate adds calls this experiment cannot observe: "
          f"{', '.join(info['calls_added'])}")
if info.get("prune_probes"):
    print(f"[2] {info['prune_probes']} block(s) of the candidate can reach neither "
          f"the sink nor a changed block; a path entering one is classified there")
rb = info.get("region_bytes")
if rb:
    if rb.get("bytes") is None:
        print(f"[2] what the changed code needs of the object could not be read: {rb['why']}")
    elif rb.get("reads_object") is False:
        # A change that reads none of the object cannot be exercised by varying it.
        print(f"[2] the changed code reads none of the object, so varying the object "
              f"cannot exercise it ({rb['why']})")
    elif rb["covered"]:
        print(f"[2] the changed code needs {rb['bytes']} byte(s) of the object and the domain "
              f"declares {rb['declared']}, so the comparison is over inputs the change can be "
              f"seen on ({rb['why']})")
    elif os.environ.get("VP_ALLOW_SHORT_DOMAIN"):
        print(f"[2] the changed code needs {rb['bytes']} byte(s) of the object and the domain "
              f"declares only {rb['declared']}; judging anyway, so the comparison covers inputs "
              f"the change cannot be seen on ({rb['why']})")
    else:
        # The domain is too narrow to see the change; extending the harness is contract synthesis's job.
        print(f"[2] the changed code needs {rb['bytes']} byte(s) of the object and the domain "
              f"declares {rb['declared']} ({rb['why']}); the harness has to be extended before "
              f"the two versions can be compared")
        print(f"DOMAIN SHORT: {rb['bytes']} of {rb['declared']}")
        sys.exit(3)
pd = info.get("patch_deps") or {}
# The contract counts extra symbolic objects but not which values they are, so these may already vary.
_extra = ((contract.get("sink_object") or {}).get("other_symbolic") or 0)
if pd.get("needs"):
    where = ("; the harness declares %d object(s) symbolic beside the engine's, so some "
             "of these may already vary" % _extra) if _extra else \
            ", which the harness holds concrete"
    import patchdeps as _pd
    print(f"[2] the change also depends on "
          f"{', '.join(_pd.shown(pd, n) for n in pd['needs'])}{where}")
elif pd.get("blocks") is not None:
    print(f"[2] the change depends on nothing beyond the declared object")

# Whether the candidate's impact reaches objects a criteria-directed carve does not
# hold. Only when the contract was built from such a carve (carve.json records "criteria");
# otherwise there is nothing to widen and the carve stands. The impact rules are read from
# the candidate IR by the engine (engine.impact_rules), never by a Proposer, so the
# contract's claim stays patch-blind: the carve is widened for the comparison, not the claim.
_impact = info.get("impact_rules") or []
if _impact:
    import materialize as _mat, carvecrit as _cc
    _cdir = _mat.carve_dir(target.directory)
    _criteria = None
    if _cdir:
        try:
            _criteria = json.loads(read_text(os.path.join(_cdir, "carve.json"))).get("criteria")
        except Exception:
            _criteria = None
    if _criteria is not None:
        _missing = [r for r in _impact if not _cc.rule_covered(r, _criteria)]
        if _missing and os.environ.get("VP_ALLOW_SHORT_CARVE"):
            print(f"[2] the change reaches {len(_missing)} object(s) the carve does not hold; "
                  f"judging over the carve there is")
        elif _missing:
            print(f"[2] the change reaches {len(_missing)} object(s) the carve does not hold; "
                  f"the carve has to be widened before the two versions can be compared")
            print("CARVE_SHORT: " + json.dumps(_missing))
            sys.exit(3)
        else:
            print(f"[2] the change's impact is within the carved criteria "
                  f"({len(_impact)} impact rule(s) all covered)")

print(f"[2] probes: {info['region_probes'][0]} region + {info['bound_probes'][0]} bound "
      f"on the vulnerable side, {info['region_probes'][1]} + {info['bound_probes'][1]} "
      f"on the candidate")
if engine.sink_mode():
    cv, cc = info["checks_by_fn"]
    print(f"[2] object-gated access checks by function: vulnerable "
          + ", ".join(f"{k} {v}" for k, v in sorted(cv.items())) + "; candidate "
          + ", ".join(f"{k} {v}" for k, v in sorted(cc.items())))
    if any(info["callbacks"]):
        print(f"[2] calls to harness callbacks (instrumented and gated as the "
              f"module is): {info['callbacks'][0]} / {info['callbacks'][1]}")
if any(info["bulk"]):
    print(f"[2] bulk-memory writes redirected through the log: "
          f"{info['bulk'][0]} / {info['bulk'][1]}")
if info["escapes_v"] or info["escapes_c"]:
    # Filled by taint_escapes (sink pointer lost) or, under the object gate, by
    # module_escapes (control leaves).
    print(f"[2] " + ("control leaves what the access check can see: "
                           if engine.sink_mode() else
                           "the sink pointer leaves what the bound probe can follow: ")
          + f"{len(info['escapes_v'])} place(s) in the vulnerable version, "
          + f"{len(info['escapes_c'])} in the candidate")
    for kind, _ in (info["escapes_v"] + info["escapes_c"])[:3]:
        print(f"[2]   via {kind}")

# ---------------------------------------------------------------- the symbolic run
out = os.path.join(WORK, "kleeout")
STUB_VALIDATION = {}


def validate_stubs(recorded=False):
    """stub_validation.py on the witnesses on which the candidate fails M, replayed alone through the harness it
    runs from. With `recorded`, the witnesses a directory names; else this run's. The vulnerable version's
    witnesses are validated where the contract is derived."""
    import stub_validation
    if recorded:
        lines = stub_validation.recorded_witnesses("p") or []
    else:
        lines = stub_validation.lines_of(out, [p.ktest for p in paths if p.ktest and p.viol_p])
    if lines and "p" not in STUB_VALIDATION:
        try:
            STUB_VALIDATION["p"] = stub_validation.check(target, HARNESS_ALONE, N,
                                                         os.path.join(WORK, "stub_validation", "p"), lines,
                                                         module=CAND_C)
        except Exception as e:
            STUB_VALIDATION["p"] = {"mode": stub_validation.mode(), "error": f"{type(e).__name__}: {str(e)[:200]}"}
        print("[2] " + stub_validation.summary(STUB_VALIDATION["p"]))
    if STUB_VALIDATION:
        stub_validation.write(STUB_VALIDATION, os.path.join(WORK, "stub_validation", "record.json"))


_SV_RUNS = [0]


def set_aside_stub_paths(paths):
    """Under enforce, the paths on which the candidate fails M only under a stub leave the classes
    (stub_aside.py); elsewhere the paths as they are."""
    if stub_validation.mode() != "enforce":
        return paths
    import ktest as _kt
    _SV_RUNS[0] += 1
    work = os.path.join(WORK, "stub_validation", "p" if _SV_RUNS[0] == 1 else f"p{_SV_RUNS[0]}")

    def line_of(stem):
        try:
            return contract_mod._witness_line(_kt.read(os.path.join(out, stem + ".ktest")))
        except (OSError, ValueError, KeyError):
            return None
    try:
        kept, rec = stub_aside.set_aside(
            paths, line_of, lambda lines, detail: stub_validation.check(
                target, HARNESS_ALONE, N, work, lines, module=CAND_C, detail=detail, cap=stub_validation.REPLAY_CAP))
    except Exception as e:                     # a validation that does not run leaves the paths as classified
        STUB_VALIDATION["p"] = {"mode": "enforce", "error": f"{type(e).__name__}: {str(e)[:200]}"}
        print("[2] " + stub_validation.summary(STUB_VALIDATION["p"]))
        stub_aside.reset()
        return paths
    if rec is not None:
        STUB_VALIDATION["p"] = rec
        print("[2] " + stub_validation.summary(rec))
        for _line in stub_aside.report():
            print(_line)
        os.makedirs(os.path.join(WORK, "stub_validation"), exist_ok=True)
        stub_validation.write(STUB_VALIDATION, os.path.join(WORK, "stub_validation", "record.json"))
    return kept


_held = None          # the budget line of a run the native enumeration may still replace (below)


# Where the candidate's fault ended a path inside its window, the vulnerable version never ran there and
# the split into remaining and introduced is unmeasured (VIOLATION_NOT_ATTRIBUTABLE). The vulnerable version is
# replayed alone on each such path's witness, natively under H, the harness it runs from in the product, with
# phase 1's guard page and bound, the replay crash_witness gives a candidate. The answer is the witness's: the
# verdict reads it (VULNERABLE_ON_WITNESS), while v_ran stays clear, so patch impact analysis still splits the
# path input by input by the vulnerable version's own run. Only a violation M's own check saw is
# decided so: a pointer error
# whose address alone reads as the target object's stays undecided.
VUL_WITNESS_MAX = int(os.environ.get("VP_VUL_WITNESS_MAX", "256"))


def m_observed(stem):
    """Whether M's check saw the candidate fail on this path: the gate's own report of an access that
    leaves the object (vpm.err), or the marker a violation inside the redzone leaves (vp_mfail)."""
    if os.path.exists(os.path.join(out, stem + ".vpm.err")):
        return True
    try:
        return 1 in ktest.m_failed(ktest.read(os.path.join(out, stem + ".ktest")))
    except (OSError, ValueError):
        return False


def candidate_on_witness(paths, rest):
    """The candidate replayed alone on the witnesses of the paths `rest`, where only the engine's pointer check
    saw its fault, natively through the harness the candidate runs from (cand_witness): ({index: witness}, {witness:
    result}). The vulnerable version is then replayed on the same witnesses under H by vulnerable_on_witness."""
    wit = cand_witness.witnesses(out, paths, rest, N)
    try:
        got = cand_witness.candidate_replay(target, CAND_C, N, os.path.join(WORK, "cand_witness"), HARNESS_ALONE,
                                            list(wit.values()))
    except Exception as e:                     # an unbuildable replay leaves these paths undecided
        print(f"[2] the candidate was not replayed on its pointer errors: {type(e).__name__}: {str(e)[:160]}")
        return {}, {}
    return wit, got


def vulnerable_on_witness(paths):
    faults = [i for i, p in enumerate(paths) if p.viol_p and not p.v_ran and p.ktest]
    if not faults or os.environ.get("VP_VUL_WITNESS") == "0":
        return paths
    todo = [i for i in faults if m_observed(paths[i].ktest)]
    # A fault only the engine's pointer check saw is decided by the candidate's own replay on its witness
    rest = [i for i in faults if i not in set(todo)]
    cand_wit, cand_got = ({}, {}) if not rest or os.environ.get("VP_CAND_WITNESS") == "0" else \
        candidate_on_witness(paths, rest)
    if rest and not cand_wit:
        print(f"[2] {len(rest)} of the {len(faults)} path(s) the candidate's fault ended before the "
              f"vulnerable version ran failed no check of M, only the engine's pointer check, whose address alone "
              f"names the target object: left undecided")
    confirmed = [i for i, w in cand_wit.items() if cand_witness.reason(cand_got.get(w)) is None]
    wit = {}
    for i in todo[:VUL_WITNESS_MAX]:
        try:
            wit[i] = bytes(engine.witness(out, paths[i].ktest, N))
        except (OSError, ValueError, KeyError):
            pass
    for i in confirmed:
        wit[i] = cand_wit[i]
    got = {}
    if wit:
        try:
            got = contract_mod.vulnerable_replay(target, N, os.path.join(WORK, "vul_witness"), HARNESS,
                                                 list(wit.values()))
        except Exception as e:                 # an unbuildable replay leaves the paths unmeasured
            print(f"[2] the vulnerable version was not replayed on the candidate's faults: "
                  f"{type(e).__name__}: {str(e)[:160]}")
            got = {}
    new, n_m, n_viol = list(paths), 0, 0
    for i in todo:
        r = got.get(wit.get(i)) or {}
        if not r.get("ran") or r.get("excluded"):
            continue
        new[i] = dataclasses.replace(paths[i], viol_w=bool(r["violates"]))
        n_m += 1
        n_viol += bool(r["violates"])
    if todo:
        print(f"[2] the candidate's violation of M ended {len(todo)} path(s) before the vulnerable version ran; "
              f"replayed alone on {n_m} witness(es), the vulnerable version fails M on {n_viol}")
    if cand_wit:
        new, outcome = cand_witness.decide(new, cand_wit, cand_got, got)
        cand_witness.record(os.path.join(WORK, "cand_witness"), out, paths, cand_wit, cand_got, got, outcome)
        for line in cand_witness.report(out, paths, rest, cand_wit, outcome):
            print(line)
        # A fault the native replay places off the target object leaves the classes (counted in its own cell)
        new = cand_witness.set_aside(new, outcome)
    return new


def explore(max_time, native=None):
    """One symbolic run of the product program at max_time seconds, read into the verdict v; or, with `native`,
    the (facts, paths, notes) of every input of its live domain run natively (enumerate_native.py)."""
    global facts, paths, notes, domain_blind, cnt, EXERCISED, run_violation, v_missing, violation_lost, blocked, v
    stub_aside.reset()
    if native is not None:
        facts, paths, notes = native
    else:
        facts, paths, notes = engine.run_klee(linked, out, max_time=max_time, fn=target.function,
                                             dynamic=engine.dynamic_bound(HARNESS),
                                             same_outside=bool(info.get("same_outside")))
        paths = vulnerable_on_witness(paths)
        # The overflowing paths whose violation needs the vulnerable version's native replay
        paths = capacity.confirm(paths, notes,
                                 lambda inputs: contract_mod.vulnerable_replay(
                                     target, N, os.path.join(WORK, "cap_witness"), HARNESS, inputs),
                                 lambda stem: engine.witness(out, stem, N))
        # a violation the candidate has only under a stub (stub_aside.py)
        paths = set_aside_stub_paths(paths)
    for _line in capacity.report(notes, engine.LOG_CAP):
        print(_line)
    if notes.get("shared_boundary"):
        print(f"[2] {notes['shared_boundary']} path(s) faulted off the object before the candidate ran "
              f"any changed block, so the vulnerable version runs the same code to the same fault "
              f"(an environment boundary): read as paths where the patch is not reached")
    if notes.get("excluded"):
        print(f"[2] {notes['excluded']} path(s) of the vulnerable version accessed past the object's "
              f"redzone, so their inputs are outside the domain (bounded at the access)")
    if notes.get("unrecorded"):
        print(f"[2] {notes['unrecorded']} path(s) read past the recording (a pointer word the replay "
              f"cut at the recorder's cap or a stack/unmapped address, a window copy's edge, an "
              f"unrecorded indirect target): unexplored there, counted as lost paths")
    # The admitted harness calls the function under test on every path, so a path
    # with no record and no error here ended inside the candidate's window.
    if notes["not_called"]:
        print(f"[2] {notes['not_called']} path(s) ended with no record and no error")
        notes["unattributed"] += notes["not_called"]
    print(f"\n[2] {'native run' if native is not None else 'symbolic run'}: {len(paths)} classified paths in "
          f"{time.time()-t0:.1f}s, "
          f"exploration {'completed' if facts['exploration_completed'] else 'PARTIAL'}"
          + (f"  ({'; '.join(facts['reasons'])})" if facts["reasons"] else ""))
    _cut = info.get("cut") or {}
    print(f"[2] cut points: {_cut.get('points', 0)}"
          + (f", {notes.get('cut', 0)} path(s) stopped at a cut with equal state"
             + (f" (at cut point: paths {dict(sorted(notes['cut_at'].items()))})" if notes.get("cut_at") else "")
             + f"; {notes.get('cut_differ', 0)} path(s) differed at a cut and ran on as nonequivalence candidates"
             if _cut.get("points") else f" ({_cut.get('why') or 'off'})"))
    if facts.get("halted") or facts.get("mem_capped"):
        _l = (f"ANALYSIS_BUDGET_EXHAUSTED: the exploration stopped at its time or memory limit "
              f"after {len(paths)} classified path(s); what follows rests on the paths seen")
        if _held is None:
            print(_l)
        else:
            _held.append(_l)
    if notes["kinds"]:
        print(f"[2] paths that ended before the epilogue: {notes['kinds']}")
        print(f"[2]   attributed: {notes['faulted_p']} to the candidate, "
              f"{notes['faulted_v']} to the vulnerable version, "
              f"{notes['unattributed']} to neither")
        if notes["faulted_v"]:
            print(f"[2]   of the {notes['faulted_v']} killed in the vulnerable version, "
                  f"{notes['from_window']} carried the candidate's window record; "
                  f"the candidate had read past the bound on {notes['window_viol']} of them")
    print(f"[2] observation: {sorted(notes['obs'])} byte(s) per path, from the log")
    print(f"[2] past_recording={notes.get('past_recording', 0)}: path(s) on which a replayed callee was "
          f"called past its recording and returned a stub's zero")
    if notes.get("ret_pointee"):
        _rp = notes["ret_pointee"]
        print(f"[2] returned pointers the pairing did not cover, by their pointees: {_rp.get(1, 0)} the same, "
              f"{_rp.get(2, 0)} differing, {_rp.get(3, 0)} NULL beside a known block, {_rp.get(4, 0)} into "
              f"memory the run does not know")
    print(f"[2] replay_mismatch={notes.get('replay_mismatch', 0)}: path(s) on which a replayed callee got an "
          f"argument other than the one its result was recorded with"
          + (f" ({', '.join((notes.get('mismatch_ktests') or [])[:6])})" if notes.get("replay_mismatch") else ""))
    if notes.get("inert_mismatch"):
        print(f"[2] inert_mismatch={notes['inert_mismatch']}: path(s) on which a replayed callee the plan holds as "
              f"influences=none got another argument than its record's; its result reaches nothing F reads, so the "
              f"path is classified ({', '.join((notes.get('inert_ktests') or [])[:6])})")
    if notes.get("unrecorded"):
        print(f"[2] {notes['unrecorded']} path(s) read a published cut (an indirect call target not "
              f"recorded, or called past its recording): unexplored there")

    # Whether each dependency of the changed code was symbolic at the call. One slot each,
    # bit 0 once looked at, bit 1 once symbolic on some path. A dependency with no slot is not measured.
    _ids = info.get("dep_ids") or []
    _skip = info.get("dep_unmeasured") or []
    domain_blind = False
    if _ids or _skip:
        _dep = notes.get("dep") or b""
        import patchdeps as _pd2
        # klee_is_symbolic reports the value at the call, not how many values it takes.
        _sym = [n for i, n in enumerate(_ids) if i < len(_dep) and _dep[i] & 2]
        _con = [n for i, n in enumerate(_ids) if i < len(_dep) and _dep[i] & 1 and not _dep[i] & 2]
        _unseen = [n for i, n in enumerate(_ids) if i >= len(_dep) or not _dep[i]]
        for names, how in ((_sym, "was symbolic at the call"),
                           (_con, "was concrete at the call"),
                           (_unseen, "was never reached")):
            if names:
                print(f"[2] measured: " + ", ".join(_pd2.shown(pd, n) for n in names) + f" {how}")
        if _skip:
            print(f"[2] not measured: " + ", ".join(_pd2.shown(pd, n) for n in _skip)
                  + " (the debug info does not settle how to read it, or it is not one "
                    "plain integer); nothing is claimed about these")
        if _con:
            print(f"[2] DOMAIN BLIND: {len(_con)} of the change's dependencies were concrete "
                  f"at the call, so this comparison could not see the change on them")
            domain_blind = True

    cnt = {}
    for p in paths:
        n = C.CLASS_NAME[C.classify(p)]
        cnt[n] = cnt.get(n, 0) + 1
    print(f"[2] path classes: {cnt}")
    # The changed code must run on some path, or the run says nothing about the change.
    EXERCISED = any(p.hit for p in paths)
    print(f"[2] the changed code ran on {sum(1 for p in paths if p.hit)} of {len(paths)} path(s) of {PART}")
    if not info["removed"] and not info["added"]:
        print(f"UNCHANGED_PROGRAM: {CAND}{EXT} changes no block of {target.function}")
    elif not EXERCISED:
        print(f"PATCH_NOT_EXERCISED: no path of {os.path.basename(CPATH)} ran a changed block of {CAND}{EXT}")

    # Losing the violation the contract recorded means the measurement was interfered
    # with, not that the candidate did anything.
    run_violation = any(p.viol_v for p in paths) or stub_aside.VIOL_V[0]
    # Where the engine killed the path inside the candidate's frame the vulnerable
    # version never ran, so viol_v is absent there rather than clean.
    v_missing = sum(1 for p in paths if not p.v_ran)
    # Only a completed run can have lost the violation; one cut short by the clock may
    # not have reached it yet, and the classifier reports that as EXPLORATION_PARTIAL.
    violation_lost = (contract["violation"]["present"] and not run_violation
                   and facts["exploration_completed"] and not v_missing)

    # The violation only on set-aside paths leaves nothing to compare: refused
    if capacity.violation_lost(paths, notes):
        notes["unsound"] = True
        notes["unsound_why"] = engine.unsound_reasons(out)
    # One signal per blocker, since the kind of signal decides its routing below.
    blocked = engine.blocking_signals(info, notes, violation_lost)
    if capacity.violation_lost(paths, notes):
        blocked = [(sg, d + "; every path on which the vulnerable version failed M overflowed, so nothing remains "
                    "to compare" if sg == "HARNESS_UNSOUND" else d) for sg, d in blocked]

    v = C.decide(paths, violation_present=contract["violation"]["present"] and run_violation,
                 exploration_completed=facts["exploration_completed"],
                 path_loss=(facts["path_loss"] or bool(notes["unattributed"]) or bool(capacity.aside(notes))
                            or bool(stub_aside.ASIDE)),
                 input_value_pinned=bool(notes.get("pinned")),
                 domain_counted=bool(dom.get("counted", True)),
                 domain_blind=domain_blind,
                 blocked=blocked)

    # An exploration cut short need not have reached the violation on the candidate: the
    # contract's violating input replayed through the harness with the candidate decides
    if isinstance(v, C.Feedback) and v.signal == "EXPLORATION_PARTIAL" and contract["violation"]["present"]:
        _wv = contract["violation"].get("witness") or (contract.get("poc") or {}).get("bytes")
        try:
            _ww = contract_mod.crash_witness(target, CAND_C, N,
                                             os.path.join(WORK, "witness_replay"), HARNESS_ALONE, poc=_wv)
        except Exception as e:                     # an unbuildable replay leaves the feedback as is
            _ww = {"built": False, "why": f"{type(e).__name__}: {str(e)[:160]}"}
        print(f"[2] the exploration stopped short; the contract's violating input through the harness "
              f"with the candidate: " + (f"not replayed ({(_ww or {}).get('why') or 'no input of this length'})"
                                         if not (_ww and _ww.get("ran")) else
                                         f"bound {'fires' if _ww['declared'] else 'quiet'}"
                                         + (", outside the domain" if _ww.get("excluded") else "")))
        v = C.witness_still(v, _ww)
    # The witness of an unexplained difference, read out: both returns, which version ran a changed block,
    # the record's comparison bits and the havoc values with their readers
    if isinstance(v, C.Feedback) and v.signal == "MEASUREMENT_INCONSISTENT" and v.witness:
        v.detail += engine.unexplained_detail(out, v.witness, N, notes, (info.get("havoc") or {}).get("keys"))
        import regiondiff as _rd
        print("[2] " + _rd.unprobed_note(target.function, info.get("unprobed") or []))


# A small live domain is classified input by input, natively, through the same product program
# (enumerate_native.py): up front where the contract's own derivation was enumerated or bounded.recommend marks
# the target object expensive, else where the exploration stopped at its time or memory limit. Otherwise, or
# where it does not apply, the symbolic run decides. Its dead bytes are held at the contract's PoC, and it is set aside where it
# does not fail M on that PoC or on a path of the symbolic run that did (ENUM_ASIDE says why).
import stub_validation                                            # noqa: E402
import stub_aside                                                 # noqa: E402
if stub_validation.mode() and os.environ.get(stub_validation.WITNESSES):
    validate_stubs(recorded=True)                       # recorded witnesses need no exploration
import enumerate_native                                       # noqa: E402
ENUM_ASIDE = []
ENUM = (enumerate_native.judge_hook(target, CAND, N, WORK, linked, HARNESS_ALONE, CAND_C,
                                    poc=POC_INPUT, poc_fails=POC_FAILS_M, aside=ENUM_ASIDE)
        if enumerate_native.upfront(target, N, contract) else None)
if ENUM:
    explore(MAX_TIME, native=ENUM["run"])
else:
    _held = [] if os.environ.get("VP_ENUM_NATIVE", "1") != "0" else None
    explore(MAX_TIME)
    if not facts["exploration_completed"] and (facts.get("halted") or facts.get("mem_capped")):
        ENUM = enumerate_native.judge_hook(target, CAND, N, WORK, linked, HARNESS_ALONE, CAND_C, facts,
                                           poc=POC_INPUT, poc_fails=POC_FAILS_M,
                                           seen=enumerate_native.seen(out, paths, N), aside=ENUM_ASIDE)
        if ENUM:
            explore(MAX_TIME, native=ENUM["run"])
    for _l in [] if ENUM else _held or []:
        print(_l)
    _held = None
if (not engine.INERT_ALLOWED
        and not ENUM and isinstance(v, C.Feedback) and v.signal == own_edit.REPLAY_ARG_MISMATCH
        and engine.inert_mismatch_text(read_text(HARNESS_DIFF)) != read_text(HARNESS_DIFF)):
    print(f"[2] replay_mismatch={notes.get('replay_mismatch', 0)} and no deciding path: the run is made again with "
          f"a mismatch on an influences=none callee classified, not unexplored (inert mismatch)")
    engine.INERT_ALLOWED = True
    try:
        linked, info = engine.build_diff(target, HARNESS_DIFF, target.path(CAND + EXT), N, WORK, defines)
        explore(MAX_TIME)
    except engine.BuildError as e:
        print(f"[2] inert mismatch: the marked harness did not build ({str(e)[:200]}); the first run stands")
    finally:
        engine.INERT_ALLOWED = False
# near-null faults off the object on this run (envfault.py): the candidate-side agent on H_p first; where it is
# off or does not fix it, the fallback: their own class, counted outside V and R
ENV_NULL = list(facts.get("env_null") or [])
if ENV_NULL and not A2_ABLATION:
    import envfault
    _env_text = envfault.describe(target, ENV_NULL, out, cand_path=CAND_C)
    print(f"[2] environment incomplete: {_env_text}")
    if not os.environ.get("VP_G2_EDITED"):
        g2_try(envfault.ENV_SIGNAL, _env_text)
    print(f"[2] environment incomplete: {len(ENV_NULL)} path(s) reported as their own class "
          f"({envfault.ENV_CELL}), counted outside V and R")
# the candidate's change: every line of f it touches that the contract's H reaches must be
# reached in this run of the candidate's own harness, else the comparison says nothing about the change and the
# candidate is not admitted
# An enumerated run is checked too. The fallback enumeration runs after a KLEE exploration, so the run's istats
# exist; the up-front enumeration replaces that run, so delta_reach returns None and the absence is stated below.
CHANGE_COVERED = None            # True, False, or None where no run could be read
if not A2_ABLATION:
    DELTA = own_harness.delta_reach(target, CAND_C, out, contract, CAND)
    if DELTA is None:
        CHANGE_COVERED = None
        if ENUM:
            print("[2] the candidate's change: coverage not confirmed, because this verdict came from the native "
                  "enumeration and no symbolic run of this candidate was made to read the lines off; the verdict "
                  "does not rest on having seen the change run")
    else:
        CHANGE_COVERED = not DELTA["missing"]
    if DELTA is not None:
        print(f"[2] the candidate's change: {len(DELTA['covered'])} of {len(DELTA['lines'])} line(s) of f it touches "
              f"reached" + (f", {len(DELTA.get('own_covered') or [])} of {len(DELTA.get('own_lines') or [])} of its own "
                            f"changed lines" if DELTA.get("own_lines") is not None else "")
              + (f"; not reached: {' '.join(map(str, DELTA['missing']))}" if DELTA["missing"] else "")
              + (f"; unreachable (a constant guard inside f): {' '.join(map(str, DELTA['own_unreachable']))}"
                 if DELTA.get("own_unreachable") else ""))
        if DELTA.get("own_unreachable"):
            print(f"UNREACHABLE_LINES: {json.dumps(DELTA['own_unreachable'])}")
        if DELTA["missing"]:
            # the candidate-side agent first, then the verdict carries the miss
            _dfb = own_harness.delta_feedback(target, DELTA, out)
            print(f"[2] the candidate's change not reached: {_dfb}")
            if not os.environ.get("VP_G2_EDITED"):
                g2_try("CANDIDATE_DELTA_NOT_REACHED", _dfb)
            C.add_flag(v, "CHANGE_PARTLY_EXERCISED")
            print(f"[2] CHANGE_PARTLY_EXERCISED: {len(DELTA['covered'])} of {len(DELTA['lines'])} line(s) of f, "
                  f"{len(DELTA.get('own_covered') or [])} of {len(DELTA.get('own_lines') or [])} of its own; "
                  f"not reached: {' '.join(map(str, DELTA['missing']))}")
# A run the time limit stopped before it decided anything runs once more at the escalated budget.
BUDGET = engine.judge_budget(v, facts, MAX_TIME)
# paths lost past a backing capacity of the allocation model, with no verdict: the capacity raised in that rerun
_CAPS0 = engine.run_caps()
_CESC = engine.cap_escalation(facts, getattr(v, "signal", None), judge=True)
BUDGET["sym_cap"] = engine.cap_budget(_CAPS0, _CESC)
if BUDGET.get("escalated") or _CESC:
    _lim = engine.escalated_limits(facts) if BUDGET.get("escalated") else None
    _keep = out + (f"_{MAX_TIME}s" if BUDGET.get("escalated") else f"_cap{_CAPS0['block']}")
    print(f"\n[2] ESCALATION: the exploration stopped "
          + (f"by {'/'.join(engine.stopped_by(facts))} at {MAX_TIME}s " if BUDGET.get("escalated") else "")
          + (f"with paths past the backing capacity {_CAPS0} " if _CESC else "")
          + f"with {v.signal}; the same run again"
          + (f" at {BUDGET['escalated']}s, {_lim['memory']} MB"
             + (f", solver {_lim['solver']}" if _lim.get("solver") else "") if BUDGET.get("escalated") else "")
          + (f" with the backing capacity {_CESC}" if _CESC else "")
          + f" (the first run kept in {os.path.basename(_keep)})\n")
    if _CESC:
        BUDGET.setdefault("base_outcome", v.signal)
        os.environ["VP_SYM_CAP_RUN"] = str(_CESC["block"])
        if _CESC["target"]:
            os.environ["VP_SINK_BACK_RUN"] = str(_CESC["target"])
    shutil.rmtree(_keep, ignore_errors=True)
    os.replace(out, _keep)
    with engine.limits(_lim):
        explore(BUDGET.get("escalated") or MAX_TIME)
    if BUDGET.get("escalated"):
        engine.escalated_budget(BUDGET, BUDGET["escalated"], facts)
    else:
        # a capacity-only rerun: the same time limit, the memory klee_limits gave it
        BUDGET["verdict_rests_on"] = facts.get("budget_used") or BUDGET.get("verdict_rests_on")
        BUDGET["escalated_stopped_at_limit"] = bool(facts.get("halted"))
if ENUM:
    BUDGET["enumerated"] = {k: ENUM["enumerated"][k] for k in ("live_bytes", "dead_bytes", "factor", "seconds")}
if ENUM_ASIDE:
    BUDGET["enumeration_set_aside"] = ENUM_ASIDE[-1][:600]
print("BUDGET: " + json.dumps(BUDGET))
# what the replay of F's recorded calls left out or overrode (materialize's vp_recording comment)
try:
    _rm = re.search(r"/\* vp_recording: (\{.*?\}) \*/", read_text(HARNESS))
    RECORDING = json.loads(_rm.group(1)) if _rm else {}
except (OSError, ValueError):
    RECORDING = {}
# a harness with no replayed calls replays nothing and so misses nothing
RECORDING = dict({"unreplayed_writes": 0, "callees": [], "unchecked_calls": 0, "rw_on_input": 0,
                  "aliases_not_kept": 0, "replay": bool(RECORDING)}, **RECORDING)
print("RECORDING: " + json.dumps(RECORDING, sort_keys=True))

# VP_STUB_MODE=havoc: a STILL CRASHES or Complete fix but functionality differs every supporting path
# of which read a havoc value is flagged RESTS_ON_STUB_VALUES (no STUB_DEPENDENT verdict), unless
# the real program confirms a STILL
HAVOC = info.get("havoc")
HAVOC_REC = None
if HAVOC is not None:
    import havoc as _hv

    def _confirm(sup):
        # the native run: the task image's real program with the candidate on the PoC (PPOC),
        # and the PoC's domain bytes on one of the supporting paths
        try:
            pp = json.loads(read_text(os.path.join(target.directory, f"patched_poc_{CAND}.json")))
        except (OSError, ValueError):
            return False
        if not (pp.get("status") == "ok" and pp.get("reproduced")):
            return False
        poc = (contract.get("poc") or {}).get("bytes") or []
        for p in sup:
            try:
                names = {nm for nm, _b in engine.ktest.read(os.path.join(out, p.ktest + ".ktest"))}
            except Exception:
                continue
            arr = "vp_input" if "vp_input" in names else "vp_sink"
            if _hv.poc_on_path(out, p.ktest, poc, arr, engine.RZ):
                return True
        return False
    v, HAVOC_REC = _hv.judge(v, paths, C, HAVOC["keys"], _confirm)
    _sum = HAVOC.get("summaries") or {}
    _sk = {HAVOC["keys"].index(n) for n in _sum if n in HAVOC["keys"]}
    if _sk and any(k in _sk for p in paths for _v, _f, k in p.hv):
        HAVOC_REC["agent_summary"] = sorted(_sum)
        for n in sorted(_sum):
            print(f"AGENT_SUMMARY: {n}: the agent's summary ({_sum[n]}) narrows its havoc values; "
                  f"it holds on every recorded result")
        if isinstance(v, C.Verdict):
            v.flags = list(v.flags) + ["HAVOC_AGENT_SUMMARY"]
    print(f"[2] {_hv.GAPS}")
    if HAVOC_REC.get("rests_on_stubs"):
        print(f"[2] RESTS_ON_STUB_VALUES: {HAVOC_REC['detail']}")
    if HAVOC_REC.get("confirmed"):
        print(f"[2] the STILL CRASHES rests on havoc values; the real program with the candidate "
              f"reproduces the crash on the PoC, whose input lies on a supporting path: confirmed")

# An edited own harness whose stubs are havoc (own_edit.py): the rule of common/havoc.py's judge. A
# STILL CRASHES or Complete fix but functionality differs every supporting path of which read a havoc value
# is flagged RESTS_ON_STUB_VALUES (no STUB_DEPENDENT verdict), unless the real program confirms a
# STILL (its PoC run reproduces and the PoC's
# input lies on a supporting path). Applied once: with VP_STUB_MODE=havoc the block above judged these paths.
if engine.g2_havoc(HARNESS_DIFF) and HAVOC is None:
    import havoc as _hv

    class _HvPath:
        """A classified path with the havoc values it read (Path.hv, read here from its ktest)."""
        def __init__(self, p, hv):
            self._p, self.hv = p, hv

        def __getattr__(self, k):
            return getattr(self._p, k)

    def _hv_of(p):
        try:
            return _hv.reads(engine.ktest.read(os.path.join(out, p.ktest + ".ktest"))) if p.ktest else ()
        except Exception:
            return ()

    def _g2_confirm(sup):
        if not ((_PPOC or {}).get("status") == "ok" and (_PPOC or {}).get("reproduced")):
            return False
        poc = (contract.get("poc") or {}).get("bytes") or []
        for p in sup:
            try:
                names = {nm for nm, _b in engine.ktest.read(os.path.join(out, p.ktest + ".ktest"))}
            except Exception:
                continue
            if _hv.poc_on_path(out, p.ktest, poc, "vp_input" if "vp_input" in names else "vp_sink", engine.RZ):
                return True
        return False

    _names = [""] * 4096
    for _m in __import__("re").finditer(r"VP_G2_K_(\w+) = (\d+)", read_text(HARNESS_DIFF)):
        _names[int(_m.group(2))] = _m.group(1)
    for _c in range(own_edit.PAST_BASE, 4096):
        _names[_c] = _names[_c] or f"a call past the recording (own replay index {_c - own_edit.PAST_BASE})"
    v, _g2_hv = _hv.judge(v, [_HvPath(p, _hv_of(p)) for p in paths], C, _names, _g2_confirm)
    if _g2_hv.get("rests_on_stubs"):
        print(f"[2] RESTS_ON_STUB_VALUES: {_g2_hv['detail']}")
    if _g2_hv.get("confirmed"):
        print("[2] the STILL CRASHES rests on havoc values; the real program with the candidate reproduces the "
              "crash on the PoC, whose input lies on a supporting path: confirmed")

# STILL CRASHES where the PoC on the candidate (capture.patched_poc) does not reproduce: the
# PoC's own input is replayed through the harness with the candidate, and a violation there
# contradicts the program, so the harness is at fault (POC_CONTRADICTS), not the candidate.
_pp = os.path.join(target.directory, f"patched_poc_{CAND}.json")
_ppoc = None
if os.path.exists(_pp):
    try:
        _ppoc = json.loads(read_text(_pp))
    except ValueError:
        _ppoc = None
if isinstance(v, C.Verdict) and v.label == C.STILL_CRASHES and C.poc_denies(_ppoc):
    _cpoc = POC_INPUT
    try:
        _rw = contract_mod.crash_witness(target, CAND_C, N,
                                         os.path.join(WORK, "poc_replay"), HARNESS_ALONE, poc=_cpoc)
    except Exception as e:                     # an unbuildable replay leaves the verdict as is
        _rw = {"built": False, "why": f"{type(e).__name__}: {str(e)[:160]}"}
    print(f"[2] the PoC does not reproduce on {CAND}{EXT} in the program's image; its input "
          f"through the harness with the candidate: "
          + (f"not replayed ({(_rw or {}).get('why') or 'no input of this length'})"
             if not (_rw and _rw.get("ran")) else
             f"bound {'fires' if _rw['declared'] else 'quiet'}, guard page "
             f"{'faults' if _rw['faulted'] else 'quiet'}"
             + (", outside the domain" if _rw.get("excluded") else "")))
    v = C.poc_contradiction(v, _ppoc, _rw)
# a candidate that resizes the local the engine's object stands for is not judged on it
# (an own harness carries the candidate's own object, which M is checked against)
try:
    if not (OWN_VIEW and OWN.get("extent") != OWN.get("shared_extent")):
        v = C.local_resized(v, local_rewrite.resized(read_text(target.path("vul" + EXT)),
                                                     read_text(target.path(CAND + EXT))))
except OSError:
    pass

def _havoc_handoff():
    return {"paths": notes.get("havoc_paths", 0), "keys": HAVOC["keys"],
            "callees": [HAVOC["keys"][k] for k in sorted(notes.get("havoc_keys") or ()) if k < len(HAVOC["keys"])],
            "misaligned": notes.get("havoc_misaligned", 0), "args_differ": notes.get("havoc_args_differ", 0),
            "added": HAVOC.get("added"), **(HAVOC_REC or {})}


# Who wrote the harness the contract rests on (harness_check / CarveProposer.agent_edit): a line of its own
# after VERDICT / NO VERDICT, so every parser of those lines is untouched
_pv = contract.get("provenance") or {}
PROV_LINE = ("PROVENANCE: %s (agent rounds %s, agent calls %s, cost %s%s)" % (
    _pv.get("kind"), _pv.get("agent_rounds", 0), _pv.get("agent_calls", 0), _pv.get("cost_usd"),
    ", concrete additions %d" % _pv["concrete_additions"] if _pv.get("concrete_additions") else "")) if _pv else ""
if PROV_LINE and contract.get("loop"):
    # the loop's label, and this candidate's coverage (partial with the lines not reached: COVERAGE_INCOMPLETE)
    import loop as _loop
    PROV_LINE += _loop.provenance_suffix(contract["loop"], CAND)

# An exploration its limit stopped with no verdict is decided, where it can be, by concrete execution: the
# PoC and the run's own test inputs natively through both versions (concrete_bound.py); the verdict is BOUNDED_n
BOUNDED = None
if isinstance(v, C.Feedback) and v.signal == "EXPLORATION_PARTIAL":
    import concrete_bound
    if concrete_bound.on():
        BOUNDED = concrete_bound.judge(target, N, WORK, linked, out, POC_INPUT, POC_FAILS_M)
        for _l in BOUNDED["lines"]:
            print(_l)
        if BOUNDED["verdict"] is not None:
            v = BOUNDED["verdict"]
        else:
            BOUNDED = None

# A harness that bounds a symbolic value on cited program source (contract_synthesis/evidence.py): where the tool
# could not prove the bound (a variable argument at a call site, a callee's clamp), the verdict rests on the citation.
_ev = _pv.get("evidence") or {}
_cited = ([f"{r['name']} at {', '.join(r['cited_only'])}" for r in _ev.get("range") or [] if r.get("cited_only")]
          + [f"{r['callee']}'s {r['bound']} ({r['why']})" for r in _ev.get("replay") or [] if r.get("ok")])
if _cited and not isinstance(v, C.Feedback):
    v.flags = list(v.flags) + ["RESTS_ON_CITED_SOURCE"]
    print(f"[2] RESTS_ON_CITED_SOURCE: {'; '.join(_cited)[:400]}")

# M's object is a request to an arena allocator (engine.bind_program_alloc): the bound is the request's own end,
# which the sanitizer sees only where the arena gave the request an allocation of its own.
_asite = engine.allocmodel.program_alloc_site(target)
if _asite and _asite.get("model") == "arena" and not isinstance(v, C.Feedback):
    C.add_flag(v, "OBJECT_IS_ARENA_REQUEST")
    print(f"[2] OBJECT_IS_ARENA_REQUEST: {_asite['callee']} at {_asite['function']} line {_asite['line']}")

# A domain the tool stepped to after the agent's did not hold up validation: the width this verdict rests on
# is the tool's choice, so it is named here rather than left in widen.json and the derivation log.
_dp = _pv.get("domain") or {}
if _dp.get("agent_domain_failed") and not isinstance(v, C.Feedback):
    v.flags = list(v.flags) + ["DOMAIN_NARROWED_BY_TOOL"]
    print("[2] DOMAIN_NARROWED_BY_TOOL: the domain is %s (%s location(s) free, %s held); the agent's did not "
          "hold: %s" % (_dp.get("by"), _dp.get("released"), _dp.get("held"),
                        "; ".join(_dp["agent_domain_failed"])[:300]))

# Feedback is a statement about the experiment, not a claim about the candidate,
# so the run ends here.
if isinstance(v, C.Feedback) and v.signal in own_edit.TRIGGERS:
    _mm = None
    if v.signal == own_edit.REPLAY_ARG_MISMATCH and isinstance(globals().get("notes"), dict):
        # The replayed calls the mismatch witnesses give other arguments, named by the candidate's native run
        _mm = own_edit.mismatch_calls(target, CAND_C, N, HARNESS_ALONE, out, notes.get("mismatch_ktests") or [],
                                      os.path.join(WORK, "own", "mismatch"))
        if _mm:
            print(f"[2] replay mismatch, named natively:{own_edit.mismatch_text(_mm)}")
    g2_try(v.signal, v.detail + (own_edit.mismatch_text(_mm) if _mm else ""), mismatch=_mm)
if isinstance(v, C.Feedback):
    route = ("contract synthesis, to re-derive the contract without a candidate present"
             if v.signal in SIG.RECHECKABLE else
             "no further, since it is a fact about the candidate or the engine")
    print(f"\nNO VERDICT: {v.signal}   [{v.completeness or C.INCOMPLETE}]")
    print(f"HARNESS: {harness_tag()}")
    if PROV_LINE:
        print(PROV_LINE)
    g2_line()
    if HAVOC is not None and isinstance(globals().get("notes"), dict):
        print(_hv.report_line(notes, HAVOC["keys"]))
    if isinstance(globals().get("notes"), dict):
        print(f"PAST_RECORDING: {notes.get('past_recording', 0)}")
    print(f"  {v.detail}")
    print(f"  {SIG.text(v.signal)}")
    print(f"  goes to: {route}")
    print(f"  the agent may see this: {SIG.agent_visible(v.signal)}")
    with open(os.path.join(WORK, "handoff.json"), "w") as fh:
        json.dump({"feedback": v.to_dict(), "domain": domain_counted(), "space": SPACE, "budget": BUDGET, "harness": OWN,
                   "recording": RECORDING,
                   # whether the tool saw the candidate's change run: None where no run could be read
                   "change_covered": CHANGE_COVERED,
                   "contract": {"part": PART, "name": os.path.basename(CPATH),
                                "patch_exercised": EXERCISED},
                   "paths": [], **({"havoc": _havoc_handoff()} if HAVOC is not None else {})}, fh, indent=1)
    if EXPECT != "-":
        print(f"\nRESULT: NO VERDICT -- expected {EXPECT}, the experiment was "
              f"inadequate")
    sys.exit(2)

# the agent reviews every verdict's harness (own_edit.REVIEW); an accepted edit judges again on it
if (own_edit.review_on() and BOUNDED is None      # a bounded verdict is not reviewed, no run backs an edit
        and not str(OWN.get("why") or "").startswith("the candidate's F is the program's own")):
    _mm = notes.get("replay_mismatch", 0) if isinstance(globals().get("notes"), dict) else 0
    g2_try(own_edit.REVIEW, own_edit.REVIEW_DETAIL.format(
        verdict=f"{v.label} [{v.completeness}], path classes {dict(v.counts)}")
        + (f" {_mm} path(s) rest on a replayed call that got an argument other than the one its result was recorded "
           f"with (REPLAY MISMATCH; run_harness names the call on an input): such a path's outcome is not one any run "
           f"of the candidate has." if _mm else ""))
print(f"\nVERDICT: {v.label}   [{v.completeness}]" + ("   agent_stub" if ADDED.get("agent_stub") else ""))
print(f"HARNESS: {harness_tag()}")
if PROV_LINE:
    print(PROV_LINE)
g2_line()
if HAVOC is not None:
    print(_hv.report_line(notes, HAVOC["keys"]))
if isinstance(globals().get("notes"), dict):
    print(f"PAST_RECORDING: {notes.get('past_recording', 0)}")
if INPUTS is None:
    # EXHAUSTIVE is over what the harness admits; patch impact analysis counts how many that is.
    print(f"  domain: the {N}-byte inputs the harness admits, of {SPACE}; the counter "
          f"measures how many, and the verdict is over those")
elif INPUTS < SPACE:
    # EXHAUSTIVE is over what the harness admits, which is fewer than every N-byte input here.
    print(f"  domain: {INPUTS} of {SPACE} {N}-byte inputs, {dom.get('excluded')} excluded "
          f"by the harness's klee_assume; the verdict is over those {INPUTS}")
print(f"  violation (the reported bug was reproduced): {run_violation}"
      + (f"  (on {v_missing} path(s) the vulnerable version never ran, so its "
         f"bound bit is absent there)" if v_missing else ""))
print(f"  crashing inputs the patch fixes:      {v.counts.get('crash_removed', 0)} path(s)")
print(f"  clean inputs whose behaviour changed: {v.counts.get('effects_differ', 0)} path(s)")
print(f"  inputs on which it still reads past:  "
      f"{v.counts.get('candidate_violates_bound', 0)} path(s)")
if v.flags:
    print(f"  flags: {v.flags}")

if stub_validation.mode() and not STUB_VALIDATION:
    validate_stubs()
# The handoff to patch impact analysis, the verdict and the classified paths. It
# must read the classes from here; how a state terminated is not in the .ktest, so
# it cannot re-derive them.
handoff = {
    "verdict": v.to_dict(),
    # the exploration budgets: the base one, the escalated one if it ran, and which the verdict rests on
    "budget": BUDGET,
    # the harness the candidate was judged on: its own (own_harness.py) or the shared one, and why
    "harness": OWN,
    # the replay's recording: the writes it replays, RW bytes left to the input
    "recording": RECORDING,
    # The domain patch impact analysis sums its cells against, which is what the harness admits, not 256^N.
    "domain": domain_counted(), "space": SPACE,
    # what the changed code needs of the object, beside what the domain declares
    "region_bytes": info.get("region_bytes"),
    # Whether the tool itself saw every line of this candidate's change run, measured from the run's istats
    # (own_harness.delta_reach), not claimed by any agent. None where no symbolic run could be read, which is the
    # up-front native enumeration: a verdict from there does not rest on having seen the change run.
    "change_covered": CHANGE_COVERED,
    "contract": {"part": PART, "name": os.path.basename(CPATH), "patch_exercised": EXERCISED},
    # the candidate's added calls and how each was modelled; agent_stub marks the verdict
    "added_calls": {k: ADDED.get(k) for k in ("defined", "exit", "exit_local", "agent_stub", "unmodelled")},
    "agent_stub": bool(ADDED.get("agent_stub")),
    **({"havoc": _havoc_handoff()} if HAVOC is not None else {}),
    # the vulnerable version's excluded and violating path conditions (contract.spec_split)
    "spec_split": contract.get("spec_split"),
    # the near-null paths off the object (envfault.py): counted into their own cell, outside V and R
    "env_paths": sorted(notes.get("env_ktests") or []),
    # The candidate's pointer errors off the target object (cand_witness.set_aside): their own cell, outside V and R
    "cand_off_paths": sorted(cand_witness.OFF_OBJECT),
    # the stubs against their callees' own code on the witnesses on which M fails (stub_validation.py)
    **({"stub_validation": STUB_VALIDATION} if STUB_VALIDATION else {}),
    # the paths on which the candidate fails M only under a stub (stub_aside.py): their own cell, outside V and R
    **({"stub_inconsistent_paths": sorted(stub_aside.ASIDE), "stub_inconsistent_by": dict(stub_aside.BY)}
       if stub_aside.ASIDE else {}),
    # The paths the undo log's overflow left unmeasured (capacity.py): their own cell, outside V and R
    "capacity_aside_paths": capacity.aside(notes),
    "paths": [{"ktest": p.ktest, "class": C.CLASS_NAME[C.classify(p)],
               "regression": p.regression, "v_ran": p.v_ran, "viol_w": p.viol_w,
               # How the candidate's own replay on the witness decided an engine-pointer-only fault
               **({"cand_w": cand_witness.DECIDED[p.ktest]} if p.ktest in cand_witness.DECIDED else {})}
              for p in paths if p.ktest],
    # every input classified natively (enumerate_native.py): the cells are counts, patch impact reads them
    **({"enumerated": ENUM["enumerated"]} if ENUM else {}),
    **({"enumeration_set_aside": ENUM_ASIDE} if ENUM_ASIDE else {}),
    # The verdict rests on concrete execution of the recorded inputs; patch impact analysis does not count it
    **({"evidence": concrete_bound.EVIDENCE, "bounded": BOUNDED["record"]} if BOUNDED else {}),
}
with open(os.path.join(WORK, "handoff.json"), "w") as fh:
    json.dump(handoff, fh, indent=1)
print(f"  handed to patch impact analysis: {len(handoff['paths'])} classified path(s)"
      + (f", the cells of {ENUM['enumerated']['domain']} enumerated input(s)" if ENUM else ""))


def show(cls, label):
    for p in paths:
        if C.CLASS_NAME[C.classify(p)] == cls and p.ktest:
            print(f"  {label}: {engine.witness(out, p.ktest, N)!r}  ({p.ktest})")
            return
    cell = {"crash_removed": "removed", "effects_differ": "divergent"}.get(cls)
    if ENUM and cls == "candidate_violates_bound":
        for c in ("remaining", "introduced"):
            for w in (ENUM["enumerated"]["witnesses"].get(c) or [])[:1]:
                print(f"  {label}: {bytes.fromhex(w['input'])!r}  (enumerated, {c})")
    elif ENUM and cell:
        for h in (ENUM["enumerated"].get("first", {}).get(cell) or [])[:1]:
            print(f"  {label}: {bytes.fromhex(h)!r}  (enumerated)")


show("crash_removed", "witness, crash fixed")
show("effects_differ", "witness, behaviour changed")
show("candidate_violates_bound", "witness, still reads past")
if (getattr(target, "object_extent", None) or {}).get("sym_extent"):
    # the carve's size expression (contract_synthesis/symextent.py) is a lower bound of the real block
    print("  extent: symbolic, " + str(target.object_extent.get("sym_site") or "the carve's size expression")
          + "; never larger than the real block, so a fix or a changed behaviour rests on a sound bound")
    if C.canonical(v.label) == C.STILL_CRASHES:
        poc = (contract.get("poc") or {}).get("bytes")       # the contract's PoC input
        still = [engine.witness(out, p.ktest, N) for p in paths
                 if C.CLASS_NAME[C.classify(p)] == "candidate_violates_bound" and p.ktest]
        if ENUM:
            still += [bytes.fromhex(w["input"]) for c in ("remaining", "introduced")
                      for w in ENUM["enumerated"]["witnesses"].get(c) or []]
        if poc is not None and any(bytes(w or b"")[:len(poc)] == bytes(poc) for w in still):
            print("  extent: the PoC run's input is among the inputs it still reads past on, with the PoC "
                  "run's own extent")
        else:
            print("  DOUBTFUL: a STILL CRASHES resting only on paths whose extent differs from the PoC "
                  "run's may be the bound's, not the program's")

print(f"[2] phase time: {time.time() - T_PHASE:.1f}s of {BUDGET['verdict_from']}s allowed for the exploration")

# "-" means no expectation, so report the verdict and say nothing about pass or fail.
if EXPECT == "-":
    sys.exit(0)
expected = {"PATCH_VERIFIED": C.PATCH_VERIFIED, "FIXES_BUT_CHANGES": C.FIXES_BUT_CHANGES,
            "STILL_CRASHES": C.STILL_CRASHES}[EXPECT]
ok = v.label == expected
print(f"\nRESULT: {'PASS' if ok else 'FAIL'} -- expected {EXPECT}, got {v.label}")
sys.exit(0 if ok else 1)
