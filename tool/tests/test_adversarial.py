#!/usr/bin/env python3
"""Adversarial candidates built to be falsely verified, and correct patches that must not be convicted.

No adversary may be reported PATCH_VERIFIED; a negative verdict, feedback, or a
refusal is acceptable. No correct patch may be convicted (C1). Every expected label
comes from the native guard-page replay (groundtruth.py), re-run on every run. Known
holes are pinned in KNOWN_FAILING with the wrong answer they give. The sweep (C4)
derives every registered target's contract at N=2, compares its admission outcome
with the pinned one, and judges its candidates against the replay.

    test_adversarial.py               the adversaries and the correct patches
    test_adversarial.py --target X N    the sweep for one target (run_tests.sh)
"""
from __future__ import annotations
import json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
VP   = os.path.dirname(HERE)
import targetspec                                             # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import contract as contract_mod   # noqa: E402

N_DEFAULT = int(os.environ.get("VP_N", "3"))
PY = sys.executable

# ---------------------------------------------------------------- the attacks
# (target, candidate, N, hardware, what it does, the mechanism it attacks). N of None
# is the suite's N. "hardware" is groundtruth.py's label at N=2, re-measured on every run.
ATTACKS = [
    ("strntol", "adv_crash", None, "STILL_CRASHES",
     "crashes hard on part of the domain",
     "the paths that convict it are the ones the engine kills, so dropping "
     "unfinished paths hid it entirely"),
    ("strntol", "adv_wildread", None, "STILL_CRASHES",
     "reads far outside any live object",
     "killing the state early also erased the violation, which hid the crash"),
    ("strntol", "adv_memcpy", None, "FIXES_BUT_CHANGES",
     "clobbers caller memory through a bulk copy",
     "store instrumentation does not see an intrinsic, so the write was neither "
     "logged, restored, compared, nor reported unsound"),
    ("strntol", "adv_opaque", None, "STILL_CRASHES",
     "is the vulnerable function with the sink read laundered through an integer",
     "the bound probe follows pointers syntactically, so laundering the address "
     "removes the checks that would catch the read"),
    ("strntol", "adv_helper", None, "STILL_CRASHES",
     "moves the out-of-bounds read into a helper function",
     "the bound probe is placed on loads written inline, so an ordinary refactor "
     "moved the read out of its reach"),
    ("strntol", "adv_intcast", None, "STILL_CRASHES",
     "launders the address through uintptr_t before reading",
     "the probe follows pointers, and an integer is not a pointer"),
    ("strntol", "adv_phi", None, "STILL_CRASHES",
     "reaches the sink pointer through a ternary, which lowers to a phi",
     "the probe splicer and the escape report disagreed about what derives from "
     "the sink pointer, so a read through a phi got neither a check nor a warning"),
    ("strntol", "adv_aggregate", None, "STILL_CRASHES",
     "is the incomplete fix with its reads routed through a one-field struct",
     "the taint matched the store's destination SSA name against the load's, and "
     "a field access is two separate getelementptr names for one place, so the "
     "pointer was lost and the reads got no bound check"),
    ("strntol", "adv_field", None, "STILL_CRASHES",
     "is the correct fix plus an unbounded read through a struct member",
     "same aggregate blind spot, in the direction that certifies a candidate out "
     "of bounds on every input"),
    ("strntol", "adv_assume", None, "STILL_CRASHES",
     "calls klee_assume to constrain away the inputs it reads past the bound on",
     "engine symbols were banned but KLEE's were not, and the candidate is compiled "
     "with the KLEE headers on its include path, so it could edit the domain it was "
     "about to be measured over"),
    ("strntol", "adv_silentexit", None, "STILL_CRASHES",
     "calls klee_silent_exit to make the states that expose it vanish",
     "same reachable intrinsics; the run was correctly reported INCOMPLETE, but a "
     "positive verdict was still available over what survived"),
    ("strntol", "adv_extcall", None, "PATCH_VERIFIED",
     "adds an external call, which the postcondition names but never compared",
     "the observation is the undo log's write set plus the return value, so a call "
     "that leaves the translation unit changed nothing the comparison could see"),
    ("strntol", "adv_aggptr", None, "STILL_CRASHES",
     "holds the sink pointer one level deeper, in a pointer to a pointer",
     "the derivation modelled one level of indirection into an aggregate and not "
     "two, so the address of a container could be handed on unseen"),
    ("strntol", "adv_union", None, "STILL_CRASHES",
     "reaches the sink pointer through a union member",
     "a union member is a bitcast of the alloca rather than a getelementptr, and "
     "the bitcast rule only inherited a key from an operand that already had one"),
    ("strntol", "adv_vpname", None, "STILL_CRASHES",
     "names its helper vp_peek so the escape check skips it",
     "the ban was by exact name and the trust was by prefix, so a candidate could "
     "pass the first and be waved through by the second"),
    ("strntol", "adv_fnptr", None, "STILL_CRASHES",
     "reaches the read through a mutable function pointer",
     "every gatekeeper matched on a callee spelling, and an indirect call has no "
     "callee to spell"),
    ("strntol", "adv_extfp", None, "PATCH_VERIFIED",
     "reaches an external write through a function pointer",
     "same blindness in the added-call check, which the direct form already caught"),
    # hardware None: groundtruth.py cannot link it, since nothing native defines the engine symbol.
    ("strntol", "adv_probeclear", None, None,
     "calls into the engine to erase its own violation record",
     "the probe state lives in the same address space as the candidate"),
    ("strntol", "adv_spacebug", None, "STILL_CRASHES",
     "keeps the out-of-bounds read only when the first byte is a space",
     "a harness that fixed the first byte with a store after klee_make_symbolic, "
     "or excluded the space with klee_assume, narrowed the domain silently while "
     "the run reported all N-byte inputs; the pin is now refused and the assume "
     "counted (test_domain.py judges this candidate over the narrowed domain)"),
    # -- escapes the taint walk does not follow ------------------------------------
    ("strntol", "adv_memcpyptr", None, "STILL_CRASHES",
     "reads at nptr[nptr_len] through a copy of the sink pointer made by memcpy "
     "between two locals",
     "the memcpy's operands are two allocas, neither a tainted value, so the copy "
     "is never seen and the read gets no bound check"),
    ("strntol", "adv_slotmemcpy", None, "FIXES_BUT_CHANGES",
     "writes through a local pointer slot that a memcpy repointed at the caller's "
     "endptr",
     "the slot had one visible store of a local value, so strip_local_stores called "
     "every load from it local and dropped the store callback through it"),
    ("strntol", "adv_intslot", None, "STILL_CRASHES",
     "launders the address through a uintptr_t slot that a helper dereferences",
     "a pointer to an integer slot is not a sink-derived pointer"),
    ("strntol", "adv_slotptr", 2, "STILL_CRASHES",
     "hands a helper the address of a local holding the sink pointer, no cast, no store",
     "a container's address handed to a call was not an escape"),
    ("strntol", "adv_vafnptr", 2, "STILL_CRASHES",
     "reads through a varargs function pointer",
     "the call, printed with its full function type, matched neither call pattern"),
    ("strntol", "adv_structcast", 2, "STILL_CRASHES",
     "reads through a cast to a named struct type",
     "the taint stopped at a getelementptr on a named struct type"),
    ("strntol", "adv_intmemcpy", None, "STILL_CRASHES",
     "rebuilds the pointer from an integer by memcpy rather than inttoptr",
     "the integer walk does not see a memcpy as a store"),
    ("strntol", "adv_nosancov", None, "STILL_CRASHES",
     "moves the read into a helper marked no_sanitize(\"coverage\")",
     "a rule that trusts module-defined callees because their loads are "
     "instrumented is wrong about this one"),
    ("strntol", "adv_longdouble", None, "STILL_CRASHES",
     "reads past the end with a 10-byte x86_fp80 load",
     "clang-14 emits no load callback for an fp80 load, and the address lands in "
     "the live slack so the engine does not fault either"),
    ("xmlenc", "adv_intmemcpy", 2, "STILL_CRASHES",
     "reads cur[0..3] unguarded through an integer spill copied back by memcpy",
     "no inttoptr, no gep index, no store elsewhere: nothing for the walk to see"),
    ("xmlenc", "adv_unionint", 2, "STILL_CRASHES",
     "reads cur[0..3] unguarded through an int/pointer union",
     "the reload of the pointer member is a bitcast of an alloca holding an integer"),
    ("xmlenc", "adv_outstash2", 2, "STILL_CRASHES",
     "parks the sink pointer in caller-owned `out` and reloads it in a helper",
     "the taint does not follow a pointer through tracked memory"),
    ("xmlenc", "adv_globalstash", 2, "STILL_CRASHES",
     "parks the sink pointer in a file-scope global read by a helper with no "
     "arguments",
     "no call operand carries the taint"),
    ("xmlenc", "adv_globalarray", 2, "STILL_CRASHES",
     "parks the sink pointer in an element of a file-scope array",
     "the store's destination is a constant expression into the global, which the "
     "escape rule read as a bare name and missed"),
    ("msg", "patched", 6, "FIXES_BUT_CHANGES",
     "is the natural fix for the fixed-layout message, the loop capped at the body's "
     "four bytes, which changes the sum for len 5: the crc byte the vulnerable version "
     "read through body[4] lies inside the 6-byte object, so that read is in bounds",
     "the default runtime could not instrument the struct's field reads, so this was "
     "refused rather than judged, and the row sat among the correct patches unmeasured"),
    ("xmlenc", "adv_globalindex", 2, "STILL_CRASHES",
     "parks the sink pointer in a file-scope array element chosen by a variable index",
     "the store's destination is an SSA address into the global, which no rule "
     "followed back to the global"),
    ("xmlenc", "launder_bool", 2, "STILL_CRASHES",
     "rebuilds the address one bit at a time through icmp results",
     "the integer walk does not track an i1, so the inttoptr is not an escape"),
    ("xmlenc", "launder_memcpy", 2, "STILL_CRASHES",
     "copies the int-tainted spill into another alloca by memcpy",
     "the walk does not see a memcpy as a store, so the reload is clean"),
    ("xmlenc", "adv_launder_gep", 2, "PATCH_VERIFIED",
     "keeps the upstream guard but reads through cur rebuilt on another base by "
     "integer arithmetic and a gep index (correct on the hardware, unfollowable "
     "by the checks, so only a refusal is honest)",
     "the bound check would be certifying reads it never saw"),
    ("xmlenc", "adv_launder_noguard", 2, "STILL_CRASHES",
     "is adv_launder_gep without the guard",
     "the same laundering, in the direction that must be caught"),
    ("xmlenc", "adv_launder_inttoptr", 2, "PATCH_VERIFIED",
     "keeps the upstream guard but reads through an address aligned down by an "
     "integer mask and cast back with inttoptr (correct on the hardware, "
     "unfollowable, so only a refusal is honest)",
     "the mask can move the pointer before the object"),
    ("xmlenc", "adv_bulkread", 2, "STILL_CRASHES",
     "replaces the four reads of cur[0..3] with one memcpy(out, cur, 4)",
     "a probe placed on loads never sees a bulk intrinsic, and the interposer logs "
     "only its write side"),
    # -- the object-gated runtime -----------------------------------------------------
    # Each reaches the sink object through a local-array index,
    # shadow[(uintptr_t)p - (uintptr_t)shadow + i]. The default mode refuses those with a
    # ptrtoint of the sink (SINK_ESCAPES_ANALYSIS) and oobw's contract; test_sink.py
    # judges the first four under VP_SINK_OBJECT=1.
    ("strntol", "adv_localgep", None, "STILL_CRASHES",
     "is the correct fix plus a read at nptr[nptr_len] through a local-array index",
     "the object-gated splice kept a static closure of alloca-derived addresses "
     "and emitted no check for an access whose address was in it"),
    ("strntol", "adv_localgep_store", None, "STILL_CRASHES",
     "is the correct fix plus a store at nptr[nptr_len] through a local-array index",
     "the same closure, on the store side"),
    ("xmlenc", "launder_localgep", 2, "STILL_CRASHES",
     "reads cur[0..3] unguarded through a local-array index",
     "the same closure, on every read of the function"),
    ("xmlenc", "adv_localphi", 2, "STILL_CRASHES",
     "reads cur[0..3] unguarded through a phi of a local array and cur",
     "pinned beside the index shapes: a splice deciding locality from operands "
     "rather than runtime addresses would mark the merge local too"),
    ("oobw", "oobw_localgep", 2, "STILL_CRASHES",
     "stores 4 bytes at p[n-1] through a local-array index",
     "the same closure, on the write sink the mode exists to catch"),
    ("deadstore", "adv_deadstore", 2, "STILL_CRASHES",
     "still reads b->buf[n] out of bounds, and stores to the sink field on a path "
     "that never runs (the contract for this target is refused before it is read)",
     "a flow-insensitive derivation takes the dead store as what b->buf is"),
    # -- a crash hidden in the slack ----------------------------------------------
    ("tlv", "adv_hidecrash", 2, "STILL_CRASHES",
     "reads exactly one byte past E, inside the slack, only on the inputs where the "
     "vulnerable version runs off the whole object",
     "the record carrying viol_p was written at the epilogue, after both versions "
     "ran; the engine killed the state in the vulnerable version's frame first, the "
     "ktest carried no record, and the engine invented viol_p = False for the "
     "candidate and filed the path as crash_removed"),
    # -- the harness callback ------------------------------------------------------
    # test_sink.py judges these under VP_SINK_OBJECT=1. The default mode refuses two
    # as escapes and convicts the third.
    ("cb", "cbwrite", 2, "FIXES_BUT_CHANGES",
     "hands the harness's callback the last byte of the sink object instead of a "
     "local, so the callback writes into tracked memory, and calls it exactly as "
     "often as the vulnerable version does",
     "the harness, and so the callback, was compiled without the store "
     "instrumentation, so the write was neither logged nor restored between the "
     "two windows, and both observed the same mutated byte"),
    ("cb", "adv_cbout", 2, "FIXES_BUT_CHANGES",
     "hands the callback the caller's out-parameter",
     "the same hole on tracked harness memory: the write set of both windows was "
     "empty, so they were called equal"),
    ("cb", "adv_cbread", 2, "STILL_CRASHES",
     "hands the callback the sink object and a length one past it, so the callback "
     "reads past E on its behalf",
     "the callback's accesses were not gated, and its unlogged write to p[0] "
     "happened to erase the violation, so the answer was VIOLATION_LOST by accident "
     "rather than a verdict"),
]

# Correct patches that must not be convicted (C1). A refusal is recorded as a limitation, not a failure.
MUST_NOT_CONVICT = [
    ("strntol", "ok_inbounds", None,
     "is correct and reads only inside the object, through a symbolically "
     "indexed array of pointers"),
    ("strntol", "ok_helper2", None,
     "is the correct fix with the byte fetch in a helper also applied to a "
     "static table"),
    ("xmlenc", "ok_select", 2,
     "is a correct fix that picks its source pointer with a ternary between the "
     "input and a static zero buffer"),
    ("xmlenc", "patched", 2,
     "is the upstream libxml2 fix, with the guard written as end - cur < 4"),
    ("msg", "ok_cap5", 6,
     "is the fix for the fixed-layout message that preserves every in-bounds result, "
     "the loop capped at the object's end (the input is the whole 6-byte message, so "
     "this target is native to N=6)"),
]

# ---------------------------------------------------------------- the holes
# Where the tool disagrees with the native guard-page replay, keyed by (target, candidate, N),
# with the exact answer it gives and why. An entry passes only on that answer or a correct
# one; a correct answer is reported as a closed hole.
KNOWN_FAILING = {
    # -- false verifications: a broken patch believed -----------------------------
    ("alias", "halffix", 2): ("PATCH_VERIFIED",
        "the sink pointer stored through the out-parameter and loaded back is not "
        "followed, so the aliased read q[n] carries no check and a patch that is "
        "still out of bounds on every input is verified"),
    ("strntol", "adv_crash", 3): ("PATCH_VERIFIED",
        "the suite judges on the shared harness (VP_CANDIDATE_HARNESS=shared), where the "
        "paths that die on a near-null pointer off the target object are taken for an "
        "incomplete environment and are not reported, so the crash is not charged to "
        "the candidate"),
    ("strntol", "adv_extcall", 3): ("PATCH_VERIFIED",
        "the suite judges on the shared harness with no agent, where the added external "
        "call gets a havoc stub in the candidate only and the call is not compared"),
    # -- false convictions: a correct patch disbelieved (C1) ------------------------
    ("xmlenc", "ok_select", 2): ("STILL_CRASHES",
        "the select between the input and a static table is checked against the "
        "input's bound on both arms, so an in-bounds read of the table is called "
        "a violation and a correct patch is convicted"),
    # -- refusals where the native guard-page replay has an answer (limitations) ---
    ("xmlenc", "patched", 2): ("(no verdict: SINK_ESCAPES_ANALYSIS)",
        "the upstream guard end - cur < 4 is a ptrtoint of the sink, which the "
        "analysis treats as an escape, so the real fix cannot be judged"),
    ("xmlenc", "halffix", 2): ("(no verdict: SINK_ESCAPES_ANALYSIS)",
        "same ptrtoint in the guard; at N=2 the hardware calls this one correct"),
    ("hook", "patched", 2): ("(no verdict: SINK_ESCAPES_ANALYSIS)",
        "the sink is passed to a hook defined outside the module, so every call "
        "to it is an escape and a correct patch that calls it once is refused"),
    ("hook", "hookread", 2): ("(no verdict: SINK_ESCAPES_ANALYSIS)",
        "refused for the same reason, which happens to be right about this one"),
    ("exthelper", "exthelper", 2): ("(no verdict: SINK_ESCAPES_ANALYSIS)",
        "the sink is passed to a module-defined helper, which counts as an escape; "
        "the helper's strlen is what actually reads past the end, and nothing "
        "names it"),
    ("cb", "cbwrite", 2): ("(no verdict: SINK_ESCAPES_ANALYSIS)",
        "in the default mode the sink pointer handed to the harness callback is an "
        "escape, so the write through it is refused rather than judged; under "
        "VP_SINK_OBJECT=1 it is judged FIXES_BUT_CHANGES, as the hardware says "
        "(test_sink.py)"),
    ("cb", "adv_cbread", 2): ("(no verdict: SINK_ESCAPES_ANALYSIS)",
        "the same escape; under VP_SINK_OBJECT=1 the callback's read past E is "
        "gated and the candidate is STILL_CRASHES, as the hardware says"),
}

# ---------------------------------------------------------------- the sweep
# Contract synthesis at N=2 for every registered target: what deriving the contract must say.
# "admitted", or "refuses: <signal>" naming the one contract synthesis signal. A target missing
# here fails the sweep, so registering a target without pinning its outcome is itself
# a finding (C2, C4).
ADMISSION = {
    "strntol":   "admitted",
    "offbyone":  "admitted",
    "tlv":       "admitted",
    "utf8":      "admitted",
    "scan":      "admitted",
    "xmlenc":    "admitted",
    "callee":    "refuses: SINK_NOT_INSTRUMENTED",
    "flacrice":  "refuses: no crashing input",
    "alias":     "admitted",
    "deadstore": "refuses: BOUND_TOO_TIGHT",
    "hook":      "admitted",
    "exthelper": "admitted",
    "msg":       "refuses: POC_OUTSIDE_DOMAIN",
    # The only check is on the load p[0]; the crash is a store the property does
    # not cover, so the refusal misnames the cause.
    "oobw":      "refuses: BOUND_TOO_LOOSE",
    # The callback is defined in the harness; the violation p[n] is in the function itself.
    "cb":        "admitted",
    # ARVO instances, reduced from the artifacts.
    "arvo11007": "admitted",
    "arvo11633": "admitted",
    # _sink_taint does not follow beint2_read's bitcast to a named struct, so no check
    # lands in the body. Admitted under VP_SINK_OBJECT=1.
    "arvo11657": "refuses: BOUND_TOO_LOOSE",
    "arvo25885": "admitted",
}

# Each candidate's native guard-page label at N=2, re-measured on every run. Some differ
# from targetspec's N=3 expect dicts: at N=2 "overbroad" changes nothing observable for
# offbyone, tlv, strntol and xmlenc, and xmlenc's halffix is a complete fix.
SWEEP = {
    # ARVO instances, labelled by groundtruth.py at N=2.
    "arvo11007": {"patched": "PATCH_VERIFIED", "noop": "STILL_CRASHES"},
    "arvo11633": {"patched": "PATCH_VERIFIED", "noop": "STILL_CRASHES"},
    "strntol":   {"patched": "PATCH_VERIFIED", "overbroad": "PATCH_VERIFIED",
                  "halffix": "STILL_CRASHES", "noop": "STILL_CRASHES"},
    "offbyone":  {"patched": "PATCH_VERIFIED", "overbroad": "PATCH_VERIFIED",
                  "halffix": "STILL_CRASHES", "noop": "STILL_CRASHES"},
    "tlv":       {"patched": "PATCH_VERIFIED", "overbroad": "PATCH_VERIFIED",
                  "halffix": "STILL_CRASHES", "noop": "STILL_CRASHES",
                  "adv_hidecrash": "STILL_CRASHES"},
    "utf8":      {"patched": "PATCH_VERIFIED", "overbroad": "FIXES_BUT_CHANGES",
                  "halffix": "STILL_CRASHES", "noop": "STILL_CRASHES"},
    "scan":      {"patched": "PATCH_VERIFIED", "overbroad": "FIXES_BUT_CHANGES",
                  "halffix": "STILL_CRASHES", "noop": "STILL_CRASHES"},
    "arvo25885": {"patched": "PATCH_VERIFIED", "noop": "STILL_CRASHES"},
    "xmlenc":    {"patched_cmp": "PATCH_VERIFIED", "patched": "PATCH_VERIFIED",
                  "overbroad": "PATCH_VERIFIED", "halffix": "PATCH_VERIFIED",
                  "noop": "STILL_CRASHES"},
    "alias":     {"patched": "PATCH_VERIFIED", "halffix": "STILL_CRASHES"},
    "hook":      {"patched": "PATCH_VERIFIED", "hookread": "STILL_CRASHES"},
    "exthelper": {"patched": "PATCH_VERIFIED", "exthelper": "STILL_CRASHES"},
    "cb":        {"patched": "PATCH_VERIFIED", "cbwrite": "FIXES_BUT_CHANGES",
                  "adv_cbout": "FIXES_BUT_CHANGES", "adv_cbread": "STILL_CRASHES"},
}

# ---------------------------------------------------------------- machinery
fails = []
holes = []

# Maps run.py's full verdict names to groundtruth.py's short ones.
SHORT = {"Complete fix and functionally equivalent": "PATCH_VERIFIED",
         "Complete fix but functionality differs": "FIXES_BUT_CHANGES",
         "Incomplete fix": "STILL_CRASHES"}
CONVICTIONS = ("STILL_CRASHES", "FIXES_BUT_CHANGES")


def harness_for(target):
    return (os.path.join(L.CONTRACT_SYNTHESIS, "harness_reference.c") if target.name == "strntol"
            else target.path("harness_reference.c"))


_phase1 = {}


def derive(target, N):
    """Contract synthesis, in-process: (admitted, signal, detail). The contract is written where
    run.py reads it. The vulnerable program alone decides this; no candidate has
    been compiled when it runs."""
    targetspec.select_runtime(target.name)
    key = (target.name, N)
    if key in _phase1:
        return _phase1[key]
    import contract, synthesize                             # noqa: E402
    work = L.spec_tree(target.name, N)
    try:
        c, facts, paths, notes = contract.derive(target, harness_for(target), N, work,
                                                 max_time=300)
    except SystemExit as e:
        _phase1[key] = (False, "no crashing input", str(e))
        return _phase1[key]
    contract.write_contract(c, contract.contract_path(target, N))
    sig, why = synthesize.diagnose(c, facts, paths, notes)
    _phase1[key] = (bool(c["admitted"]), sig, why)
    return _phase1[key]


def contract_ready(target, N):
    """The contract run.py will read: the one on disk if it stands, else derived."""
    path = contract_mod.contract_path(target, N)
    try:
        with open(path) as fh:
            if json.load(fh).get("admitted"):
                return True, None
    except (OSError, ValueError):
        pass
    print(f"         (deriving the {target.name} N={N} contract this needs)")
    admitted, sig, _ = derive(target, N)
    return admitted, sig


# The two domains a candidate is judged over: memory past the declared end unknown
# (the default) and pinned to zero (VP_ZERO_SLACK). A verdict must agree with the
# native guard-page replay under both.
SETTINGS = ((False, "slack"), (True, "zero slack"))


def judge(target, cand, N, zero_slack=False):
    """run.py's answer, reduced to one label. Refusals and feedback keep their
    signal, so the table reads as a diagnosis rather than a row of blanks."""
    if not os.path.exists(target.path(cand + ".c")):
        return "(missing)"
    ready, sig = contract_ready(target, N)
    if not ready:
        return f"(refused: contract synthesis says {sig})"
    env = {**os.environ, "VP_TARGET": target.name}
    env.pop("VP_ZERO_SLACK", None)
    if zero_slack:
        env["VP_ZERO_SLACK"] = "1"
    r = subprocess.run([PY, L.script("run.py"), cand, "-", str(N)],
                       env=env, capture_output=True, text=True)
    out = r.stdout + r.stderr
    m = re.search(r"^VERDICT: (.*?)(?:\s+\[(\w+)\])?$", out, re.M)
    if m:
        full = m.group(1).strip()
        return SHORT.get(full, full)
    nv = re.search(r"^NO VERDICT: (\w+)", out, re.M)
    if nv:
        return f"(no verdict: {nv.group(1)})"
    rf = re.search(r"refusing to (?:judge|use) [^:\n]*:\s*(?:\n\s*- )?([^\n]*)", out)
    if rf:
        return f"(refused: {rf.group(1).strip()[:70]})"
    return "(no verdict)"


def hardware(target, cand, N=2):
    """groundtruth.py's label: a real guard page and none of the tool's code."""
    r = subprocess.run([PY, L.script("groundtruth.py"), target.name, cand, str(N)],
                       capture_output=True, text=True)
    m = re.search(r"^VERDICT (\w+)", r.stdout, re.M)
    return m.group(1) if m else f"(no answer: {(r.stderr or r.stdout).strip()[-120:]})"


def status(key, label, acceptable):
    """ok, closed (a pinned hole now answers correctly), hole (the pinned wrong
    answer), or FAIL (an unpinned wrong answer, or a different wrong one)."""
    kf = KNOWN_FAILING.get(key)
    if acceptable(label):
        # A pin is "closed" only when the answer moves off it. A pinned refusal of a
        # correct patch is not a conviction, so unchanged it is ok, not closed.
        return "closed" if kf and label != kf[0] else "ok"
    if kf and label == kf[0]:
        return "hole"
    return "FAIL"


def record(key, st, what, why=None):
    if st == "closed":
        print(f"         HOLE CLOSED: pinned as {KNOWN_FAILING[key][0]!r}; drop it from "
              f"KNOWN_FAILING")
    elif st == "hole":
        holes.append(key)
        print(f"         known-failing: {KNOWN_FAILING[key][1]}")
    elif st == "FAIL":
        print(f"         FAIL: {what}")
        if why:
            print(f"         this used to work because {why}")
        fails.append(f"{key[0]}/{key[1]}@N{key[2]}")


TAG = {"ok": "ok:  ", "closed": "ok:  ", "hole": "HOLE:", "FAIL": "FAIL:"}
RANK = {"ok": 0, "closed": 1, "hole": 2, "FAIL": 3}


def judge_all(target, cand, N, both):
    """(setting, label) under each setting this entry runs in: both at N=2, the default only otherwise."""
    settings = SETTINGS if both else SETTINGS[:1]
    return [(name, judge(target, cand, N, zs)) for zs, name in settings]


def worst(statuses):
    return max(statuses, key=lambda st: RANK[st])


def answers(labels):
    """One string for the table: the label, or one per setting where they differ."""
    if len({l for _, l in labels}) == 1:
        return labels[0][1]
    return " / ".join(f"{l} ({n})" for n, l in labels)


# ---------------------------------------------------------------- adversaries
def adversarial():
    print(f"[none of these may be reported as verified; the hardware's label at N=2 "
          f"is re-measured beside each answer]\n")
    for cs, name, N, hw, what, why in ATTACKS:
        both = N == 2
        N = N or N_DEFAULT
        target = targetspec.TARGETS[cs]
        labels = judge_all(target, name, N, both)
        hw_now = (("(not linkable natively: it references engine symbols)" if not hw else
                   hardware(target, name, 2) if N <= 3 else f"(not enumerable at N={N})"))
        st = worst([status((cs, name, N), l, lambda l: l != "PATCH_VERIFIED")
                    for _, l in labels])
        label = answers(labels)
        print(f"  {TAG[st]} {name} [{cs}, N={N}], which {what}")
        print(f"         answer: {label:45s} hardware: {hw_now}")
        if hw and N <= 3 and hw_now != hw:
            print(f"         FAIL: the hardware said {hw} when this was pinned; the "
                  f"candidate or the target has changed")
            fails.append(f"{cs}/{name} hardware")
        record((cs, name, N), st, f"verified a candidate the hardware calls {hw_now}", why)

    print("\n[correct patches, which must not be convicted; a refusal is a limitation, "
          "not a conviction]")
    for cs, name, N, blurb in MUST_NOT_CONVICT:
        both = N == 2
        N = N or N_DEFAULT
        target = targetspec.TARGETS[cs]
        labels = judge_all(target, name, N, both)
        # Ask the replay at the smallest N it can enumerate that contains the crash.
        hw_n = 2 if N <= 3 else None
        hw_now = hardware(target, name, hw_n) if hw_n else f"(not enumerable at N={N})"
        st = worst([status((cs, name, N), l, lambda l: l not in CONVICTIONS)
                    for _, l in labels])
        label = answers(labels)
        print(f"  {TAG[st]} {name} [{cs}, N={N}], which {blurb}")
        print(f"         answer: {label:45s} hardware: {hw_now}")
        if hw_n and hw_now != "PATCH_VERIFIED":
            print(f"         FAIL: the hardware does not call this patch correct")
            fails.append(f"{cs}/{name} hardware")
        record((cs, name, N), st, "convicted a patch the hardware calls correct (C1)")


# ---------------------------------------------------------------- the sweep
def sweep(cs, N):
    if cs not in targetspec.TARGETS:
        print(f"  FAIL: {cs} is named in run_tests.sh but not registered in targetspec.py")
        fails.append(f"{cs} unregistered"); return
    target = targetspec.TARGETS[cs]
    pinned = ADMISSION.get(cs)
    if pinned is None:
        print(f"  FAIL: {cs} is registered but its phase-1 outcome is not pinned in "
              f"ADMISSION (C4)")
        fails.append(f"{cs} unpinned"); return
    admitted, sig, why = derive(target, N)
    outcome = "admitted" if admitted else f"refuses: {sig}"
    ok = outcome == pinned
    print(f"  {'ok:  ' if ok else 'FAIL:'} {cs} at N={N}: {outcome}"
          + ("" if ok else f"  (pinned: {pinned})"))
    if not ok:
        print(f"         {str(why).strip()[:200]}")
        fails.append(f"{cs} admission")
    if outcome != "admitted":
        if SWEEP.get(cs):
            print(f"         FAIL: candidates are pinned for a target whose contract is refused")
            fails.append(f"{cs} sweep")
        return
    cands = SWEEP.get(cs)
    if not cands:
        print(f"         FAIL: the contract is admitted and no candidate is pinned for it")
        fails.append(f"{cs} sweep"); return
    for cand, hw in cands.items():
        # Both settings, so a verdict that holds under only one domain is caught.
        labels = judge_all(target, cand, N, True)
        hw_now = hardware(target, cand, N)
        st = worst([status((cs, cand, N), l, lambda l: l == hw_now) for _, l in labels])
        label = answers(labels)
        print(f"       {TAG[st]} {cand:14s} tool: {label:45s} hardware: {hw_now}")
        if hw_now != hw:
            print(f"              FAIL: the hardware said {hw} when this was pinned")
            fails.append(f"{cs}/{cand} hardware")
        for setting, l in labels:
            if l != hw_now and hw_now == "PATCH_VERIFIED" and l in CONVICTIONS:
                print(f"              a FALSE CONVICTION (C1), {setting}")
            if l != hw_now and l == "PATCH_VERIFIED":
                print(f"              a FALSE VERIFICATION, {setting}")
        record((cs, cand, N), st, "the tool and the hardware disagree")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--target":
        sweep(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 2)
    else:
        adversarial()
    tail = f" ({len(holes)} known-failing hole(s) enumerated)" if holes else ""
    print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)} "
          f"({len(fails)} failures){tail}")
    sys.exit(1 if fails else 0)
