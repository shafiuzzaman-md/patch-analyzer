"""Turn the measured paths of one run into a verdict, or into feedback."""
from __future__ import annotations
import re
from dataclasses import dataclass, field

import signals as SIG
from verdicts import canonical, concludes_from_absence, is_verdict   # noqa: F401 (re-exported)
from verdicts import (FIXES_BUT_CHANGES, STILL_CRASHES,
                      PATCH_VERIFIED,
                      ALL as VERDICT_LABELS)

# PARTIAL describes the EXPLORATION, apart from the verdict "Incomplete fix", a statement about the patch.
EXHAUSTIVE, INCOMPLETE = "EXHAUSTIVE", "PARTIAL"
# A verdict from concrete execution of n inputs where the exploration stopped at its limit (concrete_bound.py)
BOUNDED = "BOUNDED"


def bounded(n):
    return f"{BOUNDED}_{int(n)}"


def is_bounded(completeness):
    return bool(re.fullmatch(BOUNDED + r"_\d+", completeness or ""))

# The path classes. classify() assigns exactly one, in the order below.
CANDIDATE_VIOLATES_BOUND = 0   # the candidate itself read past the declared bound
CRASH_REMOVED            = 1   # the vulnerable version read past it here, the candidate did not
EFFECTS_DIFFER           = 2   # both stayed in bounds, changed code ran, observations differ
UNEXPLAINED_DIFFERENCE   = 3   # the versions differ, at the bound or in the effects, although no changed block ran
EFFECTS_AGREE            = 4   # both stayed in bounds, changed code ran, observations agree
PATCH_NOT_REACHED        = None  # no changed block ran, and the observations agree

CLASS_NAME = {
    CANDIDATE_VIOLATES_BOUND: "candidate_violates_bound",
    CRASH_REMOVED:            "crash_removed",
    EFFECTS_DIFFER:           "effects_differ",
    UNEXPLAINED_DIFFERENCE:   "unexplained_difference",
    EFFECTS_AGREE:            "effects_agree",
    PATCH_NOT_REACHED:        "patch_not_reached",
}
ALL_CLASSES = (CANDIDATE_VIOLATES_BOUND, CRASH_REMOVED, EFFECTS_DIFFER,
               UNEXPLAINED_DIFFERENCE, EFFECTS_AGREE, PATCH_NOT_REACHED)


@dataclass(frozen=True)
class Path:
    """What was measured on one terminated path."""
    hit: bool            # a changed block ran, in either version
    viol_v: bool         # the vulnerable version read past the declared bound
    viol_p: bool         # the candidate read past the declared bound
    eq: bool             # the two versions' observable effects agree
    v_ran: bool = True   # the vulnerable version ran on this path, so viol_v and eq are measured
    ktest: str = ""      # the witness input for this path
    hv: tuple = ()       # the havoc values read on it, (variant + 1, flags, key) (havoc.reads)
    cov: str = ""        # this path's OWN coverage bitmap as hex, "" where the path wrote none. The
                         # engine ORs these into one record; the partition needs them apart, since a path that
                         # ran no changed block is what the staged analysis carries over without re-running.
    viol_w: "bool | None" = None  # where the candidate's fault ended the path before the vulnerable version ran,
                                  # whether that version, replayed alone on the path's witness, fails M.
                                  # v_ran stays clear, so the count still splits the path by the vulnerable
                                  # version's own run (count.split_by_spec); only decide reads this

    def __post_init__(self):
        if not self.v_ran and not self.viol_p:
            raise ValueError("the vulnerable version did not run and the candidate "
                             "did not violate: nothing on this path was measured")
        if not self.v_ran and (self.viol_v or self.eq):
            raise ValueError("the vulnerable version did not run, so nothing was "
                             "measured about its bound or its effects")

    @property
    def regression(self) -> bool:
        """The candidate read past the bound where the vulnerable version was measured clean."""
        return self.v_ran and self.viol_p and not self.viol_v


def classify(p: Path):
    """Place one path in exactly one class, first rule wins."""
    if p.viol_p:                      return CANDIDATE_VIOLATES_BOUND
    if p.hit and p.viol_v:            return CRASH_REMOVED
    if p.hit and not p.eq:            return EFFECTS_DIFFER
    if not p.hit and (p.viol_v or not p.eq): return UNEXPLAINED_DIFFERENCE
    if p.hit and p.eq:                return EFFECTS_AGREE
    return PATCH_NOT_REACHED


@dataclass
class Feedback:
    """An inadequate experiment, named by a signal. Claims nothing about the patch."""
    signal: str
    detail: str = ""
    counts: dict = field(default_factory=dict)
    witness: str = ""
    completeness: str = ""

    def __post_init__(self):
        if self.signal not in SIG.ALL:
            raise ValueError(f"{self.signal} is not in the vocabulary")

    @property
    def text(self) -> str:
        return SIG.text(self.signal)

    def to_dict(self):
        """The whole record, for the engine; never what the agent sees."""
        return {"signal": self.signal, "detail": self.detail,
                "agent_visible": SIG.agent_visible(self.signal),
                "recheckable": self.signal in SIG.RECHECKABLE,
                "completeness": self.completeness, "counts": self.counts,
                "witness": self.witness}

@dataclass
class Verdict:
    label: str                         # always one of the three; never None
    completeness: str
    reason: str = ""
    counts: dict = field(default_factory=dict)
    witness: str = ""
    flags: list = field(default_factory=list)

    def __post_init__(self):
        if self.label not in VERDICT_LABELS:
            raise ValueError(f"{self.label!r} is not a verdict")
        if self.completeness not in (EXHAUSTIVE, INCOMPLETE) and not is_bounded(self.completeness):
            raise ValueError(f"{self.completeness!r} is not a completeness")

    def to_dict(self):
        return {"verdict": self.label,
                "completeness": self.completeness, "reason": self.reason,
                "counts": self.counts, "witness": self.witness, "flags": self.flags}


def add_flag(v, name):
    """Add a flag to a verdict. An inadequate experiment carries no flags, so this is a no-op on a
    Feedback: the run that produced it claims nothing about the patch for a flag to qualify."""
    if isinstance(v, Verdict) and name not in v.flags:
        v.flags = list(v.flags) + [name]
    return v


def poc_denies(ppoc) -> bool:
    """The PoC ran on the candidate in the program's own image and did not reproduce the report."""
    return bool(ppoc) and ppoc.get("status") == "ok" and not ppoc.get("reproduced")


def local_resized(v, resized):
    """Feedback LOCAL_OBJECT_RESIZED in place of verdict v where the candidate declares the local
    the engine's object stands for with another size (local_rewrite.resized): M is measured on
    the vulnerable module's object, so it cannot judge the candidate's own."""
    if not isinstance(v, Verdict) or not resized:
        return v
    n, dv, dc = resized
    return Feedback("LOCAL_OBJECT_RESIZED",
                    f"the candidate declares {n}{dc}, the vulnerable module {n}{dv}; the engine's "
                    f"object is the vulnerable one's", dict(v.counts), v.witness, v.completeness)


def poc_contradiction(v, ppoc, replay):
    """v, unless it is STILL CRASHES while the concrete PoC run on the candidate (ppoc) does
    not reproduce and the harness replayed on the PoC's input with the candidate (replay,
    contract.crash_witness) still violates: then the harness is wrong, POC_CONTRADICTS."""
    if not isinstance(v, Verdict) or v.label != STILL_CRASHES or not poc_denies(ppoc):
        return v
    if not replay or not replay.get("ran") or replay.get("excluded"):
        return v
    if not (replay.get("declared") or replay.get("faulted")):
        return v                       # the harness agrees on the PoC: it crashes on another input
    how = ("the bound fires" if replay.get("declared") else "the guard page faults") \
        + (f" at line {replay['at_line']}" if replay.get("at_line") else "")
    return Feedback("POC_CONTRADICTS",
                    f"the harness with the candidate on the reported input: {how}; the PoC on "
                    f"the candidate in the program's image: "
                    + (f"another error ({ppoc.get('kind')})" if ppoc.get("crashed") else "no error"),
                    dict(v.counts), v.witness, v.completeness)


def witness_still(v, replay):
    """v, unless it is EXPLORATION_PARTIAL and the contract's violating input, replayed through
    the harness with the candidate (replay, contract.crash_witness), still reads past the
    declared bound inside the domain: a concrete input the vulnerable version also violates on,
    so STILL CRASHES [PARTIAL] whatever the cut-short exploration did not reach."""
    if not isinstance(v, Feedback) or v.signal != "EXPLORATION_PARTIAL":
        return v
    if not replay or not replay.get("ran") or replay.get("excluded") or not replay.get("declared"):
        return v
    return Verdict(STILL_CRASHES, INCOMPLETE,
                   "the exploration stopped at its limit, and the contract's violating input "
                   "still reads past the declared bound on the candidate",
                   dict(v.counts), bytes(replay.get("input") or []).hex(), ["WITNESS_REPLAY"])


def decide(paths, *, violation_present: bool, exploration_completed: bool,
           path_loss: bool = False, input_value_pinned: bool = False,
           domain_counted: bool = True, domain_blind: bool = False,
           blocked=()) -> "Verdict | Feedback":
    """Turn the class counts into one verdict, or into feedback naming an inadequacy.

    violation_present     the reported bug was reproduced in this domain
    exploration_completed  the exploration ran to its own end, not to a limit
    path_loss          paths went missing, so part of the domain was not measured
    input_value_pinned the harness fixed an input byte, narrowing the domain
    domain_counted     the harness's admission was counted, not sampled
    domain_blind       something the changed code reads was measured concrete at the
                       call, so this comparison could not see the change on it
    blocked            (signal, detail) reasons the two versions cannot be compared
    """
    # An unattributed path is one neither version accounts for, so its inputs are uncounted,
    # exactly as an unexplored path's are. It reaches here as path_loss as well, which takes the
    # completeness to INCOMPLETE, so the verdict over the other paths stands.
    # A replayed call whose recorded
    # write extends past the recorded object it lands in loses its path the same way, neither applied
    # nor skipped. A run whose paths are all uncounted
    # still ends in feedback below, since then no class has a count.
    UNCOUNTED_SIGNALS = ("PATHS_UNATTRIBUTED", "REPLAY_WRITE_PAST_RECORD", "REPLAY_ARG_MISMATCH")
    uncounted = [b for b in blocked if b[0] in UNCOUNTED_SIGNALS]
    blocked = [b for b in blocked if b[0] not in UNCOUNTED_SIGNALS]
    counts = {CLASS_NAME[k]: 0 for k in ALL_CLASSES}
    first = {}
    # The first violating path the vulnerable version also ran. Only such a path witnesses a crash
    # that REMAINS, which is what the STILL CRASHES label claims.
    first_viol_attr = ""
    n_regression = n_v_missing = n_v_witness = 0
    # Violations, split by what the vulnerable version did on the same path.
    viol_known_new = viol_unmeasured = 0
    for p in paths:
        cls = classify(p)
        name = CLASS_NAME[cls]
        counts[name] += 1
        # unmeasured in the run, read on the witness: introduced where the replay passes
        new_w = not p.v_ran and p.viol_p and p.viol_w is False
        if p.regression or new_w:
            n_regression += 1
        if not p.v_ran:
            n_v_missing += 1
            if p.viol_w is not None:
                n_v_witness += 1
        if cls == CANDIDATE_VIOLATES_BOUND:
            if not p.v_ran and p.viol_w is None:
                viol_unmeasured += 1
            else:
                if not first_viol_attr and p.ktest:
                    first_viol_attr = p.ktest
                if p.regression or new_w:
                    viol_known_new += 1
        if p.ktest and name not in first:      # the first witnessed path, not the first path
            first[name] = p.ktest
    counts["regression"] = n_regression
    counts["vulnerable_not_run"] = n_v_missing

    completeness = (EXHAUSTIVE if (exploration_completed and not path_loss and not input_value_pinned
                                   and domain_counted)
                    else INCOMPLETE)
    flags = []
    if n_regression:        flags.append("REGRESSION")
    if input_value_pinned:  flags.append("INPUT_VALUE_PINNED")
    if not domain_counted:  flags.append("DOMAIN_SAMPLED")
    if n_v_missing:         flags.append("VULNERABLE_NOT_RUN")
    if n_v_witness:         flags.append("VULNERABLE_ON_WITNESS")
    if domain_blind:        flags.append("DOMAIN_BLIND")
    for _u, _ in uncounted:  flags.append("PATHS_UNCOUNTED" if _u == "PATHS_UNATTRIBUTED" else _u)

    def V(label, reason="", witness=""):   # each verdict owns its counts and flags
        return Verdict(label, completeness, reason, dict(counts), witness, list(flags))

    def F(signal, detail="", witness=""):
        return Feedback(signal, detail, counts, witness, completeness)


    # ---- fixed precedence, most serious finding first ---------------------
    # A difference where nothing changed means the diff or the capture is wrong.
    if counts["unexplained_difference"]:
        if blocked:
            return F(*blocked[0])
        return F("MEASUREMENT_INCONSISTENT",
                 f"the two versions differ on {counts['unexplained_difference']} path(s) "
                 f"where no changed block ran",
                 first.get("unexplained_difference", ""))
    # Convict on the violation alone; refining it needs the vulnerable window.
    if counts["candidate_violates_bound"]:
        all_new = (viol_known_new == counts["candidate_violates_bound"]
                   and counts["crash_removed"] and not blocked)
        if not all_new:
            # The vulnerable version ran on no violating path, and crashes were seen removed: nothing
            # tells a crash that REMAINS from one the candidate INTRODUCED, so no verdict is given.
            # Where nothing was removed the violation convicts (classify_test).
            if (counts["candidate_violates_bound"]
                    and viol_unmeasured == counts["candidate_violates_bound"]
                    and counts["crash_removed"]):
                return F("VIOLATION_NOT_ATTRIBUTABLE",
                         f"the candidate reads past the bound on "
                         f"{counts['candidate_violates_bound']} path(s) and the vulnerable version "
                         f"ran on none of them, so on no path was it measured whether the crash "
                         f"remains or is introduced, while {counts['crash_removed']} crash(es) "
                         f"were seen removed",
                         first.get("candidate_violates_bound", ""))
            # Name where the split was unmeasured; the impact table files those
            # inputs under `remaining` (count.cell_of).
            if viol_unmeasured:
                why = (f"on {viol_unmeasured} of {counts['candidate_violates_bound']} "
                       f"violating path(s) the vulnerable version never ran, so whether "
                       f"the crash is new or remaining was not measured")
            elif not counts["crash_removed"]:
                why = ("no crash was seen removed, so the violation stands as it is "
                       "and is not refined into a behaviour change")
            elif blocked and viol_known_new == counts["candidate_violates_bound"]:
                why = (f"every violation is one the vulnerable version did not commit, "
                       f"but {blocked[0][0]} stops the two windows being compared, so "
                       f"that reading is not available")
            else:
                persistent = counts["candidate_violates_bound"] - viol_known_new
                why = (f"the candidate still reads past the bound on {persistent} of "
                       f"{counts['candidate_violates_bound']} violating path(s) where the "
                       f"vulnerable version also did")
            return V(STILL_CRASHES, why,
                     first_viol_attr or first.get("candidate_violates_bound", ""))
        return V(FIXES_BUT_CHANGES,
                 f"the candidate reads past the bound on "
                 f"{counts['candidate_violates_bound']} path(s), none of which the "
                 f"vulnerable version crashed on",
                 first.get("candidate_violates_bound", ""))
    # Only the bound violation above outranks a blocked comparison; the rules below rest on it.
    if blocked:
        return F(*blocked[0])
    # The label asserts a crash was fixed, so one has to have been seen fixed.
    if counts["effects_differ"] and counts["crash_removed"]:
        return V(FIXES_BUT_CHANGES, witness=first.get("effects_differ", ""))
    # Everything below concludes from an absence, evidence only once exploration finished.
    if not counts["crash_removed"]:
        if not exploration_completed:
            return F("EXPLORATION_PARTIAL", "no path where the vulnerable version read past "
                     "the declared bound and a changed block ran was reached before "
                     "the exploration stopped")
        if uncounted:
            # the violating paths may be among the ones no version accounts for: their cause, not an absence
            return F(*uncounted[0])
        # The contract says the bug triggers, so a run that reaches no such path lost it.
        return F("VIOLATION_LOST",
                 "no path where the vulnerable version read past the declared bound "
                 "and a changed block ran")
    # from here the patch removed a crash and nothing contradicts it
    if not violation_present:
        return F("MEASUREMENT_INCONSISTENT",
                 "a crash was seen removed although the violation the contract recorded "
                 "was not reproduced on any path")
    if counts["effects_agree"]:
        return V(PATCH_VERIFIED)
    if not exploration_completed:
        return F("EXPLORATION_PARTIAL", "no clean path reached the changed code before the "
                 "exploration stopped")
    v = V(PATCH_VERIFIED, "uncovered: no clean path reached the changed code")
    v.flags = flags + ["UNCOVERED"]
    return v
