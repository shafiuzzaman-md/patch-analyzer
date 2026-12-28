#!/usr/bin/env python3
"""escalate.py -- re-judge a negative verdict one frame up, entering at the target's caller.
The contract is re-derived for the caller's entry. The finding survives, is caller-impossible,
or the bug is not reachable through that caller.

Usage: escalate.py [candidate] [N]      (VP_TARGET selects the target)
"""
from __future__ import annotations
import os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
import targetspec, contract as contract_mod, engine          # noqa: E402
import classify as C                                       # noqa: E402

# The classes a negative verdict rests on. If every one of them is empty at the
# frame above, the finding it carried does not reach that far.
NEGATIVE = {C.STILL_CRASHES: ("candidate_violates_bound",),
            C.FIXES_BUT_CHANGES: ("candidate_violates_bound", "effects_differ")}


def resting(counts, classes):
    """The paths a finding rests on, by class, empty classes left out."""
    return {c: counts[c] for c in classes if counts.get(c)}


def judge(target, harness, cand_c, N, work, extra=(), max_time=900):
    """Derive the contract at this frame and judge the candidate against it."""
    c, facts, paths, notes = contract_mod.derive(target, harness, N, work,
                                                 max_time=max_time,
                                                 extra_sources=extra, caller_frame=bool(extra))
    if not c["admitted"]:
        return c, None, {}, {}
    linked, info = engine.build_diff(target, harness, cand_c, N,
                                    os.path.join(work, "diff"), extra_sources=extra)
    f2, paths2, notes2 = engine.run_klee(linked, os.path.join(work, "diff", "kleeout"),
                                        max_time=max_time, fn=target.function)
    counts = {}
    for p in paths2:
        n = C.CLASS_NAME[C.classify(p)]
        counts[n] = counts.get(n, 0) + 1
    run_violation = any(p.viol_v for p in paths2)
    # The same list run.py builds, so a finding at the caller is blocked for the
    # same reasons as one at the frame below it.
    violation_lost = (c["violation"]["present"] and not run_violation and f2["exploration_completed"]
                   and not any(not p.v_ran for p in paths2))
    v = C.decide(paths2, violation_present=c["violation"]["present"] and run_violation,
                 exploration_completed=f2["exploration_completed"],
                 path_loss=f2["path_loss"] or bool(notes2["unattributed"]),
                 input_value_pinned=bool(notes2.get("pinned")),
                 domain_counted=bool(c["domain"].get("counted", True)),
                 blocked=engine.blocking_signals(info, notes2, violation_lost))
    return c, v, counts, {"facts": f2, "notes": notes2, "info": info,
                          "outdir": os.path.join(work, "diff", "kleeout")}


def _why(w):
    """Why a run was not exhaustive, since that decides what its silence means."""
    if not w:
        return
    f, n = w["facts"], w["notes"]
    bits = []
    if not f["exploration_completed"]:
        bits.append("exploration partial: " + "; ".join(f["reasons"]))
    if f["path_loss"]:
        bits.append("paths were lost")
    if n["unattributed"]:
        bits.append(f"{n['unattributed']} path(s) attributable to neither version")
    if n.get("not_called"):
        print(f"    note: on {n['not_called']} path(s) the caller never called down")
    if n["unsound"]:
        bits.append(engine.unsound_detail(n))
    for b in bits:
        print(f"    note: {b}")


def main():
    cand = sys.argv[1] if len(sys.argv) > 1 else "overbroad"
    N = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    target = targetspec.TARGETS[targetspec.default_target()]
    if not target.caller:
        sys.exit(f"target {target.name} names no caller; nothing to escalate to.")
    root = os.path.join(L.WORK, f"esc_{target.name}_{cand}_N{N}")
    t0 = time.time()

    print(f"target {target.name}, candidate {cand}, domain = all {N}-byte inputs\n")

    print(f"frame 0: entering at {target.function} itself")
    h0 = target.path("harness_reference.c")
    c0, v0, k0, w0 = judge(target, h0, target.path(cand + (os.path.splitext(target.vulnerable)[1] or ".c")), N,
                           os.path.join(root, "frame0"))
    if v0 is None:
        sys.exit("  the contract at frame 0 was not admitted; nothing to judge.")
    print(f"  domain {c0['domain']['paths']} paths, violation on {c0['violation']['paths']}")
    print(f"  classes {k0}")
    if isinstance(v0, C.Feedback):
        print(f"  NO VERDICT {v0.signal}  ({v0.detail})")
        _why(w0)
        print(f"\nnothing to escalate: frame 0 reached no verdict, so there is no "
              f"finding to re-ask one frame up.")
        return 0
    print(f"  VERDICT {v0.label}  [{v0.completeness}]")
    _why(w0)

    if v0.label not in NEGATIVE:
        print(f"\nnothing to escalate: the verdict at frame 0 is not a finding.")
        return 0
    classes = NEGATIVE[v0.label]
    rest0 = resting(k0, classes)
    print(f"  the finding rests on {sum(rest0.values())} path(s), by class {rest0}")

    print(f"\nframe 1: entering at {target.caller_function}, which calls it")
    h1 = target.path(target.caller_harness)
    c1, v1, k1, w1 = judge(target, h1, target.path(cand + (os.path.splitext(target.vulnerable)[1] or ".c")), N,
                           os.path.join(root, "frame1"),
                           extra=(target.path(target.caller),))
    if v1 is None:
        print(f"  the contract at frame 1 was not admitted: "
              f"violation {c1['violation']['present']}, "
              f"exploration completed {c1['domain']['exploration_completed']}")
        print(f"\nRESULT: the reported bug is not reachable through {target.caller_function}, "
              f"so nothing can be verified at this frame.")
        return 0
    print(f"  domain {c1['domain']['paths']} paths, violation on {c1['violation']['paths']}")
    print(f"  classes {k1}")
    if isinstance(v1, C.Feedback):
        print(f"  NO VERDICT {v1.signal}  ({v1.detail})")
        _why(w1)
        print(f"\n  the finding cannot be re-asked here: the run at this frame "
              f"reached no verdict, and caller-impossible is claimed only from an "
              f"exhaustive run that did.")
        return 0
    print(f"  VERDICT {v1.label}  [{v1.completeness}]")
    _why(w1)

    rest1 = resting(k1, classes)
    survived = sum(rest1.values())
    print()
    if survived:
        print(f"RESULT: the finding SURVIVES one frame up. {survived} path(s), by class "
              f"{rest1}, remain when the program is entered at {target.caller_function}, so a "
              f"real caller can reach it.")
    elif v1.completeness != C.EXHAUSTIVE:
        print(f"RESULT: NOT OBSERVED at frame 1, but the exploration there was "
              f"{v1.completeness}, so this is not evidence that the finding is "
              f"unreachable. An incomplete search that did not see something has "
              f"not shown it cannot happen.")
    else:
        print(f"RESULT: CALLER_IMPOSSIBLE. The finding is real about {target.function} but "
              f"no state reaching it through {target.caller_function} exhibits it: "
              f"no path of class {' or '.join(classes)} at frame 1, against "
              f"{rest0} at frame 0.")
        print(f"        The frame-0 verdict {v0.label} therefore does not describe how "
              f"the program behaves, only how the function does when called directly.")
    print(f"\n({time.time()-t0:.1f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
