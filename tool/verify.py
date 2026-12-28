#!/usr/bin/env python3
"""verify.py

Runs the phases in order as separate processes (counting needs its own interpreter
for z3) and reports once.

    verify.py --target strntol --candidate patched --n 3
    verify.py --target strntol --candidate halffix --n 2 --count

Exit status: 0 a verdict was reached; 2 feedback instead of a verdict (a refused
contract, a signal from the differential run, or NO RESULT when the count contradicts
it); 1 the tool could not run (no candidate file, no counting interpreter, a refusal
to judge, or a child that died, whose traceback is shown; a counter that died leaves
the verification output standing and the impact output failed).
"""
from __future__ import annotations
import argparse, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "common")); import vp_layout as L  # noqa: E402
import targetspec, signals as SIG                             # noqa: E402
import verdicts as VD                                        # noqa: E402
from classify import EXHAUSTIVE, INCOMPLETE                  # noqa: E402
from verdicts import STILL_CRASHES, FIXES_BUT_CHANGES, PATCH_VERIFIED  # noqa: E402
import contract as contract_mod                             # noqa: E402


def load_json(path):
    with open(path) as fh:
        return json.load(fh)


def recapture_wider(target, impact_rules):
    """Re-carve the vulnerable pre-state with the vulnerability's criteria plus the given
    impact rules, so the comparison carve holds every object the candidates reach.
    The criteria still come from the vulnerable program; the impact rules only add
    carved objects, not claims, so the contract's claim stays patch-blind. Best-effort: True
    on a fresh carve, False when the image, the carve or its criteria are unavailable."""
    cpath = os.path.join(target.directory, "carve.json")
    if not os.path.exists(cpath):
        return False
    try:
        criteria = load_json(cpath).get("criteria")
    except ValueError:
        return False
    if criteria is None:                 # the carve was not criteria-directed; nothing to widen
        return False
    try:
        sys.path.insert(0, L.CONTRACT_SYNTHESIS)
        import capture, carvecrit
        union = carvecrit.dedup(list(criteria) + list(impact_rules or []))
        crash = os.path.join(target.directory, "task", "crash.txt")
        report_text = open(crash).read() if os.path.exists(crash) else None
        res = capture.capture_into(target.directory, target.name, function=target.function,
                                   report_text=report_text, targets=targetspec.TARGETS_DIR,
                                   remote=os.environ.get("VP_CARVE_REMOTE"), rules=union)
        return res.get("status") == "ok"
    except Exception as e:
        print(f"[1'] the carve could not be widened ({str(e)[:140]})")
        return False


def recapture_extent(target):
    """Re-carve the vulnerable pre-state under the criteria the carve was taken with, so the
    probe evaluates allocator.json's expressions (CARVE_NEEDS_EXTENT). Best-effort: True on a
    fresh carve, False when the image or the carve is unavailable."""
    try:
        criteria = load_json(os.path.join(target.directory, "carve.json")).get("criteria")
    except (OSError, ValueError):
        return False
    try:
        sys.path.insert(0, L.CONTRACT_SYNTHESIS)
        import capture
        crash = os.path.join(target.directory, "task", "crash.txt")
        report_text = open(crash).read() if os.path.exists(crash) else None
        res = capture.capture_into(target.directory, target.name, function=target.function,
                                   report_text=report_text, targets=targetspec.TARGETS_DIR,
                                   remote=os.environ.get("VP_CARVE_REMOTE"), rules=criteria)
        return res.get("status") == "ok"
    except Exception as e:
        print(f"[1'] the carve could not be taken again ({str(e)[:140]})")
        return False


# How often one run captures again for allocator.json: its first answer, and one after a refusal.
EXTENT_RECAPTURES = 2


def _has_z3(p):
    """(True, "") if p is an executable interpreter with z3, else (False, why)."""
    try:
        r = subprocess.run([p, "-c", "import z3"], capture_output=True, text=True)
    except OSError as e:
        return False, e.strerror or str(e)
    if r.returncode != 0:
        return False, (r.stderr.strip().splitlines() or ["import z3 failed"])[-1]
    return True, ""


def counting_python():
    """(interpreter, None) or (None, why). Named here so the report can say why not.

    VP_PYTHON, when set, is the answer or the reason: an interpreter the caller
    named and that does not work is reported, not silently replaced by another.
    A missing executable is a reason like any other, not a traceback.
    """
    named = os.environ.get("VP_PYTHON")
    if named:
        ok, why = _has_z3(named)
        return (named, None) if ok else (None, f"VP_PYTHON={named}: {why}")
    tried = []
    for p in (os.path.join(L.SRC, ".venv-count", "bin", "python"), sys.executable):
        ok, why = _has_z3(p)
        if ok:
            return p, None
        tried.append(f"{p} ({why})")
    return None, "no interpreter with z3; tried " + ", ".join(tried) + ". Set VP_PYTHON to one"


def run(cmd, env, echo=True):
    """Run a phase. Its stdout is the report and is echoed; its stderr is where a
    refusal (sys.exit with a message) or a traceback lands, and the caller decides
    what to do with it, because the two mean different things."""
    p = subprocess.run(cmd, cwd=HERE, env=env, capture_output=True, text=True)
    if echo:
        sys.stdout.write(p.stdout)
    return p


def contract_refusal(c):
    """The signal a refused contract records, or derives it for one that
    records none. (signal, detail); signal None if it cannot be named."""
    rec = c.get("refusal") or {}
    if rec.get("signal"):
        return rec["signal"], rec.get("detail", "")
    from synthesize import diagnose_contract               # noqa: E402
    return diagnose_contract(c)


# What run.py says, on stderr with exit 1, when it declines to judge. Each is a
# named reason and none is a defect of the driver, so each is reported as what it
# is. A traceback matches none of these and is reported as a defect, with its text.
_REFUSAL = re.compile(r"^(refusing to (?:judge|use) .*|the contract was rejected.*|"
                      r"no contract for N=.*)$", re.M)


def run_refusal(p):
    """The first refusal line in a run.py result, or None."""
    m = _REFUSAL.search(p.stderr or "") or _REFUSAL.search(p.stdout or "")
    return m.group(1).strip() if m else None


def count_outcome(p4):
    """What the count did: ("contradicted", signal), ("failed", why), ("partial", detail) or ("ok", None).

    count.py reports a count it cannot stand behind as a NO IMPACT signal on
    stdout. A non-zero exit without one, or an exit with no cells line, is a
    crash, and a crash is not a count: the verdict it was asked to quantify is
    not reported as if it had been.
    """
    m = re.search(r"^NO IMPACT: (\w+)", p4.stdout or "", re.M)
    if m:
        return "contradicted", m.group(1)
    cells = re.search(r"^cells ", p4.stdout or "", re.M)
    if p4.returncode != 0 or not cells:
        return "failed", (f"count.py exited {p4.returncode} and printed "
                          f"{'a' if cells else 'no'} cells line")
    m = re.search(r"^(COUNT_BUDGET_EXHAUSTED|COUNT_INCOMPLETE): (.+)$", p4.stdout or "", re.M)
    if m:
        return "partial", f"{m.group(1)}: {m.group(2)}"
    return "ok", None


def _sha16(path):
    import hashlib
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:16]


def candidate_no_build(target, cand):
    """The first build error where the candidate's program did not build in the program's image (the PoC on the
    candidate, patched_poc_<cand>.json, or its own capture, own_harness.own_dir) while the vulnerable program's
    own run built (own_harness.build_failure: otherwise the failure is not the candidate's), else ""."""
    def status(p):
        try:
            return load_json(p) or {}
        except (OSError, ValueError):
            return {}
    if status(os.path.join(target.directory, "own__vul_again", "own_capture.json")).get("status") == "no-build":
        return ""
    for p in (os.path.join(target.directory, f"patched_poc_{cand}.json"),
              os.path.join(target.directory, f"own_{cand}", "own_capture.json")):
        st = status(p)
        if st.get("status") == "no-build":
            return str(st.get("reason") or "").strip() or "the build failed"
    return ""


HELD_RULE_VERSION = 4          # extend.HELD_RULE_VERSION (extend.py is run as a script, not imported here)


def impact_contract(target, n, cands, env, own=None):
    """The contract a candidate is judged on: the admitted C_vul at length n extended once (extend.py) with the
    bytes the changes of `cands` decide on, reused while C_vul and every candidate it was built from are as it
    recorded. Judging passes one candidate and its own key, so this is that candidate's own contract and C_vul is
    the part they share; several candidates would give the union over them, which judging does not use. The contract
    dict, admitted or refused."""
    cp, vp = contract_mod.impact_contract_path(target, n, own), contract_mod.contract_path(target, n)
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    c = None
    if os.path.exists(cp):
        try:
            c = load_json(cp)
        except ValueError:
            c = None
    rec = (c or {}).get("impact_extension") or {}
    have = rec.get("candidates") or {}

    def same(k):
        src = target.path(k + ext)
        return have[k].get("digest") == (_sha16(src) if os.path.exists(src) else None)
    fresh = (c is not None and rec.get("extends_digest") == _sha16(vp)
             and sorted(have) == sorted(cands)
             and all(same(k) for k in have if "digest" in have[k])
             and rec.get("held_rule") == HELD_RULE_VERSION    # C under another version of the rule: again
             and not contract_mod.retry_reasons(target, c))
    if fresh:
        print(f"[1] C: reusing {os.path.basename(cp)}, built from {len(cands)} candidate(s)"
              + ("" if c.get("admitted") else f" (not admitted: {(c.get('refusal') or {}).get('signal')})"))
        return c
    print(f"[1] C: extending {os.path.basename(vp)} once with the bytes {len(cands)} candidate(s)' "
          f"changes decide on")
    p = run([sys.executable, L.script("extend.py"), str(n), ",".join(cands)], env)
    if p.returncode not in (0, 2):
        sys.stdout.write(p.stderr[-1500:])
    try:
        return load_json(cp)
    except (OSError, ValueError):
        return None


def contract_record(target, n, c, own=None):
    """(the contract to judge on, the run record's account of it): C where it adds bytes and is
    admitted, else C_vul, saying why."""
    vp, cp = contract_mod.contract_path(target, n), contract_mod.impact_contract_path(target, n, own)
    ext = (c or {}).get("impact_extension") or {}
    imp = ext.get("impact") or {}
    use = bool(c and c.get("admitted") and not ext.get("same_as_C_vul"))
    rec = {"contract": os.path.basename(cp if use else vp),
           "vulnerability_part": os.path.basename(vp),
           "built_from": sorted(ext.get("candidates") or {}),
           "added": imp.get("values") or [], "determined": imp.get("determined") or [],
           "introduced_variables": (imp.get("introduced") or []) + (imp.get("introduced_variables") or []),
           "new_observables": imp.get("new_observables") or [],
           "unresolved": [o for o in imp.get("origins") or [] if o.get("kind") == "unresolved"]}
    try:
        cv = load_json(vp)
    except (OSError, ValueError):
        cv = {}
    dprov = (cv.get("provenance") or {}).get("domain") or {}
    rec["domain"] = {"input_bytes": (cv.get("domain") or {}).get("input_bytes"),
                     "rule": (cv.get("domain") or {}).get("rule"),
                     "agent": ({"ok": dprov.get("ok"), "locations": dprov.get("locs"), "gate": dprov.get("checks")}
                               if dprov else None),
                     "held_rule": ext.get("held_rule")}
    if not use:
        rec["why_C_vul"] = ("no candidate's change adds a deciding byte" if ext.get("same_as_C_vul")
                            else ((c or {}).get("refusal") or {}).get("signal") or "IMPACT_NOT_EXTENDED")
    return (cp if use else vp), rec


def judge_bounded(a, target, master, env, py, t0):
    """A bounded contract (bounds.py): the candidate is judged at every planned t by this script
    itself under VP_BOUND_T, each t with its own contract and trees; the cells are fitted at the
    real size (fit.py); the verdict at the real size is read off the fitted cells, and a nonzero
    violation cell's witness is fitted across t and replayed under ASan at the real size."""
    sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)
    import fit, bounded, bounds
    plan = dict(master["bounds"]["plan"])
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    print(f"[2] bounded contract: {a.candidate} is judged at t={','.join(map(str, plan['fit']))} and "
          f"checked at t={plan['check']}; the real size is t={plan['t_real']}")
    print("BOUNDED_PLAN: " + json.dumps({k: plan[k] for k in ("fit", "check", "t_real", "delta", "t_lo")
                                         if k in plan}))
    members = {}

    def member(t):
        e = dict(env, VP_BOUND_T=str(t))
        p = subprocess.run([sys.executable, os.path.abspath(__file__)] + sys.argv[1:], cwd=HERE, env=e,
                           capture_output=True, text=True)
        print(f"[2] t={t}: judged at bound t={t} (exit {p.returncode})")
        for ln in p.stdout.splitlines():
            print(f"  t={t} | {ln}")
        for ln in p.stderr.strip().splitlines()[-12:]:
            print(f"  t={t} ! {ln}")
        v = re.search(r"^VERDICT: (.*?)\s+\[(\w+)\]", p.stdout, re.M)
        nv = re.search(r"^NO VERDICT: (\w+)", p.stdout, re.M)
        con = re.search(r"^CONTRACT: (.+)$", p.stdout, re.M)
        members[t] = {"rc": p.returncode, "verdict": v.group(1).strip() if v else None,
                      "completeness": v.group(2) if v else None, "no_verdict": nv.group(1) if nv else None,
                      "cells": fit.parse_cells_at_t(p.stdout).get(t), "contract": con.group(1) if con else None}

    for t in plan["fit"] + [plan["check"]]:
        member(t)

    def fitting(check_t):
        parsed = {t: m["cells"] for t, m in members.items() if m["cells"]}
        missing = [t for t in members if not members[t]["cells"]]
        why = [f"no count at t={t} ({members[t]['no_verdict'] or 'no cells line'})" for t in missing]
        why += list(fit.inexact(parsed).values())
        why += [f"the exploration at t={t} was not exhaustive" for t, m in members.items()
                if m["verdict"] and m["completeness"] != "EXHAUSTIVE"]
        res = fit.fit(fit.counts_of(parsed), plan["t_real"], check_t) if not missing else {}
        return res, why

    res, why = fitting(plan["check"]) if a.count else ({}, ["the run did not count (--count)"])
    # a literal on this candidate's impacted lines inside a swept range no plan stays above (B1)
    uf = master["bounds"].get("unfittable") or {}
    unfit = uf.get(a.candidate) or uf.get(a.candidate + ext) or []
    why += unfit
    if a.count and not why and res and not fit.fitted(res) and os.environ.get("VP_FIT_EXTEND", "1") != "0":
        t_ext = min(plan["fit"]) - plan["delta"]
        if t_ext >= plan.get("t_lo", 1):
            print(f"[2] the fit does not hold ({'; '.join(fit.failures(res))[:300]}); one more value, "
                  f"t={t_ext}, is the new check value")
            member(t_ext)
            plan["fit"], plan["check"] = sorted(plan["fit"] + [plan["check"]]), t_ext
            res, why = fitting(t_ext)
            why += unfit
    ok = a.count and not why and res and fit.fitted(res)
    cells = {c: r["count"] for c, r in res.items()} if ok else {}
    comp = EXHAUSTIVE if all(m["completeness"] == EXHAUSTIVE for m in members.values()) else INCOMPLETE
    # a nonzero violation cell's witness, fitted across t and replayed at the real size
    witness, label = {}, None
    viol = [c for c in fit.VIOLATION_CELLS
            if (cells.get(c) or 0) > 0 or (not ok and any((m["cells"] or {}).get(c, 0) > 0
                                                             for m in members.values()))]
    for c in viol:
        try:
            with bounded.at(None):
                hc = contract_mod.contract_path(target, a.n)
            h = (load_json(hc).get("harness") or {}).get("name", "")
            harness = next((x for x in L.harness_places(target.directory, h) if h and os.path.exists(x)), None)

            def work_of(t):
                with bounded.at(t):
                    return L.work_tree(target.name, a.candidate, a.n, zero_slack=a.count)
            witness[c] = bounds.witness_at_real(target, harness, a.n, target.path(a.candidate + ext), c,
                                                plan, work_of, py or sys.executable,
                                                os.path.join(L.WORK, f"bounded_{target.name}_{a.candidate}"))
        except Exception as e:                  # a witness that cannot be built confirms nothing
            witness[c] = {"confirmed": False, "why": f"{type(e).__name__}: {str(e)[:200]}"}
    confirmed = [c for c, w in witness.items() if w.get("confirmed")]
    if ok:
        if (cells.get("remaining") or 0) + (cells.get("introduced") or 0) > 0:
            label = STILL_CRASHES
        elif (cells.get("divergent") or 0) > 0:
            label = FIXES_BUT_CHANGES
        else:
            label = PATCH_VERIFIED
    elif confirmed:
        label = STILL_CRASHES
    print("\n[3] the counts at the real size, fitted from the counts at each t")
    rec, p4 = None, None
    if ok:
        rec = fit.record(res, plan, plan["t_real"])
        rec["space"] = (members[plan["check"]]["cells"] or {}).get("space")
        rpath = os.path.join(L.WORK, f"bounded_{target.name}_{a.candidate}_N{a.n}.json")
        with open(rpath, "w") as fh:
            json.dump(rec, fh, indent=1, default=str)
        p4 = run([py, L.script("count.py"), "--fitted", rpath], env)
        if p4.returncode not in (0, 1) and p4.stderr:
            sys.stdout.write(p4.stderr[-1500:])
    else:
        reasons = why + (fit.failures(res) if res else [])
        print("\nNO IMPACT: COUNT_NOT_FITTED")
        print(f"  {'; '.join(reasons)[:600] or 'no fit'}")
        print(f"  {SIG.text('COUNT_NOT_FITTED')}")
    note = ("witness confirmed at the real size" if confirmed else
            "fitted, no real-size witness" if label == STILL_CRASHES else "")
    con = members.get(plan["check"], {}).get("contract")
    if con:
        print(f"CONTRACT: {con}")
    took = f"({time.time()-t0:.1f}s)"
    if label is None:
        print(f"\nNO VERDICT: COUNT_NOT_FITTED   [{comp}]")
    else:
        print(f"\nVERDICT: {label}   [{comp}]")
    print("BOUNDED: " + ("fitted" if ok else "not fitted")
          + f" at t_real={plan['t_real']} from t={','.join(map(str, plan['fit']))}, checked at t={plan['check']}"
          + ("; degrees " + " ".join(f"{c} {r['degree']}" for c, r in sorted(res.items())) if ok else "")
          + "; per t " + ", ".join(f"t={t} {m['verdict'] or m['no_verdict'] or 'none'}"
                                   for t, m in sorted(members.items()))
          + (f"; {note}" if note else "")
          + "".join(f"; {c} witness {w.get('input') or '-'}: {w.get('why') or 'confirmed'}"
                    for c, w in witness.items()))
    if label is None:
        print(f"\n=== no verdict: COUNT_NOT_FITTED   {took} ===")
        return 2
    print(f"\ntotal time {time.time()-t0:.1f}s")
    print(f"=== verification output: {label}   [{comp}] ===")
    if rec:
        cl = re.search(r"^cells (.+)$", (p4.stdout if p4 else "") or "", re.M)
        line = cl.group(1) if cl else " ".join(f"{k}={v}" for k, v in sorted(rec["cells"].items()))
        print(f"=== impact output: fitted   {line} ===")
    else:
        print("=== impact output: not fitted ===")
    return 0


def main():
    ap = argparse.ArgumentParser(description="run the whole pipeline on one candidate", allow_abbrev=False)
    ap.add_argument("--target", default=os.environ.get("VP_TARGET"), required="VP_TARGET" not in os.environ,
                    help=f"one of: {', '.join(sorted(targetspec.TARGETS))}")
    ap.add_argument("--candidate", default="patched")
    ap.add_argument("--n", type=int, default=L.DEFAULT_N,
                    help="input length in bytes, the domain being every input of that length; "
                         "by default the harness's own declaration")
    ap.add_argument("--escalate", action="store_true",
                    help="on a finding, re-ask it one frame up at the caller")
    ap.add_argument("--count", action="store_true",
                    help="also quantify the impact, in inputs")
    ap.add_argument("--max-time", type=int, default=int(os.environ.get("VP_MAX_TIME", "900")),
                    help="seconds the symbolic exploration may take")
    ap.add_argument("--max-memory", type=int, default=int(os.environ.get("VP_MAX_MEMORY", "3000")),
                    help="MB the symbolic exploration may take")
    ap.add_argument("--count-time", type=int, default=int(os.environ.get("VP_COUNT_TIME", "600")),
                    help="seconds the model counter may take per path")
    ap.add_argument("--reference", action="store_true", default=os.environ.get("VP_HARNESS") == "reference",
                    help="derive the contract with the target's reference harness instead of the agent")
    ap.add_argument("--rounds", type=int, default=int(os.environ.get("VP_ROUNDS", "8")), help="the agent's round budget")
    ap.add_argument("--model", default=os.environ.get("VP_MODEL") or None, help="the model the agent runs on")
    ap.add_argument("--candidates", default=os.environ.get("VP_CANDIDATES") or "",
                    help="every candidate of the target, comma-separated; given, every candidate is "
                         "judged on one contract C, C_vul extended once with the bytes the "
                         "candidates' changes decide on (extend.py)")
    a = ap.parse_args()

    target = targetspec.require(a.target)
    targetspec.select_runtime(a.target)
    a.n = contract_mod.resolve_input_bytes(target, a.n)
    env = dict(os.environ, VP_TARGET=a.target, VP_MAX_TIME=str(a.max_time),
               VP_MAX_MEMORY=str(a.max_memory), VP_COUNT_TIME=str(a.count_time))
    t0 = time.time()

    print(f"=== {target.function}, candidate {a.candidate}, all {a.n}-byte inputs ===\n")
    kind = str((target.report or {}).get("kind") or "")
    if kind and not re.search(r"buffer-(?:overflow|underflow)|use-after-(?:free|poison)", kind):
        # M is the access at the report's location, its class and the entry point; a report
        # naming no object (a SEGV on a wild address, say) gives M no object to check
        print(f"OUT_OF_SCOPE: the report is {kind}; M checks an access against the object it overflows or a freed "
              f"one, and this report names none")
        return 0

    # ---- what the run needs, checked before any symbolic work ---------------
    # Existence only; the candidate is not read before the contract exists.
    # The candidate is written in the module's language, which the spec names.
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    cand_c = target.path(a.candidate + ext)
    if not os.path.exists(cand_c):
        print(f"no candidate: {cand_c} does not exist.")
        return 1
    py = None
    if a.count:
        py, why = counting_python()
        if py is None:
            print(f"cannot count: {why}.")
            return 1

    # ---- contract synthesis -------------------------------------------------
    # Derived once and reused, never per candidate. contract.py writes the JSON on
    # refusal too, and a refused contract is the phase's answer.
    def supersede(path, why):
        """Keep the contract being replaced, under one name beside it."""
        keep = path + ".superseded"
        try:
            os.replace(path, keep)
            print(f"[1] {os.path.basename(path)} kept as {os.path.basename(keep)} ({why})")
        except OSError as e:
            print(f"[1] {os.path.basename(path)} could not be set aside ({e}); "
                  f"it will be overwritten")

    extent_recaptures = 0

    def phase1():
        """Contract synthesis over the current domain: None on success, else the exit code.
        Re-run when differential analysis finds the domain too narrow."""
        # the program's own definitions inside the analysis boundary, in the module and in
        # every candidate alike (boundary.py); idempotent, so a run after the capture agrees
        try:
            import boundary
            b = boundary.close(target)
            if b["appended"]:
                print(f"[1] boundary: the program's own {', '.join(b['appended'])} appended to "
                      f"{len(b['files'])} file(s)")
        except RuntimeError as e:
            print(f"[1] boundary: not closed: {str(e)[:200]}")
        nonlocal extent_recaptures
        cpath = contract_mod.contract_path(target, a.n)
        cname = os.path.basename(cpath)

        def refused(c, how):
            sig, why = contract_refusal(c)
            if not sig:
                print(f"[1] {cname} was refused in contract synthesis and names no signal; this is "
                      f"a defect.")
                return 1
            print(f"[1] {how}: {sig}" + (f"  ({why})" if why else ""))
            if sig in SIG.ALL:
                print(f"    {SIG.text(sig)}")
            print(f"\n=== no verdict: {sig}, contract refused in contract synthesis; nothing is judged "
                  f"against it   ({time.time()-t0:.1f}s) ===")
            return 2

        derive = not os.path.exists(cpath)
        if not derive:
            try:
                c = load_json(cpath)
            except ValueError as e:
                print(f"[1] {cname} is not readable as a contract ({e}); deriving a fresh one")
                supersede(cpath, "unreadable")
                derive = True
            else:
                if not c.get("admitted"):
                    # A refusal whose recorded dependencies have changed is derived again; otherwise it stands.
                    why = contract_mod.retry_reasons(target, c)
                    if not why:
                        return refused(c, f"the contract on disk, {cname}, was refused")
                    sig, _ = contract_refusal(c)
                    print(f"[1] {cname} records {sig or 'a refusal'}, which no longer applies:")
                    for w in why:
                        print(f"      - {w}")
                    supersede(cpath, "stale refusal")
                    derive = True
                else:
                    # An admitted contract is reused only if its recorded dependencies still hold. Phase 2
                    # applies the same test and refuses what does not match; checking it here derives a fresh
                    # one instead of spending the cell's whole budget on a contract that will be refused.
                    why = contract_mod.retry_reasons(target, c)
                    if why:
                        print(f"[1] {cname} was admitted, but what it was derived against has changed:")
                        for w in why:
                            print(f"      - {w}")
                        supersede(cpath, "stale admission")
                        derive = True
                    else:
                        print(f"[1] contract already admitted, reusing {cname}\n")
        if derive:
            if a.reference:
                print("[1] deriving the contract from the vulnerable program alone, with the reference harness")
                # env already carries the budgets the command line asked for, and
                # contract.py reads them from the environment. Never rebind `env` here:
                # that would make it local and shadow the enclosing one throughout.
                p = run([sys.executable, L.script("contract.py"), str(a.n)], env)
            else:
                print("[1] deriving the contract from the vulnerable program alone; the agent writes the harness")
                p = run([sys.executable, L.script("synthesize.py"), str(a.n), "--rounds", str(a.rounds),
                         "--max-time", str(a.max_time)] + (["--model", a.model] if a.model else []), env)
            if p.returncode != 0:
                c = None
                if os.path.exists(cpath):
                    try:
                        c = load_json(cpath)
                    except ValueError:
                        c = None
                if c is not None and not c.get("admitted"):
                    return refused(c, "the contract was refused")
                # allocator.json names the object the faulting access indexes: the program
                # measures it on a fresh capture, and synthesis runs again over that carve
                if (re.search(r"^CARVE_NEEDS_EXTENT: ", p.stdout, re.M)
                        and extent_recaptures < EXTENT_RECAPTURES):
                    extent_recaptures += 1
                    if recapture_extent(target):
                        print("\n[1'] the carve was taken again so the program measures the object "
                              "allocator.json names; the contract is being derived again")
                        return phase1()
                status = re.search(r"^(SYNTHESIS_BUDGET_EXHAUSTED|AGENT_UNAVAILABLE|"
                                   r"AGENT_RATE_LIMITED|OBJECT_SIZE_FIXED|OBJECT_IS_LOCAL|"
                                   r"CANDIDATE_VISIBLE|CARVE_NEEDS_EXTENT|CARVE_NO_TARGET|CARVE_EXTENT_TOO_LARGE|CARVE_UNPLACED"
                                   r"): (.+)$", p.stdout, re.M)
                if status:
                    print(f"\n=== verification output: {status.group(1)}   no contract, so nothing is judged"
                          f"   ({time.time()-t0:.1f}s) ===")
                    return 2
                if p.stderr:
                    sys.stdout.write(p.stderr)
                print("\nno contract, so nothing can be judged against it.")
                return 1
            print()

    rc = phase1()
    if rc is not None:
        return rc
    if not os.environ.get("VP_BOUND_T", "").strip():
        try:
            master = load_json(contract_mod.contract_path(target, a.n))
        except (OSError, ValueError):
            master = {}
        if ((master.get("bounds") or {}).get("plan") or {}).get("fit"):
            return judge_bounded(a, target, master, env, py, t0)
    cpath = contract_mod.contract_path(target, a.n)
    cname = os.path.basename(cpath)
    cands = [c for c in a.candidates.split(",") if c]
    if cands and a.candidate not in cands:
        cands.append(a.candidate)
    contract_rec = None
    nobuild = candidate_no_build(target, a.candidate)
    import capture
    if nobuild and capture.compiler_crashed(nobuild):
        print(f"the compiler crashed building {a.candidate}'s program in the image, {capture.CRASH_BUILDS} builds "
              f"in all; a tool failure, not the candidate's ({nobuild[:160]})", file=sys.stderr)
        return 1
    if nobuild:
        # the candidate's program does not build in the program's image: the verdict is CANDIDATE_NO_BUILD
        # whatever C would say, so C is not derived for it
        print(f"[1] C: not extended for {a.candidate}: its program does not build "
              f"(no-build: {nobuild[:160]}); judged on {cname}")
    if cands and not nobuild:
        # C_vul, the patch-blind part, is derived and recorded above and shared by every
        # candidate; each candidate's contract extends it with that candidate's own change.
        judged, contract_rec = contract_record(
            target, a.n, impact_contract(target, a.n, [a.candidate], env, own=a.candidate),
            own=a.candidate)
        env.update(VP_CONTRACT=judged, VP_ALLOW_SHORT_CARVE="1", VP_ALLOW_SHORT_DOMAIN="1")
        cpath, cname = judged, os.path.basename(judged)
        print(f"[1] C: {a.candidate} is judged on {cname}")
    # The PoC on the candidate (capture.patched_poc, run where the program's image is): a report
    # that reproduces is an Incomplete fix before any symbolic run, with the PoC as its witness.
    ppoc = None
    pp = os.path.join(target.directory, f"patched_poc_{a.candidate}.json")
    if os.path.exists(pp):
        try:
            ppoc = load_json(pp)
        except ValueError:
            ppoc = None
    if ppoc and ppoc.get("status") == "ok":
        print("[1] PoC on the candidate: " + (
            f"the report reproduces ({ppoc.get('kind')} in {target.function}): Incomplete fix, "
            f"witnessed by the PoC" if ppoc.get("reproduced") else
            f"another error ({ppoc.get('kind')} at {(ppoc.get('frames') or [['?']])[0][0]})"
            if ppoc.get("crashed") else "no error"))
    elif ppoc:
        print(f"[1] PoC on the candidate: not run ({ppoc.get('status')}: "
              f"{str(ppoc.get('reason') or ppoc.get('why') or '')[:120]})")

    # ---- differential analysis and patch impact analysis -----------------------------------------------------
    # Counting needs the domain to be exactly the declared input, so the slack that
    # makes memory past the bound unknown is pinned when it is asked for. That is a
    # narrower domain and the report says so rather than leaving it implicit.
    if a.count:
        env["VP_ZERO_SLACK"] = "1"
    # The domain was fixed before the patch was read. Where the change needs more of the
    # object than it holds, the harness is extended and the contract derived again, once;
    # a second shortfall is judged over the domain there is and said so.
    widened = False
    rederived = False
    recarved = False
    carve_rules = []            # the accumulated impact rules, so one carve serves every candidate
    while True:
        while True:
            print("[2] judging the candidate" + ("  (domain pinned to the declared input, "
                                                 "for counting)" if a.count else ""))
            p = run([sys.executable, L.script("run.py"), a.candidate, "-", str(a.n)], env)
            if p.returncode != 3:
                break
            # A criteria-directed carve the change reaches past: widen the carve with the
            # vulnerability's criteria plus every candidate's impact paths and re-derive the
            # harness. The claim is unchanged; only the comparison carve grows.
            cshort = re.search(r"^CARVE_SHORT: (.+)$", p.stdout, re.M)
            if cshort:
                try:
                    carve_rules += json.loads(cshort.group(1))
                except ValueError:
                    pass
                if not recarved and recapture_wider(target, carve_rules):
                    recarved = True
                    print(f"\n[1'] the change reaches objects the carve did not hold; the carve "
                          f"was widened and the contract is being derived again")
                    rc = phase1()
                    if rc is not None:
                        return rc
                    continue
                env["VP_ALLOW_SHORT_CARVE"] = "1"
                print("[2] the carve could not be widened; judging over the carve there is")
                p = run([sys.executable, L.script("run.py"), a.candidate, "-", str(a.n)], env)
                break
            short = re.search(r"^DOMAIN SHORT: (\d+) of (\d+)", p.stdout, re.M)
            need = int(short.group(1)) if short else 0
            if widened or need <= a.n:
                env["VP_ALLOW_SHORT_DOMAIN"] = "1"
                print("[2] the harness was extended once already; judging over the domain there is")
                p = run([sys.executable, L.script("run.py"), a.candidate, "-", str(a.n)], env)
                break
            widened = True
            print(f"\n[1'] the change needs {need} byte(s) of the object and the domain declares "
                  f"{a.n}; going back to contract synthesis over {need}")
            a.n = need
            rc = phase1()
            if rc is not None:
                return rc
            cpath = contract_mod.contract_path(target, a.n)
            cname = os.path.basename(cpath)
        refusal = run_refusal(p)
        if not (refusal and refusal.startswith("refusing to use") and not rederived):
            break
        # run.py checks an admitted contract against the tree before trusting it, and
        # declines one derived against something that has since moved. That is not a
        # fact about the candidate, so it is derived again and judged once more, once.
        # Back through the loop above rather than straight to run.py: the fresh contract
        # can declare a domain the change outgrows, and that is the widening's to handle.
        stale = []
        if os.path.exists(cpath):
            try:
                stale = contract_mod.retry_reasons(target, load_json(cpath))
            except ValueError:
                stale = ["it is no longer readable"]
        if not stale:
            break
        rederived = True
        print(f"\n[1'] {cname} is stale, so it is being derived again:")
        for w in stale:
            print(f"      - {w}")
        supersede(cpath, "stale")
        rc = phase1()
        if rc is not None:
            return rc
    if refusal:
        # A refusal is run.py declining by name: a candidate it cannot judge, or a
        # contract it will not use. It is the tool not running on this input, and
        # it is reported in run.py's words, not as a defect of the driver.
        sys.stdout.write(p.stderr)
        print(f"\nnot judged: {refusal}")
        return 1
    if p.returncode not in (0, 1, 2):
        if p.stderr:
            sys.stdout.write(p.stderr)
        print("\nthe run did not complete.")
        return 1
    verdict = re.search(r"^VERDICT: (.*?)(?:\s+\[(\w+)\])?$", p.stdout, re.M)
    nover   = re.search(r"^NO VERDICT: (\w+)", p.stdout, re.M)
    # either spelling: this also reads output written with the other verdict names
    if (ppoc and ppoc.get("reproduced") and verdict
            and not VD.is_verdict(verdict.group(1).strip(), STILL_CRASHES)):
        print(f"POC_CONTRADICTS: the PoC reproduces the report on the candidate, but the symbolic "
              f"run says {verdict.group(1)}; the contract does not cover the PoC's path")
    if not verdict and not nover:
        if p.stderr:
            sys.stdout.write(p.stderr)
        print("\nthe run produced neither a verdict nor a signal; this is a defect.")
        return 1

    # ---- the loop back to contract synthesis --------------------------------
    # A harness signal is re-asked without the candidate present, so a candidate
    # cannot tune the harness it is judged by; one that does not reproduce is a
    # fact about the candidate.
    if nover and nover.group(1) in SIG.RECHECKABLE and not cands:
        sig = nover.group(1)
        print(f"\n[1'] {sig} may be a harness defect; re-deriving the contract "
              f"without the candidate to find out")
        keep = cpath + ".before-recheck"
        old = load_json(cpath) if os.path.exists(cpath) else {}
        hname = (old.get("harness") or {}).get("name", "")
        harness = next((h for h in L.harness_places(target.directory, hname)
                        if hname and os.path.exists(h)), None)
        if os.path.exists(cpath):
            os.replace(cpath, keep)
        p1 = run([sys.executable, L.script("contract.py"), str(a.n)]
                 + ([harness] if harness else []), env, echo=False)
        new = load_json(cpath) if os.path.exists(cpath) else None
        if new is None:
            print("    the re-derivation wrote no contract; this is a defect.")
            sys.stdout.write(p1.stderr[-1500:])
            if os.path.exists(keep):
                os.replace(keep, cpath)
            return 1
        if not new.get("admitted"):
            again = (new.get("refusal") or {}).get("signal") or sig
            print("    it " + ("reproduces" if again == sig else f"is refused for {again} instead")
                  + " with no candidate present. The contract was wrong, and is "
                  "withdrawn; the harness has to change.")
            os.replace(cpath, cpath + ".withdrawn")
            print(f"\n=== no verdict: {again}, contract withdrawn   "
                  f"({time.time()-t0:.1f}s) ===")
            return 2
        print(f"    it does not reproduce without the candidate, so it is a fact "
              f"about this patch and the contract stands.")
        if os.path.exists(keep):
            os.replace(keep, cpath)

    # ---- a finding re-asked one frame up, for targets that declare a caller ----
    if a.escalate and verdict:
        neg = verdict.group(1) in (STILL_CRASHES, FIXES_BUT_CHANGES)
        if not neg:
            print("\n[esc] nothing to escalate: the verdict at this frame is not a "
                  "finding.")
        elif not getattr(target, "caller_function", ""):
            print(f"\n[esc] cannot escalate: target {a.target} declares no caller "
                  f"harness, so there is no frame above this one to ask.")
        else:
            print(f"\n[esc] re-asking the finding at {target.caller_function}")
            pe = run([sys.executable, L.script("escalate.py"), a.candidate, str(a.n)], env)
            if pe.returncode != 0:
                sys.stdout.write(pe.stderr[-1500:])
                if "Traceback" in pe.stderr:
                    print("\n[esc] the escalation died; this is a defect, and the verdict "
                          "above is not confirmed one frame up.")
                    return 1
                print("\n[esc] the escalation declined, for the reason above.")
                return 2

    # ---- patch impact analysis ----------------------------------------------
    # Cells that do not sum to the domain contradict the verdict, and a counter that
    # died gave no count; both are failures of the run, not cosmetic.
    contradicted = failed = partial = None
    # A verdict bounded by concrete execution has no path constraints for the counter to read
    bounded = bool(verdict and (verdict.group(2) or "").startswith("BOUNDED"))
    if a.count and bounded:
        print("\n[3] not run: the verdict is bounded by concrete execution, and the counter reads path "
              "constraints, so no impact is counted for it.")
    elif a.count and verdict:
        print(f"\n[3] quantifying the impact  (under {py})")
        p4 = run([py, L.script("count.py"), a.candidate, str(a.n)], env)
        kind, what = count_outcome(p4)
        if kind == "contradicted":
            contradicted = what
        elif kind == "failed":
            if p4.stderr:
                sys.stdout.write(p4.stderr)
            failed = what
        elif kind == "partial":
            partial = what
    elif a.count:
        print("\n[3] not run: differential analysis reached no verdict, so there is nothing to "
              "quantify.")

    if contract_rec is not None:
        st = re.search(r"^(UNCHANGED_PROGRAM|PATCH_NOT_EXERCISED): ", p.stdout, re.M)
        if st:
            contract_rec["status"] = st.group(1)
        print("CONTRACT: " + json.dumps(contract_rec, sort_keys=True))

    took = f"({time.time()-t0:.1f}s)"
    if contradicted:
        print(f"\n=== NO RESULT: differential analysis said {verdict.group(1)}, and counting it "
              f"raised {contradicted}.")
        print(f"    The two phases disagree about the same run, so neither is "
              f"reported.   {took} ===")
        return 2
    if not verdict:
        print(f"\n=== no verdict: {nover.group(1)}   {took} ===")
        return 2
    # Two outputs. The verification output is decided from the paths and stands on
    # its own; the impact output measures it: exact, estimated, partial, or failed when the
    # counter died, which is a defect of the run and not of the verdict.
    comp = verdict.group(2) or INCOMPLETE
    budget = "   ANALYSIS_BUDGET_EXHAUSTED" if re.search(r"^ANALYSIS_BUDGET_EXHAUSTED", p.stdout, re.M) else ""
    print(f"\ntotal time {time.time()-t0:.1f}s")
    print(f"=== verification output: {verdict.group(1)}   [{comp}]{budget} ===")
    if a.count and failed:
        print(f"=== impact output: failed   ({failed}) ===")
        return 1
    if a.count and bounded:
        print("=== impact output: not counted (bounded verdict) ===")
    elif a.count:
        cells = re.search(r"^cells (.+)$", p4.stdout or "", re.M)
        estimated = cells and re.search(r"\bcounting=(split|fallback)\b", cells.group(1))
        status = f"partial, {partial}" if partial else "estimated" if estimated else "exact"
        v = ""
        if cells:
            kv = dict(x.partition("=")[::2] for x in cells.group(1).split())
            try:
                v = f"   V={(int(kv['remaining']) + int(kv['introduced'])) / int(kv['domain']):.6g}"
            except (KeyError, ValueError, ZeroDivisionError):
                v = ""
        print(f"=== impact output: {status}" + (f"   {cells.group(1)}{v}" if cells else "") + " ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
