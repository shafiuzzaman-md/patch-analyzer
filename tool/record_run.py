#!/usr/bin/env python3
"""record_run.py -- run one candidate end to end and file each phase's output.

    python3 record_run.py --target strntol --candidate patched

writes runs/<target>_<candidate>_N<n>/ with one directory per phase, named as under
src/, each holding that phase's report and artifacts, plus the full transcript and
a manifest.json. The tool's own working trees (spec_*, work_*) stay where it wrote
them; the manifest records their paths.

    contract_synthesis/      contract.json, report.txt, poc.hex, excluded.txt
    differential_analysis/   report.txt, vul.ll, cnd.ll, wrap_diff.ll, handoff.json
    patch_impact_analysis/   report.txt, count.json
"""
from __future__ import annotations
import argparse, json, os, platform, re, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "common")); import vp_layout as L  # noqa: E402


def load_json(path):
    with open(path) as fh:
        return json.load(fh)
import targetspec, engine, scratch, contract as contract_mod             # noqa: E402
ROOT = os.path.dirname(HERE)
OUT_ROOT = os.environ.get("VP_RUNS") or os.path.join(ROOT, "runs")
PHASES = ("contract_synthesis", "differential_analysis", "patch_impact_analysis")

# verify.py's phase markers, each mapped to the phase whose report follows it.
TOP = {"[1]": "1", "[1']": "1", "[2]": "2", "[esc]": "2", "[3]": "3"}


def split(transcript: str):
    """The transcript sliced into the three phases' reports."""
    blocks = {"1": [], "2": [], "3": []}
    cur = None
    for line in transcript.splitlines():
        for mark, ph in TOP.items():
            if line.startswith(mark):
                cur = ph
        if cur:
            blocks[cur].append(line)
    return {k: "\n".join(v).rstrip() + "\n" for k, v in blocks.items()}


def cells_line(transcript: str):
    for line in reversed(transcript.splitlines()):
        if line.startswith("cells "):
            # counts are integers; a ratio the phase reports beside them is not, so the
            # line is read by value rather than assuming one type across it
            out = {}
            for kv in line.split()[1:]:
                k, _, v = kv.partition("=")
                try:
                    out[k] = int(v) if v.lstrip("-").isdigit() else float(v)
                except ValueError:
                    out[k] = v          # a word, such as how the cells were counted
            return out
    return None


def tool_state():
    """Which tool produced this run: the commit, and whether its tree was clean. Filed
    with the run, because a table built later must not stamp rows with whatever the
    repository happens to be at that moment."""
    # Read on the host by `vp` and passed in: inside the image there is no repository
    # to ask, so asking here would always answer "no commit".
    def n(v):
        try:
            return int(os.environ.get(v) or 0)
        except ValueError:
            return 0
    root = os.path.dirname(L.SRC)
    commit = os.environ.get("VP_TOOL_COMMIT") or ""
    dirty = n("VP_TOOL_DIRTY")
    if not commit and os.path.isdir(os.path.join(root, ".git")):
        try:
            commit = subprocess.run(["git", "-C", root, "rev-parse", "--short", "HEAD"],
                                    capture_output=True, text=True).stdout.strip()
        except OSError:
            commit = ""
    return {"commit": commit, "dirty_paths": dirty,
            "mounted": bool(os.environ.get("VP_TOOL_MOUNTED") or os.environ.get("VP_DEV"))}


def project_of(source_file):
    """The program a target's file belongs to. A task's tree is unpacked as
    `src-vul/<project>/...`, so the component after that names it."""
    parts = [p for p in (source_file or "").split("/") if p]
    if parts and parts[0].startswith("src-"):
        return parts[1] if len(parts) > 1 else ""
    return parts[0] if parts else ""


def vulnerability_facts(target):
    """What the run was about: the program, the function, and the defect the sanitizer
    reported. Drawn from the target so the run does not depend on it later."""
    rep = (getattr(target, "report", None) or {})
    src = getattr(target, "source_file", "") or ""
    env = (getattr(target, "environment", None) or {})
    dom = (env.get("domain") or {})
    return {"project": project_of(src), "source_file": src,
            "function": getattr(target, "function", ""),
            "kind": rep.get("kind") or "", "access": rep.get("access") or "",
            "reported_at": (rep.get("frame") or [None, None, None, None])[3],
            "object": (rep.get("object") or {}).get("kind") or "",
            "object_bytes": (rep.get("object") or {}).get("size"),
            "domain_derived": env.get("status") == "READY",
            "domain_rule": dom.get("rule") or ""}


def contract_line(transcript: str):
    """verify.py's account of the one contract every candidate was judged on, or None."""
    m = re.search(r"^CONTRACT: (.+)$", transcript, re.M)
    try:
        return json.loads(m.group(1)) if m else None
    except ValueError:
        return None


def verdict_line(transcript: str):
    # a count that contradicts the path classification withdraws the verdict: the run has none
    n = re.search(r"^=== NO RESULT: (.+)$", transcript, re.M)
    if n:
        return {"status": "NO_RESULT", "detail": n.group(1).strip()}
    m = re.search(r"^(NO VERDICT|VERDICT): (.+?)\s+\[(\w+)\]", transcript, re.M)
    if not m:
        # AGENT_RATE_LIMITED is a stop, not TOOL_ERROR: the quota resets.
        s = re.search(r"^(SYNTHESIS_BUDGET_EXHAUSTED|AGENT_UNAVAILABLE|AGENT_RATE_LIMITED"
                      r"|AGENT_REFUSED|OBJECT_SIZE_FIXED|OBJECT_IS_LOCAL|CANDIDATE_VISIBLE"
                      r"|CARVE_NEEDS_EXTENT|CARVE_NO_TARGET|CARVE_EXTENT_TOO_LARGE|CARVE_UNPLACED|OUT_OF_SCOPE): (.+)$",
                      transcript, re.M)
        if s:
            return {"status": s.group(1), "detail": s.group(2)}
        # The target's allocation site is not evidenced for this candidate, a no-verdict the run
        # declines with, never a tool error
        r = re.search(r"^refusing to judge \S+: (TARGET_SITE_UNMAPPED|TARGET_SITE_NOT_FOUND)"
                      r": (.+)$", transcript, re.M)
        return {"status": r.group(1), "detail": r.group(2)} if r else None
    # the exploration budgets (run.py BUDGET line): base, escalated, which one the verdict rests on
    b = re.search(r"^BUDGET: (\{.*\})$", transcript, re.M)
    try:
        budget = json.loads(b.group(1)) if b else None
    except ValueError:
        budget = None
    # the harness the candidate was judged on (own_harness.py): its own, or the shared one and why
    h = re.search(r"^HARNESS: (own|shared_harness|none)(?: \((.*?)\)?)?\s*$", transcript, re.M)
    hz = {"harness": h.group(1), **({"harness_why": h.group(2)} if h.group(2) else {})} if h else {}
    # who wrote the contract's harness (run.py PROVENANCE: analysis / agent-edited)
    pv = re.search(r"^PROVENANCE: (.+)$", transcript, re.M)
    if pv:
        hz["provenance"] = pv.group(1).strip()
    # the candidate-side agent edit (own_edit.py): "analysis" or "agent-edited (saw patches)", rounds, calls, cost
    cpv = re.search(r"^CANDIDATE_PROVENANCE: (.+)$", transcript, re.M)
    if cpv:
        hz["candidate_provenance"] = cpv.group(1).strip()
    if m.group(1) == "NO VERDICT":
        # the run said it reached none; what follows is the signal that stopped it, and
        # filing that as a verdict publishes a decision the tool declined to make
        return dict({"status": m.group(2).strip(), "completeness": m.group(3)},
                    **({"budget": budget} if budget else {}), **hz)
    out = dict({"verdict": m.group(2).strip(), "completeness": m.group(3)}, **hz)
    if m.group(3).startswith("BOUNDED"):      # concrete execution of the recorded inputs (concrete_bound.py)
        out["evidence"] = "bounded_concrete"
    if budget:
        out["budget"] = budget
    st = re.search(r"^(UNCHANGED_PROGRAM|PATCH_NOT_EXERCISED): ", transcript, re.M)
    if st:
        out["outcome"] = st.group(1)
    # an escalated judge reports its own run: the base run's limit is not the verdict's
    if re.search(r"^ANALYSIS_BUDGET_EXHAUSTED", transcript.split("\n[2] ESCALATION:")[-1], re.M):
        out["status"] = "ANALYSIS_BUDGET_EXHAUSTED"
    # an added call the agent's stub stood in for (added_calls.py (iii)) marks the verdict
    if re.search(r"^AGENT_STUB: ", transcript, re.M):
        out["agent_stub"] = True
    return out


def harness_word(res):
    """The summary's harness, own or shared_harness, and where the shared one stands in because the PoC
    build failed (own_harness.build_failure), whose failure it is."""
    if not res.get("harness"):
        return ""
    why = res.get("harness_why") or ""
    note = (" (the candidate's program does not build)" if why.startswith("the candidate's program does not build")
            else " (the PoC build fails with the vulnerable version too)" if why.startswith("the PoC build fails")
            else "")
    return f" {res['harness']}{note}"


def impact_status(transcript: str):
    m = re.search(r"^(COUNT_BUDGET_EXHAUSTED|COUNT_INCOMPLETE): (.+)$", transcript, re.M)
    if m:
        return {"status": m.group(1), "detail": m.group(2)}
    # a bounded contract's judge: the cells fitted at the real size, or no count there (fit.py)
    nf = re.search(r"^NO IMPACT: COUNT_NOT_FITTED\n\s+(.+)$", transcript, re.M)
    if nf:
        return {"status": "COUNT_NOT_FITTED", "detail": nf.group(1).strip()}
    if re.search(r"^cells .*\bcounting=fitted\b", transcript, re.M):
        return {"status": "FITTED"}
    # approxmc anywhere makes the impact an estimate, as verify.py's impact output says
    est = re.search(r"^cells .*\bcounting=(split|fallback)\b", transcript, re.M)
    return {"status": "ESTIMATED" if est else "EXACT"}


def contract_summary(c: dict) -> str:
    """The contract synthesis report rendered from the contract, for a run that reused one."""
    d, bv, p, a = c.get("domain", {}), c.get("bound_validation", {}), c.get("poc", {}), c.get("violation", {})
    lines = [f"contract for {c.get('function')}  (harness {c.get('harness', {}).get('name')}, "
             f"admitted: {c.get('admitted')})",
             f"  bound         {c.get('bound_expression')}",
             f"  exploration   {d.get('paths')} paths, completed: {d.get('exploration_completed')}",
             f"  domain        {d.get('inputs')} of {d.get('space')} {d.get('input_bytes')}-byte inputs admitted, "
             f"{d.get('excluded')} excluded, counted: {d.get('counted')}",
             f"  coverage      {c.get('coverage', {}).get('reached')} of {c.get('coverage', {}).get('blocks')} blocks",
             f"  poc           {bytes(p.get('bytes', []))!r}: faulted {p.get('faulted')}, declared bound fired {p.get('declared')}",
             f"  violation        present {a.get('present')}, on {a.get('paths')} path(s)",
             f"  validation    bound fires on {bv.get('fires_on')} of {bv.get('replayed')} replayed, "
             f"missed {bv.get('missed')}, spurious {bv.get('spurious')}"]
    if c.get("stubs"):
        lines.append(f"  stubs         {len(c['stubs'])} function(s) the module never defines, stood in: " + ", ".join(c["stubs"][:12]))
    if c.get("closure"):
        cl = c["closure"]
        lines.append(f"  closure       {cl.get('bytes', 0)} byte(s) from the agent: {len(cl.get('macros', []))} macro(s), "
                     f"{len(cl.get('types', []))} type(s), {len(cl.get('functions', []))} function(s)"
                     + (": " + ", ".join(cl["functions"][:8]) if cl.get("functions") else ""))
    s = c.get("synthesis")
    if s:
        lines.append(f"  synthesis     {s.get('rounds')} round(s): " + "; ".join(
            f"{h.get('round')}: {h.get('signal') or 'ADMITTED'}" for h in s.get("history", [])))
    return "\n".join(lines) + "\n"


def copy_if(src, dst):
    if os.path.exists(src):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)
        return True
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False)
    ap.add_argument("--target", default=os.environ.get("VP_TARGET"), required="VP_TARGET" not in os.environ,
                    help=f"one of: {', '.join(sorted(targetspec.TARGETS))}")
    ap.add_argument("--candidate", default="patched")
    ap.add_argument("--n", type=int, default=L.DEFAULT_N,
                    help="input length in bytes; by default the harness's own declaration")
    ap.add_argument("--count", action="store_true", help="run patch impact analysis (the default here)")
    ap.add_argument("--no-count", action="store_true", help="skip patch impact analysis")
    ap.add_argument("--synthesis-only", action="store_true", help="derive the contract only")
    ap.add_argument("--reference", action="store_true", default=os.environ.get("VP_HARNESS") == "reference",
                    help="derive with the target's reference harness instead of the agent")
    ap.add_argument("--rounds", type=int, default=int(os.environ.get("VP_ROUNDS", "8")), help="the agent's round budget")
    ap.add_argument("--model", default=os.environ.get("VP_MODEL") or None, help="the model the agent runs on")
    ap.add_argument("--max-time", type=int, default=int(os.environ.get("VP_MAX_TIME", "900")),
                    help="seconds the symbolic exploration may take")
    ap.add_argument("--max-memory", type=int, default=int(os.environ.get("VP_MAX_MEMORY", "3000")),
                    help="MB the symbolic exploration may take")
    ap.add_argument("--count-time", type=int, default=int(os.environ.get("VP_COUNT_TIME", "600")),
                    help="seconds the model counter may take per path")
    ap.add_argument("--candidates", default=os.environ.get("VP_CANDIDATES") or "",
                    help="every candidate of the target, comma-separated (verify.py --candidates)")
    a = ap.parse_args()
    target = targetspec.require(a.target)
    targetspec.select_runtime(a.target)
    a.n = contract_mod.resolve_input_bytes(target, a.n)
    synth = a.synthesis_only
    filed = PHASES[:1] if synth else (PHASES[:2] if a.no_count else PHASES)

    def place(n):
        tag = f"{a.target}_N{n}" if synth else f"{a.target}_{a.candidate}_N{n}"
        out = os.path.join(OUT_ROOT, tag)
        shutil.rmtree(out, ignore_errors=True)     # the record of this run, and of no earlier one
        for ph in filed:
            os.makedirs(os.path.join(out, ph), exist_ok=True)
        return tag, out

    if synth and a.reference:
        cmd = [sys.executable, L.script("contract.py"), str(a.n)]
    elif synth:
        from agent import claude_cli
        ok, why = claude_cli.agent_ready(a.model)
        if not ok:
            sys.exit(f"AGENT_UNAVAILABLE: {why}")
        cmd = ([sys.executable, L.script("synthesize.py"), str(a.n), "--rounds", str(a.rounds),
                "--max-time", str(a.max_time)] + (["--model", a.model] if a.model else []))
    else:
        cmd = ([sys.executable, L.script("verify.py"), "--target", a.target, "--candidate", a.candidate,
                "--n", str(a.n), "--max-time", str(a.max_time), "--max-memory", str(a.max_memory),
                "--count-time", str(a.count_time), "--rounds", str(a.rounds)]
               + (["--model", a.model] if a.model else []) + (["--reference"] if a.reference else [])
               + (["--candidates", a.candidates] if a.candidates else [])
               + ([] if a.no_count else ["--count"]))
    t0 = time.time()
    run_env = dict(os.environ, VP_TARGET=a.target, VP_MAX_TIME=str(a.max_time),
                   VP_MAX_MEMORY=str(a.max_memory), VP_COUNT_TIME=str(a.count_time))
    r = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, env=run_env)
    wall = time.time() - t0
    when = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    tag, out = place(a.n)
    env_note = " ".join(f"{k}={os.environ[k]}" for k in ("VP_SINK_OBJECT", "VP_ZERO_SLACK") if os.environ.get(k))
    with open(os.path.join(out, "transcript.txt"), "w") as fh:
        fh.write(f"$ cd {HERE}\n$ VP_TARGET={a.target} {env_note + ' ' if env_note else ''}{' '.join(cmd)}\n"
                 f"# {when}  exit {r.returncode}  {wall:.1f}s\n"
                 f"# {'-' * 70}\n{r.stdout}" + (f"\n[stderr]\n{r.stderr}" if r.stderr.strip() else ""))

    reports = split(r.stdout)
    cpath = contract_mod.contract_path(target, a.n)
    contract = load_json(cpath) if os.path.exists(cpath) else {}
    if contract.get("synthesis"):
        # the agent wrote the harness; its derivation tree is the admitting round's
        rounds = contract["synthesis"].get("rounds")
        spec = os.path.join(L.WORK, f"synth_{a.target}_N{a.n}", f"round{rounds}") if rounds else ""
        harness = os.path.join(L.WORK, f"harness_{a.target}_agent.c")
    elif not a.reference:
        spec, harness = "", ""     # the agent admitted nothing; its record and last proposal are filed below
    else:
        spec = L.spec_tree(a.target, a.n, sink=bool(os.environ.get("VP_SINK_OBJECT")))
        harness = contract_mod.reference_harness(target)
    # verify.py judges under VP_ZERO_SLACK when it counts, and that run has its own tree
    work = None if synth else L.work_tree(a.target, a.candidate, a.n, zero_slack=not a.no_count)
    files = {}

    # contract synthesis: the contract, the harness, its report, and the small artifacts of its derivation
    p1 = os.path.join(out, PHASES[0])
    files[f"{PHASES[0]}/contract.json"] = copy_if(cpath, os.path.join(p1, "contract.json"))
    files[f"{PHASES[0]}/harness.c"] = copy_if(harness, os.path.join(p1, "harness.c"))
    # the impact extension C beside C_vul, where the run had one
    # the one contract every candidate was judged on, beside its vulnerability part
    ipath = contract_mod.impact_contract_path(target, a.n, a.candidate) if not synth else ""
    if ipath and os.path.exists(ipath):
        files[f"{PHASES[0]}/contract_impact.json"] = copy_if(ipath, os.path.join(p1, "contract_impact.json"))
        files[f"{PHASES[0]}/harness_impact.c"] = copy_if(
            contract_mod.impact_harness_path(target, a.candidate), os.path.join(p1, "harness_impact.c"))
    synth_tree = os.path.join(L.WORK, f"synth_{a.target}_N{a.n}")
    if not a.reference:            # the agent's record; without an admitted harness, its last proposal too
        files[f"{PHASES[0]}/synthesis.json"] = copy_if(os.path.join(synth_tree, "synthesis.json"),
                                                       os.path.join(p1, "synthesis.json"))
        cl = (contract.get("closure") or {}).get("name")
        files[f"{PHASES[0]}/closure.h"] = copy_if(os.path.join(L.WORK, cl), os.path.join(p1, "closure.h")) if cl else False
        if not harness:
            files[f"{PHASES[0]}/harness_last.c"] = copy_if(os.path.join(synth_tree, "agent", "harness_agent.c"),
                                                            os.path.join(p1, "harness_last.c"))
            files[f"{PHASES[0]}/closure_last.h"] = copy_if(os.path.join(synth_tree, "agent", "closure_agent.h"),
                                                            os.path.join(p1, "closure_last.h"))
    rep = r.stdout if synth else reports["1"]
    if contract:
        rep += "\n" + contract_summary(contract)
    with open(os.path.join(p1, "report.txt"), "w") as fh:
        fh.write(rep)
    files[f"{PHASES[0]}/report.txt"] = True
    # the crashing input and the exclusion list, as the contract records them in either runtime
    poc = (contract.get("poc") or {}).get("bytes")
    if poc:
        with open(os.path.join(p1, "poc.hex"), "w") as fh:
            fh.write(bytes(poc).hex() + "\n")
    files[f"{PHASES[0]}/poc.hex"] = bool(poc) or (copy_if(os.path.join(spec, "poc", "inputs.hex"), os.path.join(p1, "poc.hex")) if spec else False)
    dom = contract.get("domain") or {}
    excluded = dom.get("excluded_file") or (os.path.join(spec, "admit", "excluded.txt") if spec else "")
    have_excluded = copy_if(excluded, os.path.join(p1, "excluded.txt")) if excluded else False
    if not have_excluded and dom and not dom.get("excluded"):   # nothing excluded: the list is empty, and filed as such
        with open(os.path.join(p1, "excluded.txt"), "w"):
            pass
        have_excluded = True
    files[f"{PHASES[0]}/excluded.txt"] = have_excluded

    if not synth:
        # differential analysis: the diff, the product program, the run and its handoff
        p2 = os.path.join(out, PHASES[1])
        with open(os.path.join(p2, "report.txt"), "w") as fh:
            fh.write(reports["2"])
        files[f"{PHASES[1]}/report.txt"] = True
        # v.ll and p.ll are the modules the run judged, after the allocator binding; vul.ll and cnd.ll are
        # as compiled, before it
        for f in ("vul.ll", "cnd.ll", "v.ll", "p.ll", "wrap_diff.ll"):
            files[f"{PHASES[1]}/{f}"] = copy_if(os.path.join(work, f), os.path.join(p2, f))
        files[f"{PHASES[1]}/handoff.json"] = copy_if(os.path.join(work, "handoff.json"), os.path.join(p2, "handoff.json"))


    cells = None
    if not synth and not a.no_count:
        # patch impact analysis: the count
        p3 = os.path.join(out, PHASES[2])
        with open(os.path.join(p3, "report.txt"), "w") as fh:
            fh.write(reports["3"])
        files[f"{PHASES[2]}/report.txt"] = True
        cells = cells_line(r.stdout)
        if cells is not None:
            # exact counts every cell with ganak; split counts the safe cells with
            # approxmc, so those are estimates and a report must not call them exact
            counting = cells.pop("counting", "exact")
            with open(os.path.join(p3, "count.json"), "w") as fh:
                json.dump({"cells": cells, "counting": counting,
                           "counter": "ganak" if counting == "exact" else "ganak+approxmc",
                           **impact_status(r.stdout),
                           "covered_pct": (None if not cells.get("domain") else
                                           round(int(cells.get("total") or 0) * 10000
                                                 // int(cells["domain"]) / 100, 2))}, fh, indent=1)
            files[f"{PHASES[2]}/count.json"] = True

    def seconds(report, pattern):
        m = re.search(pattern, report or "", re.M)
        return float(m.group(1)) if m else None
    # the synthesis record stands on its own when no contract came of the rounds
    syn = contract.get("synthesis") or (load_json(os.path.join(synth_tree, "synthesis.json"))
                                        if not a.reference and os.path.exists(os.path.join(synth_tree, "synthesis.json")) else {})
    phase_seconds = {
        PHASES[0]: syn.get("seconds") if syn else seconds(reports.get("1", r.stdout), r"\((\d+\.\d)s\)\s*$"),
        PHASES[1]: None if synth else seconds(reports.get("2"), r"^\[2\] phase time: (\d+\.\d)s"),
        PHASES[2]: None if synth or a.no_count else seconds(reports.get("3"), r"^counting time: (\d+\.\d)s"),
    }
    manifest = {
        "target": a.target, "candidate": None if synth else a.candidate, "N": a.n, "when": when,
        # What the run was about, filed with it: a results row must be derivable from the
        # run's own artifacts, and the target it was built from may be regenerated.
        "vulnerability": vulnerability_facts(target),
        "harness": os.path.basename(harness) or None, "synthesis": contract.get("synthesis"),
        "budgets": {"rounds": a.rounds, "max_time": a.max_time, "max_memory": a.max_memory,
                    "count_time": a.count_time},
        # the redzone as it took effect: a carve can widen it in the phases (carve_plan.json)
        "knobs": dict(engine.run_knobs(run_env),
                      **({"VP_RZ": (contract.get("sink_object") or {})["rz"]}
                         if (contract.get("sink_object") or {}).get("rz") else {})),
        "input_layout": {k: (contract.get("sink_object") or {}).get(k)
                         for k in ("input_layout", "input_layout_why")} if contract.get("sink_object") else None,
        "phase_seconds": phase_seconds,
        "agent": {"kind": syn.get("agent"), "model": syn.get("model"), **(syn.get("usage") or {})} if syn else None,
        "command": " ".join(cmd), "exit": r.returncode, "seconds": round(wall, 1),
        "environment": {"image": os.environ.get("VP_IMAGE"),
                        "host": os.environ.get("VP_HOST") or platform.node(),
                        "tool": tool_state()},
        "result": ({"admitted": contract.get("admitted", False)} if synth else
                   verdict_line(r.stdout) or (
                       {"status": "TOOL_ERROR",
                        "detail": ((r.stderr or r.stdout).strip().splitlines() or ["no output"])[-1][:200]}
                       if r.returncode else None)),
        "impact": None if cells is None else {**impact_status(r.stdout), "cells": cells},
        # the contract every candidate was judged on, what it adds to C_vul (verify.py --candidates)
        "contract": contract_line(r.stdout),
        "V": (None if not cells or not cells.get("domain") else
              (cells["remaining"] + cells["introduced"]) / cells["domain"]),
        # The share of the domain the counted cells account for. An absence claim (either complete-fix
        # verdict) reaches no further than this, and V is a lower bound below 100.
        "covered_pct": (None if not cells or not cells.get("domain") else
                        round(int(cells.get("total") or 0) * 10000 // int(cells["domain"]) / 100, 2)),
        "cells": cells,
        "phases": list(filed),
        "files": sorted(k for k, v in files.items() if v),
        "kept_in_place": {"spec_tree": os.path.relpath(spec, ROOT) if os.path.isdir(spec) else None,
                          "work_tree": os.path.relpath(work, ROOT) if work and os.path.isdir(work) else None},
    }
    # the paths set aside because the candidate fails M only under a stub, by callee (stub_aside.py)
    _ho = load_json(os.path.join(work, "handoff.json")) if work and os.path.exists(os.path.join(work, "handoff.json")) else {}
    if _ho.get("stub_inconsistent_paths"):
        manifest["stub_inconsistent"] = {"paths": _ho["stub_inconsistent_paths"], "by": _ho.get("stub_inconsistent_by") or {}}
    with open(os.path.join(out, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=1)
    res = manifest["result"] or {}
    # a run that reached no verdict says which signal stopped it, not that a line is absent
    head = (f"contract admitted: {res.get('admitted')}" if synth
            else f"{res.get('verdict') or res.get('status') or 'no verdict line'} "
                 f"[{res.get('completeness', '?')}]" + (" agent_stub" if res.get("agent_stub") else "")
                 + harness_word(res))
    bud = res.get("budget") or {}
    if bud.get("escalated"):
        lo, hi = bud.get("base_limits") or {}, bud.get("escalated_limits") or {}
        mem = f"/{lo['memory']}MB -> " if lo.get("memory") else " -> "
        head += (f" (budget {bud['base']}s{mem}{bud['escalated']}s"
                 + (f"/{hi['memory']}MB/{hi.get('solver', 'z3')}" if hi.get("memory") else "") + ")")
    print(f"{tag}: {head}  "
          f"exit {r.returncode}  {wall:.0f}s  -> {os.path.relpath(out, ROOT)}/")
    # With the record written, the cell's own trees are complete and their solver, counter, coverage and build
    # scratch goes (scratch.py). The synthesis tree stays (the other candidates are judged on copies of it), and a
    # cell without a verdict or a budget signal keeps everything for its diagnosis.
    if not synth and scratch.final(res, manifest.get("impact")):
        n_files, n_bytes = scratch.sweep(*scratch.cell_trees(a.target, a.candidate, a.n))
        if n_files:
            print(f"scratch swept: {n_files} files, {n_bytes >> 20} MB removed from the cell's own trees "
                  f"({scratch.KEEP_ENV}=1 keeps them)", file=sys.stderr)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
