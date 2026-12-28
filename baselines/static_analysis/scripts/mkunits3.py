#!/usr/bin/env python3
"""mkunits3.py: lay out one unit per (task, version) of the reported runs (REPORTED_RUNS), with mkunits2's own
code, plus a module-only unit where a version has no admitted harness (no run, or no harness.c): sb_module.c and
the meta the module-alone setting needs. With STATIC_PREV_ROOT set, the results of an earlier run are reused where
a unit's sig is the same (same run, harness, closure, module and vulnerable source)."""
import json, os, re, sys, shutil, glob, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("STATIC_ROOT") or os.path.dirname(HERE)
B1 = os.environ.get("STATIC_PREV_ROOT", "")
src = open(os.path.join(HERE, "mkunits2.py")).read()
src = src[:src.rindex('\nif __name__ == "__main__":')]                       # everything but the call
g = {"__file__": os.path.join(HERE, "mkunits2.py"), "__name__": "mkunits2"}
exec(compile(src, "mkunits2.py", "exec"), g)
A = g["A"]
_st = g["source_tree"]
def source_tree(t, d, src_tdir):
    """as mkunits2's, but a tree an earlier run already unpacked is linked, not unpacked again"""
    if d.get("source") and not os.path.isdir(os.path.join(src_tdir, d["source"])):
        root = os.path.join(W, "src", f"src_{t}"); b1 = os.path.join(B1, "src", f"src_{t}")
        if B1 and not os.path.lexists(root) and os.path.exists(b1):
            os.makedirs(os.path.dirname(root), exist_ok=True)
            os.symlink(os.path.realpath(b1), root)
    return _st(t, d, src_tdir)
g["source_tree"] = source_tree
SLOT = {"developer": "patched", "claude": "claude_opus_4_6", "gemini": "gemini_3_1_pro", "gpt": "gpt_5_4_codex"}

def cand_dir(base, prefix):
    """the candidate's full name under a task's batch directory (targets_<cand>), or from the module files"""
    for p in sorted(glob.glob(os.path.join(base, "targets_" + prefix + "*"))):
        return os.path.basename(p)[len("targets_"):]
    return None

def module_only(task, t, label, troot, cand, verdict, batch, why):
    d = json.load(open(os.path.join(troot, t + ".json")))
    tdir0 = os.path.join(troot, d["dir"])
    srcf = d.get("vulnerable", "vul.c") if label == "vul" else ("patched.c" if label == "developer" else cand + ".c")
    if not os.path.exists(os.path.join(tdir0, srcf)):
        return None, f"no {srcf} in {tdir0}"
    sig = hashlib.sha1()
    for f in (os.path.join(tdir0, srcf), os.path.join(tdir0, d.get("vulnerable", "vul.c"))):
        sig.update(open(f, "rb").read())
    sig = "module-only " + tdir0 + " " + sig.hexdigest()
    udir = os.path.join(W, "units", t, label)
    try:
        if json.load(open(os.path.join(udir, "meta.json"))).get("sig") == sig:
            return False, ""
    except (OSError, ValueError):
        pass
    tdir = os.path.join(W, "targets", t, label)
    g["snapshot"](tdir0, tdir, None)
    tree = source_tree(t, d, tdir0)
    frame = d["report"]["frame"]; L = int(frame[3])
    vtext, first = g["blank_line_directives"](open(os.path.join(tdir0, d.get("vulnerable", "vul.c")), errors="replace").read())
    p0, N0 = first; Lphys = L - N0 + p0 + 1
    vlines = vtext.split("\n"); span = g["stmt_span"](vlines, Lphys)
    text, _ = g["blank_line_directives"](open(os.path.join(tdir0, srcf), errors="replace").read())
    os.makedirs(udir, exist_ok=True)
    for f in os.listdir(udir):
        p = os.path.join(udir, f); shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    open(os.path.join(udir, "sb_module.c"), "w").write(text)
    reported = span if label == "vul" else g["map_lines"](vlines, text.split("\n"), span)
    meta = {"task": task, "target": t, "version": label, "candidate": "vul" if label == "vul" else cand, "source": srcf,
            "function": d["function"], "N": None, "report_line": L, "report_line_phys_vul": Lphys, "reported_lines": reported,
            "vul_span": span, "cflags": g["cflags"](d, tdir, tree), "hdefs": [], "module_only": True, "module_only_why": why,
            "verdict": "vulnerable" if label == "vul" else verdict, "kind": "", "batch": batch, "run": "", "sig": sig,
            "frame": frame, "report_kind": d["report"].get("kind"), "report_access": d["report"].get("access")}
    json.dump(meta, open(os.path.join(udir, "meta.json"), "w"), indent=1)
    return True, ""

def main():
    rep = json.load(open(os.environ.get("REPORTED_RUNS") or os.path.join(W, "reported.json")))
    want = set(sys.argv[1:])
    tasks = {}
    for t, s, v, res, batch, cand, run in rep:
        if s != "noop" and (not want or t in want):
            tasks.setdefault(t, {})[s] = (v, res or "", batch, cand, run)
    n = new = mo = 0; skipped = []; reused = 0
    for task, cells_ in sorted(tasks.items()):
        full, mods = {}, {}
        for s, (v, res, batch, cand, run) in cells_.items():
            base = os.path.join(A, batch, task)
            cd = cand_dir(base, SLOT[s])
            c, why = None, "no run of this version"
            if run and cd is None and "_N" in run:
                cd = run[len(task) + 1:run.rindex("_N")]
            if run and cd:
                rd = os.path.join(base, "tool_" + cd, "runs", run)
                verdict = res if res.startswith(("Complete fix", "Incomplete fix")) else ""
                if v == "inc": verdict = "Incomplete fix (paper)" if not verdict.startswith("Incomplete") else verdict
                c, why = g["cell"]([task, "FINALIZED", cd, "", "", batch, " ".join(verdict.split()), rd])
            if c is not None:
                full[s] = c
            else:
                mods[s] = (base, cd, res, batch, why)
        try:
            if full:
                bl = "developer" if "developer" in full else sorted(full)[0]
                b = full[bl]
                new += g["unit"](task, "vul", b, b["d"].get("vulnerable", "vul.c"), vul_of=bl); n += 1
                for s, c in full.items():
                    new += g["unit"](task, s, c, "patched.c" if s == "developer" else c["cand"] + ".c"); n += 1
            for s, (base, cd, res, batch, why) in mods.items():
                # the module files of a version without a run lie in the developer's (or any) target directory
                troots = [os.path.join(base, "targets_" + x) for x in ([cd] if cd else []) + ["patched"]] + sorted(glob.glob(os.path.join(base, "targets_*")))
                troot = next((x for x in troots if os.path.exists(os.path.join(x, task + ".json"))), None)
                if troot is None:
                    skipped.append(f"{task} {s}: no target directory under {base}"); continue
                if cd is None:
                    d = json.load(open(os.path.join(troot, task + ".json")))
                    fs = sorted(glob.glob(os.path.join(troot, d["dir"], SLOT[s] + "*.c")))
                    cd = os.path.basename(fs[0])[:-2] if fs else None
                if s != "developer" and cd is None:
                    skipped.append(f"{task} {s}: no module file of this patch"); continue
                r, why2 = module_only(task, task, s, troot, cd or "patched", "", batch, why)
                if r is None: skipped.append(f"{task} {s}: {why2}"); continue
                new += bool(r); n += 1; mo += 1; last = (troot, batch)
            if not full and mods:
                r2, why2 = module_only(task, task, "vul", last[0], "vul", "", last[1], "no admitted harness for this vulnerability")
                if r2 is None: skipped.append(f"{task} vul: {why2}")
                else: new += bool(r2); n += 1; mo += 1
        except Exception as e:
            skipped.append(f"{task}: {type(e).__name__}: {str(e)[:200]}")
    # reuse the earlier results of a unit laid out from the same run, harness, closure, module and vulnerable source
    for mp in sorted(glob.glob(os.path.join(W, "units", "*", "*", "meta.json"))) if B1 else []:
        u = os.path.dirname(mp); m = json.load(open(mp)); t, lab = m["target"], m["version"]
        o = os.path.join(B1, "units", t, lab)
        try:
            om = json.load(open(os.path.join(o, "meta.json")))
        except (OSError, ValueError):
            continue
        same = om.get("sig") == m.get("sig") and all(
            open(os.path.join(o, f), "rb").read() == open(os.path.join(u, f), "rb").read()
            for f in ("sb_module.c", "sb_harness.c", "sb_harness_orig.c", "sb_pf.h", "sb_unit_h.c") if os.path.exists(os.path.join(u, f)))
        strip = lambda fl: [re.sub("(%s|%s)" % (re.escape(B1), re.escape(W)), "W", x) for x in fl]
        same = same and strip(om.get("cflags", [])) == strip(m.get("cflags", [])) and om.get("hdefs") == m.get("hdefs") \
            and om.get("reported_lines") == m.get("reported_lines") and om.get("function") == m.get("function")
        if same and not os.path.exists(os.path.join(u, "out")):
            os.makedirs(os.path.join(u, "out"))
            for f in glob.glob(os.path.join(o, "out", "*.json")):
                shutil.copy2(f, os.path.join(u, "out"))
            open(os.path.join(u, "out", "REUSED_FROM"), "w").write(o + "\n"); reused += 1
    print(n, "units,", new, "laid out,", mo, "module-only,", reused, "reused from the earlier run,", len(tasks), "tasks")
    for s in skipped:
        print("SKIPPED", s)
main()
