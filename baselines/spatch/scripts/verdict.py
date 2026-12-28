#!/usr/bin/env python3
"""Host side: turns SPatch's per-commit records (events/*.json, DSE path records) into one verdict per patch.
Path conditions are compared with SPatch's own split/z3helper.py (isEqual / isImply on ConditionContainer)."""
import sys, os, json, glob, re, hashlib, csv
S = os.path.join(os.environ.get('BASELINES_ROOT', '.'), 'spatch')
sys.path.insert(0, S + "/SPatch/main/split"); sys.path.insert(0, S + "/py3shim")  # condition_container.py is Python 2 only in its __main__ test
from condition_container import ConditionContainer
import z3helper
os.chdir(S + "/SPatch/main/DSE_juxta/analyzer")  # proof.z3.template lives here

class Z3H(z3helper.Z3Helper):
    # upstream runPyFile uses Python 2 reload() and the imply template names __z3_im while proof() reads __z3_eq
    def runPyFile(self, fn):
        src = open(fn).read().replace("__z3_im = ", "__z3_eq = ")
        src = src.replace("from z3 import *\n", "from z3 import *\nset_param('timeout', 20000)\n", 1)
        src = src.replace('if __name__ == "__main__":\n    proof()', "")
        g = {}
        exec(compile(src, fn, "exec"), g)
        return g["proof"]()
    def _Z3Helper__saveToPyFile(self, z3fstr, z3filename=None):
        # upstream writes one fixed _tmp_z3.py in the cwd; use one file per process
        fn = S + "/scratch/z3tmp/_tmp_z3_%d.py" % os.getpid()
        open(fn, "w").write(z3fstr)
        return fn
Z = Z3H()
os.makedirs(S + "/scratch/z3tmp", exist_ok=True)

def sym(expr):
    return "v_" + hashlib.md5(expr.strip().encode()).hexdigest()[:12]
def normalize(cond):
    """Replace every (S.. # expr) and (E # expr) operand by an opaque symbol named after its text, so that
    z3helper can parse it (it rejects E operands and non-identifier symbols); the same text maps to the same symbol."""
    out, i = "", 0
    while i < len(cond):
        m = re.match(r"\((S\d*|E) # ", cond[i:])
        if m:
            depth, j = 0, i
            while j < len(cond):
                if cond[j] == "(": depth += 1
                elif cond[j] == ")":
                    depth -= 1
                    if depth == 0: break
                j += 1
            inner = cond[i + len(m.group(0)):j]
            out += "(S64 # %s)" % sym(inner); i = j + 1
        else:
            out += cond[i]; i += 1
    return out
def parse_fss(fn, func):
    """-> {return value text: [ [condition, ...] per path ]} for paths of `func`."""
    paths, cur = {}, None
    if not os.path.exists(fn): return None
    for line in open(fn, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("@LOCATION:"):
            cur = {"conds": []}
        elif cur is None: continue
        elif line.startswith("@FUNCTION:"): cur["func"] = line.split(":", 1)[1].strip()
        elif line.startswith("@RETURN:"):
            cur["ret"] = line.split(":", 1)[1].strip()
            if cur.get("func", "").startswith(func + "("):
                paths.setdefault(cur["ret"], []).append(cur["conds"])
        elif line.startswith("@CONDITION:"):
            c = line.split(":", 1)[1].strip()
            if c != "nil": cur["conds"].append(c)
    return paths
def dnf(plist):
    return ConditionContainer(isCNF=False, conditions=[ConditionContainer(isCNF=True, conditions=[normalize(c) for c in p]) for p in plist])
def compare(orig, mini):
    """SPatch analyzer.py intent: per return value, equal path conditions, or patched implies original."""
    res = {"equal": [], "restricted": [], "changed": [], "lost": [], "new": [], "z3_error": []}
    for k in orig:
        if k not in mini: res["lost"].append(k); continue
        a, b = dnf(mini[k]), dnf(orig[k])
        try:
            if Z.isEqual(a, b): res["equal"].append(k)
            elif Z.isImply(a, b): res["restricted"].append(k)
            else: res["changed"].append(k)
        except TimeoutError:
            raise
        except BaseException as e:
            res["z3_error"].append("%s: %s" % (k, type(e).__name__))
    res["new"] = [k for k in mini if k not in orig]
    return res

def verdict_for(ev):
    E = ev["events"]; kinds = [e["kind"] for e in E]
    if ev["status"] == "timeout": return "error", "SPatch stage timed out (%ss)" % ev["seconds"], {}
    if ev["status"] == "exception":
        last = ev["error"].strip().splitlines()[-1] if ev["error"] else ""
        return "error", "SPatch raised: " + last[:200], {}
    funcs = {}
    for e in E:
        if e["kind"] == "changed_functions":
            for f in e["funcs"]: funcs[(e["file"], f)] = {"state": "no_change_units"}
    for e in E:
        k = (e.get("file"), e.get("func"))
        if k not in funcs: continue
        if e["kind"] in ("no_dataflow_result", "bad_dataflow_result", "no_compile_command", "no_function_range"):
            funcs[k]["state"] = e["kind"]
        elif e["kind"] == "change_units":
            funcs[k].update(state="split", n_cus=e["n_cus"], n_valid=e["n_valid"])
        elif e["kind"] == "minified_compiles": funcs[k]["compiles"] = True
        elif e["kind"] == "minified_compile_error": funcs[k]["compiles"] = False
    for d in ev.get("dse", []):
        k = (d["file"], d["func"])
        if k not in funcs: continue
        f = funcs[k]
        f["dse_inputs"] = True
        if d["dl1_empty"] and d["dl6_empty"]:
            f["dse"] = "not_needed"; continue
        run = d.get("dse_run")
        if not run: f["dse"] = "dse_not_run"; continue
        if run["orig"][0] != "ok" or run["minified"][0] != "ok":
            f["dse"] = "dse_%s" % (run["orig"][0] if run["orig"][0] != "ok" else run["minified"][0]); continue
        cf = "%s/cmp/%s_%s.json" % (ev["_R"], ev["cand"], os.path.basename(d["dir"]))
        if os.path.exists(cf):
            f.update(json.load(open(cf))); continue
        o = parse_fss(d["dir"].replace("/w/", ev["_R"] + "/w/", 1) + "/orig.fss", d["func"])
        m = parse_fss(d["dir"].replace("/w/", ev["_R"] + "/w/", 1) + "/minified.fss", d["func"])
        if not o or not m: f["dse"] = "dse_no_paths"; continue
        import signal
        def _al(*_): raise TimeoutError()
        signal.signal(signal.SIGALRM, _al); signal.alarm(int(os.environ.get("CMP_TIMEOUT", "300")))
        try:
            c = compare(o, m)
        except TimeoutError:
            f["dse"] = "z3_timeout"
            os.makedirs(os.path.dirname(cf), exist_ok=True); json.dump({"dse": "z3_timeout"}, open(cf, "w"))
            continue
        finally:
            signal.alarm(0)
        f["cmp"] = c
        if c["z3_error"]: f["dse"] = "z3_error"
        elif c["changed"] or c["lost"]: f["dse"] = "behavior_differs"
        else: f["dse"] = "no_difference"
        os.makedirs(os.path.dirname(cf), exist_ok=True)
        json.dump({"cmp": c, "dse": f["dse"]}, open(cf, "w"))
    notes = sorted(set(e["kind"] for e in E if e["kind"] in ("non_c_file", "added_or_deleted_file", "file_not_in_makelog")))
    if not funcs:
        why = []
        empty = sorted(set(e["file"] for e in E if e["kind"] == "changed_functions" and not e["funcs"]))
        if empty: why.append("Joern found no function enclosing the changed lines in " + ", ".join(empty))
        for k in notes:
            why.append(k + ": " + ", ".join(sorted(set(e["file"] for e in E if e["kind"] == k))))
        return "not_analyzed", ("; ".join(why) or "no changed C function found")[:300], {"notes": notes}
    safe_cu = 0; total_cu = 0; unknown = []; unsafe = []
    skipped = []
    for k, f in funcs.items():
        name = k[1]
        if f["state"] == "no_change_units":
            # SPatch's own diff of the extracted old/new function gave no edit action (or one version is missing,
            # i.e. an added/removed function, which SPatch does not handle); SPatch silently skips it
            skipped.append(name); continue
        if f["state"] != "split": unknown.append("%s: %s" % (name, f["state"])); continue
        total_cu += f["n_cus"]
        if f["n_valid"] == 0: unsafe.append("%s: all %d CUs blacklisted (loop/pointer)" % (name, f["n_cus"])); continue
        if not f.get("compiles"): unsafe.append("%s: minified function does not compile" % name); continue
        dse = f.get("dse", "dse_not_reached")
        if dse in ("not_needed", "no_difference"):
            safe_cu += f["n_valid"]
            if f["n_valid"] < f["n_cus"]: unsafe.append("%s: %d of %d CUs blacklisted" % (name, f["n_cus"] - f["n_valid"], f["n_cus"]))
        elif dse == "behavior_differs": unsafe.append("%s: DSE path conditions differ" % name)
        else: unknown.append("%s: %s" % (name, dse))
    detail = {"functions": {"%s:%s" % k: v for k, v in funcs.items()}, "notes": notes}
    if skipped:
        unsafe_note = "skipped by SPatch (no edit action in extracted function): " + ", ".join(sorted(skipped))
    else:
        unsafe_note = ""
    if not total_cu and not unknown and not unsafe:
        return "not_analyzed", unsafe_note or "no change unit", detail
    tail = ("; " + unsafe_note) if unsafe_note else ""
    if unknown and not safe_cu and not unsafe:
        return "unknown", ("; ".join(unknown) + tail)[:400], detail
    if safe_cu and not unsafe and not unknown:
        return "safe", ("all %d CUs safe" % safe_cu + tail)[:400], detail
    if safe_cu:
        return "partially_safe", ("%d CUs safe; " % safe_cu + "; ".join(unsafe + unknown) + tail)[:400], detail
    if unsafe and not unknown:
        return "not_safe", ("; ".join(unsafe) + tail)[:400], detail
    return "unknown", ("; ".join(unsafe + unknown) + tail)[:400], detail

CANDS = {"dev": "developer", "claude": "claude-opus-4.6", "gemini": "gemini-3.1-pro", "gpt": "gpt-5.4-codex"}
def task_rows(R):
    T = os.path.basename(R); rows = []
    st = {}
    if os.path.exists(R + "/w/apply_status.txt"):
        for l in open(R + "/w/apply_status.txt"):
            p = l.split(); st[p[0]] = p[1]
    finished = os.path.exists(R + "/task.log") and "\nend " in open(R + "/task.log").read()
    for c in CANDS:
        evf = R + "/w/events/%s.json" % c
        cache = R + "/verdict_%s.json" % c
        if not finished:
            rows.append({"task": T, "candidate": CANDS[c], "spatch_verdict": "pending", "reason": "run not finished", "seconds": 0})
            continue
        if os.path.exists(evf):
            if True:
                ev = json.load(open(evf)); ev["_R"] = R
                v, why, det = verdict_for(ev)
                secs = round(ev["seconds"] + sum(d.get("dse_run", {}).get("seconds", 0) for d in ev.get("dse", [])), 1)
                det = dict(det); det.update(verdict=v, reason=why, seconds=secs)
                json.dump(det, open(cache, "w"), indent=1, default=str)
        elif st.get(c):
            v, why, secs = "error", {"NOPATCH": "no patch file", "NOAPPLY": "patch does not apply to the -vul source",
                                     "EMPTY_IN_REPO": "patch changes no file under the project repository",
                                     "OK": "no SPatch record (task run aborted)"}.get(st[c], st[c]), 0
        else:
            v, why, secs = "error", "task setup failed before the patch was applied", 0
        rows.append({"task": T, "candidate": CANDS[c], "spatch_verdict": v, "reason": why, "seconds": secs})
    return rows

if __name__ == "__main__":
    from multiprocessing import Pool
    Rs = sorted(glob.glob(os.environ.get("RUNS", S + "/runs") + "/*"))
    with Pool(int(os.environ.get("NPROC", "4"))) as pool:
        allrows = pool.map(task_rows, Rs, chunksize=1)
    w = csv.DictWriter(sys.stdout, fieldnames=["task", "candidate", "spatch_verdict", "reason", "seconds"]); w.writeheader()
    for rows in allrows: w.writerows(rows)
