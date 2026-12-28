#!/usr/bin/env python3
"""Run one analyzer on one unit in one setting, inside the analyzers' image.
  run_unit.py UNIT_DIR ANALYZER SETTING    ANALYZER: csa | ikos | codeql; SETTING: mod | h
Writes UNIT_DIR/out/<ANALYZER>_<SETTING>.json: status, seconds, every finding with its
file and line, and the raw output beside it."""
import json, os, re, shutil, sqlite3, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("STATIC_ROOT") or os.path.dirname(HERE)
OLD = os.environ.get("CODEQL_ROOT", ".")   # the CodeQL bundle is unpacked in CODEQL_ROOT/codeql
RT = os.path.join(HERE, "rt")
CODEQL = os.path.join(OLD, "codeql", "codeql", "codeql")
TIMEOUT = int(os.environ.get("SB_TIMEOUT", "900"))
CSA_CHECKERS = "core,unix,alpha.security.ArrayBoundV2,alpha.security.ReturnPtrRange,alpha.unix.cstring.OutOfBounds" \
    + os.environ.get("SB_CSA_EXTRA", "")
CQ_IDS = ["cpp/overflow-buffer", "cpp/static-buffer-overflow", "cpp/overrunning-write",
          "cpp/very-likely-overrunning-write", "cpp/unbounded-write", "cpp/overflow-destination"]


def run(cmd, cwd, timeout=TIMEOUT, env=None):
    t0 = time.time()
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, r.stdout, r.stderr, time.time() - t0, False
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return -9, out, err, time.time() - t0, True


def fnrange(u, meta):
    """[first, last] physical line of the function under test's definition in sb_module.c."""
    p = os.path.join(u, "out", "fnrange.json")
    if os.path.exists(p):
        return json.load(open(p))
    fn = meta["function"]
    rc, out, err, _, _ = run(["clang-14", "-fsyntax-only", "-w", *meta["cflags"], "-Xclang", "-ast-dump=json",
                              "-Xclang", f"-ast-dump-filter={fn}", "sb_module.c"], u, 300)
    src = open(os.path.join(u, "sb_module.c"), "rb").read()
    dec, i, best = json.JSONDecoder(), 0, None
    while i < len(out):
        while i < len(out) and out[i] != "{":
            i += 1
        if i >= len(out):
            break
        obj, i = dec.raw_decode(out, i)
        if obj.get("kind") == "FunctionDecl" and obj.get("name") == fn and \
                any(c.get("kind") == "CompoundStmt" for c in obj.get("inner", [])):
            def off(loc):
                loc = loc.get("expansionLoc", loc)
                return loc.get("offset")
            b, e = off(obj["range"]["begin"]), off(obj["range"]["end"])
            if b is not None and e is not None:
                best = [src.count(b"\n", 0, b) + 1, src.count(b"\n", 0, e) + 1]
    res = {"range": best, "rc": rc, "err": err[-2000:] if best is None else ""}
    json.dump(res, open(p, "w"))
    return res


def hmode(u, meta):
    """single: the harness appended to the module compiles as one unit; split: it does
    not (the harness declares the module's names with its own types, as a separate unit
    may), so the harness is its own unit, linked (IKOS), traced with it (CodeQL), or
    reached through cross-translation-unit analysis (CSA), as the tool builds it."""
    p = os.path.join(u, "out", "hmode.json")
    if os.path.exists(p):
        return json.load(open(p))["mode"]
    rc, so, se, _, _ = run(["clang-14", "-fsyntax-only", *flags(meta, "h"), "sb_unit_h.c"], u, 300)
    mode = "single" if rc == 0 else "split"
    if mode == "split":
        tdir = next(f[2:] for f in meta["cflags"] if f.startswith("-I"))
        orig = open(os.path.join(u, "sb_harness_orig.c")).read()
        open(os.path.join(u, "sb_harness_own.c"), "w").write(orig)
        open(os.path.join(u, "sb_unit_h2.c"), "w").write(
            '#include "sb_harness_own.c"\n#include "vp_model.h"\n#define SB_SPLIT 1\n#include "sb_pf.h"\n')
    json.dump({"mode": mode, "error": "" if rc == 0 else (se.strip().splitlines() or [""])[0][:300]}, open(p, "w"))
    return mode


def flags(meta, setting):
    f = ["-w", *meta["cflags"]]
    if setting in ("h", "hd"):
        f += [f"-I{RT}", "-isystem", os.path.join(RT, "sys"), *meta["hdefs"]]
    return f


def src_of(setting):
    """hd is the harness setting under a raised CSA inlining budget."""
    return "sb_module.c" if setting == "mod" else "sb_unit_h.c"


def entry(meta, setting):
    return meta["function"] if setting == "mod" else "main"


def loc_file_line(pl):
    uri = pl.get("artifactLocation", {}).get("uri", "")
    return os.path.basename(uri.replace("file://", "")), pl.get("region", {}).get("startLine")


def ctu_prepare(u, meta, out):
    """The module's AST and its external definition map, for CTU analysis of the harness unit."""
    d = os.path.join(out, "ctu") if os.path.basename(out) == "out" else os.path.join(out, "ctu_probe")
    os.makedirs(d, exist_ok=True)
    ast = os.path.join(d, "sb_module.ast")
    rc, so, se, _, _ = run(["clang-14", "-emit-ast", "-w", *meta["cflags"], "sb_module.c", "-o", ast], u, 600)
    if rc:
        return None, se
    rc, so, se, _, _ = run(["clang-extdef-mapping-14", "sb_module.c", "--", "-w", *meta["cflags"]], u, 600)
    if rc:
        return None, se
    lines = []
    for l in so.splitlines():
        usr, _, path = l.rpartition(" ")
        if usr:
            lines.append(f"{usr} {ast}")
    open(os.path.join(d, "externalDefMap.txt"), "w").write("\n".join(lines) + "\n")
    return d, ""


def csa_probe(u, meta, fr, ctu_flags_fn, deep=()):
    """Does the analysis from main reach the function under test? The same run on a copy
    whose function body starts with clang_analyzer_warnIfReached()."""
    pd = os.path.join(u, "out", "probe_hd" if deep else "probe_h")
    shutil.rmtree(pd, ignore_errors=True)
    os.makedirs(pd)
    for f in os.listdir(u):
        if f.startswith("sb_") and os.path.isfile(os.path.join(u, f)):
            shutil.copy(os.path.join(u, f), pd)
    lines = open(os.path.join(pd, "sb_module.c")).read().split("\n")
    for i in range(fr[0] - 1, fr[1]):
        k = lines[i].find("{")
        if k >= 0:
            lines[i] = lines[i][:k + 1] + " clang_analyzer_warnIfReached();" + lines[i][k + 1:]
            break
    else:
        return None
    lines[0] = "void clang_analyzer_warnIfReached(void); " + lines[0]
    open(os.path.join(pd, "sb_module.c"), "w").write("\n".join(lines))
    ctu, src = ctu_flags_fn(pd)
    if ctu is None:
        return None
    cmd = ["clang-14", "--analyze", *ctu, *deep, "-Xclang", "-analyzer-output=text",
           "-Xclang", f"-analyzer-checker={CSA_CHECKERS},debug.ExprInspection",
           "-Xclang", "-analyze-function=main", "-Xclang", "-analyzer-opt-analyze-headers",
           *flags(meta, "h"), src, "-o", os.path.join(pd, "x.plist")]
    rc, so, se, secs, to = run(cmd, pd)
    return bool(re.search(r"sb_module\.c:\d+:\d+: warning: REACHABLE", se + so))


def csa(u, meta, setting, out):
    sarif = os.path.join(out, f"csa_{setting}.sarif")
    src, ctu = src_of(setting), []
    def ctu_flags(where):
        d, err = ctu_prepare(where, meta, where if where != u else out)
        if d is None:
            return None, err
        f = []
        for c in ("experimental-enable-naive-ctu-analysis=true", f"ctu-dir={d}", "display-ctu-progress=true"):
            f += ["-Xclang", "-analyzer-config", "-Xclang", c]
        return f, "sb_unit_h2.c"
    split = setting in ("h", "hd") and hmode(u, meta) == "split"
    if split:
        ctu, src = ctu_flags(u)
        if ctu is None:
            return {"status": "error", "seconds": 0, "findings": [], "error": "CTU preparation: " + src.strip()[-300:]}
    deep = []
    if setting == "hd":      # the same run with the inlining budget raised, so large callees are inlined
        deep = ["-Xclang", "-analyzer-config", "-Xclang",
                "max-inlinable-size=100000,max-nodes=2250000,max-times-inline-large=1000"]
    cmd = ["clang-14", "--analyze", *ctu, *deep, "-Xclang", "-analyzer-output=sarif", "-o", sarif,
           "-Xclang", f"-analyzer-checker={CSA_CHECKERS}",
           "-Xclang", f"-analyze-function={entry(meta, setting)}", "-Xclang", "-analyzer-opt-analyze-headers",
           *flags(meta, setting), src]
    rc, so, se, secs, to = run(cmd, u)
    open(os.path.join(out, f"csa_{setting}.log"), "w").write(se + so)
    res = {"status": "timeout" if to else ("ok" if rc == 0 else "error"), "seconds": round(secs, 2), "findings": []}
    if rc != 0 and not to:
        res["error"] = (se.strip().splitlines() or [""])[-1][:300]
    if setting in ("h", "hd") and rc == 0 and not to:
        fr = fnrange(u, meta).get("range")
        if fr:
            res["reached"] = csa_probe(u, meta, fr, ctu_flags if split else (lambda pd: ([], "sb_unit_h.c")), deep)
    if os.path.exists(sarif):
        s = json.load(open(sarif))
        for run_ in s.get("runs", []):
            for r in run_.get("results", []):
                f, l = loc_file_line(r["locations"][0]["physicalLocation"])
                path = []
                for cf in r.get("codeFlows", []):
                    for tf in cf.get("threadFlows", []):
                        for x in tf.get("locations", []):
                            pf, pl = loc_file_line(x["location"]["physicalLocation"])
                            path.append([pf, pl])
                res["findings"].append({"rule": r.get("ruleId"), "msg": r.get("message", {}).get("text", ""),
                                        "file": f, "line": l, "path": path})
    return res


def ikos(u, meta, setting, out):
    bc = os.path.join(out, f"ikos_{setting}.bc")
    db = os.path.join(out, f"ikos_{setting}.db")
    if os.path.exists(db):
        os.remove(db)
    cc = ["clang-14", "-c", "-emit-llvm", "-g", "-O0", "-Xclang", "-disable-O0-optnone", "-D__IKOS__",
          "-I/opt/ikos/include"]
    if setting in ("h", "hd") and hmode(u, meta) == "split":
        t0 = time.time()
        rc, so, se, _, _ = run(cc + [*flags(meta, "mod"), "sb_module.c", "-o", bc + ".m"], u, 300)
        if rc == 0:
            rc, so, se, _, _ = run(cc + [*flags(meta, "h"), "sb_unit_h2.c", "-o", bc + ".h"], u, 300)
        if rc == 0:
            rc, so, se, _, _ = run(["llvm-link-14", bc + ".h", bc + ".m", "-o", bc], u, 300)
        secs0 = time.time() - t0
    else:
        rc, so, se, secs0, to = run(cc + [*flags(meta, setting), src_of(setting), "-o", bc], u, 300)
    lowered = 0
    if rc == 0:
        lowered = lower_fneg(bc, u)
    if rc != 0:
        open(os.path.join(out, f"ikos_{setting}.log"), "w").write(se + so)
        return {"status": "compile_error", "seconds": round(secs0, 2), "findings": [],
                "error": (se.strip().splitlines() or [""])[-1][:300]}
    cmd = ["ikos", "-a", "boa", f"--entry-points={entry(meta, setting)}", "-o", db, "--format=no", bc]
    rc, so, se, secs, to = run(cmd, u)
    open(os.path.join(out, f"ikos_{setting}.log"), "w").write(se + so)
    res = {"status": "timeout" if to else ("ok" if rc == 0 else "error"), "seconds": round(secs, 2),
           "compile_seconds": round(secs0, 2), "findings": [], "fneg_lowered": lowered}
    if rc != 0 and not to:
        res["error"] = (se.strip().splitlines() or [""])[-1][:300]
    if os.path.exists(db) and not to:
        res["findings"] = ikos_findings(db)
        c = sqlite3.connect(db)
        st = [r[0] for r in c.execute("""select ch.status from checks ch join statements s on ch.statement_id = s.id
                 join functions fn on s.function_id = fn.id where fn.name = ?""", (meta["function"],))]
        res["checks_in_function"] = len(st)
        res["reached"] = any(x in (0, 1, 2) for x in st) if st else None
        rc, so, se, _, _ = run(["ikos-report", "--status-filter=error,warning", "--format=text", db], u, 300)
        msgs = {}
        for m in re.finditer(r"^(.*?):(\d+):(\d+): (warning|error): (.*)$", so, re.M):
            msgs.setdefault((os.path.basename(m.group(1)), int(m.group(2)), int(m.group(3))), m.group(5)[:300])
        for f in res["findings"]:
            f["msg"] = msgs.get((f["file"], f["line"], f["column"]), "")
    return res


FNEG = re.compile(r"^(\s*%[-\w.$]+ = )fneg ((?:(?:fast|nnan|ninf|nsz|arcp|contract|afn|reassoc) )*)(half|float|double|x86_fp80|fp128) (.*)$", re.M)


def lower_fneg(bc, u):
    """IKOS 3.5 has no fneg; `fneg T x` is `fsub T -0.0, x`. Returns how many were lowered."""
    rc, so, se, _, _ = run(["llvm-dis-14", bc, "-o", "-"], u, 300)
    if rc or " fneg " not in so:
        return 0
    txt, n = FNEG.subn(lambda m: f"{m.group(1)}fsub {m.group(2)}{m.group(3)} -0.000000e+00, {m.group(4)}", so)
    ll = bc + ".ll"
    open(ll, "w").write(txt)
    rc, _, se, _, _ = run(["llvm-as-14", ll, "-o", bc], u, 300)
    return n if rc == 0 else -1


def ikos_findings(db):
    c = sqlite3.connect(db)
    tabs = {r[0] for r in c.execute("select name from sqlite_master where type='table'")}
    rows = []
    q = """select ch.kind, ch.status, ch.info, st.line, st.column, fi.path, fn.name, ch.call_context_id
           from checks ch join statements st on ch.statement_id = st.id
           left join files fi on st.file_id = fi.id
           left join functions fn on st.function_id = fn.id
           where ch.status in (1, 2)"""
    for kind, status, info, line, col, path, fname, cc in c.execute(q):
        rows.append({"rule": f"ikos:{kind}", "status": {1: "warning", 2: "error"}.get(status, status),
                     "info": info, "file": os.path.basename(path or ""), "line": line, "column": col, "function": fname,
                     "context": ikos_context(c, cc)})
    return rows


def ikos_context(c, cc):
    """The calling context as [(function, file, line)] of the call statements, innermost first."""
    out = []
    while cc:
        r = c.execute("select call_id, parent_id from call_contexts where id = ?", (cc,)).fetchone()
        if not r or r[0] is None:
            break
        s = c.execute("""select st.line, fi.path, fn.name from statements st left join files fi on st.file_id = fi.id
                         left join functions fn on st.function_id = fn.id where st.id = ?""", (r[0],)).fetchone()
        if s:
            out.append([s[2], os.path.basename(s[1] or ""), s[0]])
        cc = r[1]
    return out


def codeql(u, meta, setting, out):
    db = os.path.join(out, f"cqdb_{setting}")
    shutil.rmtree(db, ignore_errors=True)
    q = lambda cmd: " ".join("'" + a.replace("'", "'\\''") + "'" for a in cmd)
    if setting in ("h", "hd") and hmode(u, meta) == "split":
        comps = [["clang-14", "-c", *flags(meta, "mod"), "sb_module.c", "-o", f"/tmp/sb_{os.getpid()}_m.o"],
                 ["clang-14", "-c", *flags(meta, "h"), "sb_unit_h2.c", "-o", f"/tmp/sb_{os.getpid()}_h.o"]]
    else:
        comps = [["clang-14", "-c", *flags(meta, setting), src_of(setting), "-o", f"/tmp/sb_{os.getpid()}.o"]]
    script = os.path.join(out, f"cq_build_{setting}.sh")
    with open(script, "w") as fh:
        fh.write("#!/bin/sh\nset -e\n" + "".join(q(c) + "\n" for c in comps))
    os.chmod(script, 0o755)
    env = dict(os.environ, HOME=os.path.join(OLD, "codeql", "home"))
    t0 = time.time()
    rc, so, se, _, to = run([CODEQL, "database", "create", db, "--language=cpp", f"--source-root={u}",
                             f"--command={script}", "--threads=1", "--ram=6000", "--overwrite"], u, env=env)
    t_create = time.time() - t0
    open(os.path.join(out, f"codeql_{setting}.log"), "w").write(se + so)
    if rc != 0:
        shutil.rmtree(db, ignore_errors=True)
        return {"status": "timeout" if to else "db_error", "seconds": round(t_create, 2), "findings": [],
                "error": (se.strip().splitlines() or [""])[-1][:300]}
    sarif = os.path.join(out, f"codeql_{setting}.sarif")
    suite = os.path.join(HERE, "sb_codeql.qls")
    rc, so, se, t_an, to = run([CODEQL, "database", "analyze", db, "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls",
                                suite, "--format=sarif-latest", f"--output={sarif}", "--threads=1", "--ram=6000",
                                "--no-print-diagnostics-summary", "--no-print-metrics-summary"], u, env=env)
    with open(os.path.join(out, f"codeql_{setting}.log"), "a") as fh:
        fh.write(se + so)
    res = {"status": "timeout" if to else ("ok" if rc == 0 else "error"), "seconds": round(t_create + t_an, 2),
           "create_seconds": round(t_create, 2), "analyze_seconds": round(t_an, 2), "findings": []}
    if rc != 0 and not to:
        res["error"] = (se.strip().splitlines() or [""])[-1][:300]
    if os.path.exists(sarif):
        s = json.load(open(sarif))
        seen = set()
        for run_ in s.get("runs", []):
            for r in run_.get("results", []):
                f, l = loc_file_line(r["locations"][0]["physicalLocation"])
                key = (r.get("ruleId"), f, l, r.get("message", {}).get("text", ""))
                if key in seen:
                    continue
                seen.add(key)
                res["findings"].append({"rule": r.get("ruleId"), "msg": r.get("message", {}).get("text", "")[:300],
                                        "file": f, "line": l})
    shutil.rmtree(db, ignore_errors=True)
    return res


def main():
    u, analyzer, setting = sys.argv[1], sys.argv[2], sys.argv[3]
    meta = json.load(open(os.path.join(u, "meta.json")))
    out = os.path.join(u, "out")
    os.makedirs(out, exist_ok=True)
    fr = fnrange(u, meta)
    res = {"csa": csa, "ikos": ikos, "codeql": codeql}[analyzer](u, meta, setting, out)
    res.update({"analyzer": analyzer, "setting": setting, "fnrange": fr.get("range"),
                "hmode": hmode(u, meta) if setting in ("h", "hd") else ""})
    json.dump(res, open(os.path.join(out, f"{analyzer}_{setting}.json"), "w"), indent=1)
    print(meta["target"], meta["version"], analyzer, setting, res["status"], res["seconds"], len(res["findings"]))


main()
