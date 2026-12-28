#!/usr/bin/env python3
"""DSE step (in the task container): runs Juxta's path-condition extractor (clang static analyzer, checker
alpha.unix.PathCondExtract, Juxta's fss-build options) on the original file and on SPatch's minified file, restricted
to the changed function, and saves the @@<< ... @@>> path records. Stands in for SPatch's se.sh."""
import json, os, re, shlex, subprocess, glob, shutil, time
CLANG = "/sp/juxta-build/bin/clang"
OPTS = ["-analyzer-checker", "alpha.unix.PathCondExtract", "-analyzer-config", "ipa=inlining",
        "-analyzer-config", "ipa-always-inline-size=3", "-analyzer-config", "max-inlinable-size=50",
        "-analyzer-config", "max-times-inline-large=32",
        "-analyzer-disable-checker", "unix,deadcode,security"]  # unix.cstring crashes this clang 3.6 on memcpy
DROP_PREFIX = ("-fsanitize", "-fno-sanitize", "-fprofile", "-fcoverage", "-flto", "-stdlib", "-O", "-W", "-g",
               "-march", "-mtune", "-fdebug", "-fcolor", "-fdiagnostics", "-fvisibility", "-fstack-protector")
def args_of(command):
    cd, cmd = command.split("&&", 1) if "&&" in command else ("", command)
    cwd = cd.strip()[3:].strip() if cd.strip().startswith("cd ") else "/"
    toks = shlex.split(cmd.strip())
    assert toks[0] == "cc"
    out, skip = [], 0
    args = toks[1:]
    for i, a in enumerate(args):
        if skip: skip -= 1; continue
        if a in ("-o", "-MF", "-MT", "-MQ", "-mllvm"): skip = 1; continue
        # fuzzer instrumentation plugins (AFL++, etc.) cannot load into clang 3.6
        if a == "-Xclang" and i + 1 < len(args) and args[i + 1] in ("-load", "-add-plugin"): skip = 3; continue
        if a.startswith(("-fpass-plugin", "-fexperimental-new-pass-manager", "-fno-experimental-new-pass-manager", "-flegacy-pass-manager")): continue
        if a in ("-c", "-MD", "-MMD", "-MP", "-M", "-pipe") or a.startswith(DROP_PREFIX) or a.endswith((".c", ".o", ".a", ".so")):
            continue
        out.append(a)
    return shlex.split(cwd)[0] if cwd != "/" else "/", out
def run(src, flags, func, cwd, outfss):
    extra = []
    for attempt in range(6):
        cmd = [CLANG, "--analyze", "-w", "-x", "c"] + [f for f in flags if f not in extra] + [src]
        for o in OPTS + ["-analyze-function", func]:
            cmd += ["-Xclang", o]
        cmd += ["-o", "/dev/null"]
        try:
            p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=int(os.environ.get("DSE_TIMEOUT", "600")))
        except subprocess.TimeoutExpired:
            return "timeout", 0
        txt = p.stdout.decode("utf-8", "replace")
        bad = re.findall(r"unknown argument: '([^']+)'", txt) + re.findall(r"unsupported option '([^']+)'", txt)
        if bad and p.returncode != 0:
            extra += bad; continue
        recs, on = [], False
        for line in txt.splitlines():
            if line.startswith("@@<<"): on = True
            if on: recs.append(line)
            if line.startswith("@@>>"): on = False
        open(outfss, "w").write("\n".join(recs) + "\n")
        open(outfss + ".log", "w").write(txt[-20000:])
        n = sum(1 for l in recs if l.startswith("@@<<"))
        if p.returncode != 0 and n == 0:
            return "clang_error", 0
        return "ok", n
    return "clang_error", 0
for evf in sorted(glob.glob("/w/events/*.json")):
    ev = json.load(open(evf))
    for d in ev["dse"]:
        t0 = time.time()
        cwd, flags = args_of(d["command"])
        res = {}
        for which in ("orig", "minified"):
            tmp = os.path.join(os.path.dirname(d["orig"]), "__spatch_%s.c" % which)
            shutil.copyfile(os.path.join(d["dir"], which + ".c"), tmp)
            res[which] = run(tmp, flags, d["func"], cwd, os.path.join(d["dir"], which + ".fss"))
            os.remove(tmp)
        d["dse_run"] = {"orig": res["orig"], "minified": res["minified"], "seconds": round(time.time() - t0, 1), "flags": flags}
        print(ev["cand"], d["func"], d["dse_run"]["orig"], d["dse_run"]["minified"], d["dse_run"]["seconds"], flush=True)
    json.dump(ev, open(evf, "w"), indent=1)
