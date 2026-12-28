#!/usr/bin/env python3
"""qbuild2.py <run dir> <label>: the two binaries of the harness variant for one run of PatchAnalyzer.

Inputs are the run's own target directory, the harness and closure of its contract_synthesis/, and
the object layout of its contract. The
module is compiled as the tool's native replay compiles it (recorded calls redirected to the
harness's stand-ins, what nothing defines stood in at link), without the access checks.
Output in work/<task>/<label>/qpe/ under this directory: qpe_vul, qpe_cand, meta.json."""
import os, sys, json, re, shutil, hashlib, subprocess, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
X = os.environ.get("PE_ROOT") or HERE
T = os.environ.get("TOOL_SRC") or os.path.join(X, "toolsrc")
S2 = os.environ.get("STATIC_ROOT", ".")
os.environ["VP_WORK_ROOT"] = os.path.join(X, "work")
for d in ("common", "contract_synthesis"):
    sys.path.insert(0, os.path.join(T, d))
sys.path.insert(0, os.environ.get("STATIC_SCRIPTS") or os.path.join(HERE, "..", "..", "static_analysis", "scripts"))
import targetspec, stubs, engine                             # noqa: E402
import vp_layout as L                                        # noqa: E402
import mkunits2                                              # noqa: E402

PF = mkunits2.PF


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]


def sh(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(" ".join(cmd[:4]) + " ...\n" + (r.stderr or r.stdout)[-3000:])
    return r


def pf_header(harness, ll):
    """vp_program_function over the names the harness asks for and the module defines with linkage."""
    want = dict((int(k, 16), n) for k, n in PF.findall(harness))
    ext = set(re.findall(r'^define (?!internal|private)[^@\n]*@"?([\w.$]+)"?\(', ll, re.M))
    have = {k: n for k, n in want.items() if n in ext}
    out = [f'extern void q_pf_{n}(void) __asm__("{n}");' for n in sorted(set(have.values()))]
    out.append("void *vp_program_function(unsigned key, const char *name)\n{\n\t(void)name;\n\tswitch (key) {")
    out += [f"\tcase 0x{k:08x}u: return (void *)q_pf_{n};" for k, n in sorted(have.items())]
    out.append("\tdefault: return 0;\n\t}\n}")
    return "\n".join(out) + "\n", sorted(set(want.values()) - set(have.values()))


def main(run, label):
    c, why = mkunits2.cell([None] * 7 + [run])
    assert c, why
    t, cand, N, tool = c["target"], c["cand"], c["N"], c["tool"]
    troot = os.path.dirname(c["tdir"])
    src = os.path.join(X, "work", "src_" + t)
    if c["d"].get("source") and not os.path.lexists(src):
        for s in (os.path.join(tool, "src", "work", "src_" + t), os.path.join(S2, "src", "src_" + t)):
            if os.path.exists(os.path.join(s, ".unpacked")):
                os.symlink(os.path.realpath(s), src)
                break
    tg = targetspec.load_targets(troot, troot)[t]
    cj = json.load(open(os.path.join(run, "contract_synthesis", "contract.json")))
    so = cj["sink_object"]
    assert so["input_bytes"] == N, (so["input_bytes"], N)
    D = N + (so.get("declared") or {}).get("bytes", 0)
    assert D <= 4 and 256 ** D == cj["domain"]["space"], (D, cj["domain"]["space"])
    W = os.path.join(X, "work", t, label)
    Q = os.path.join(W, "qpe")
    try:
        m = json.load(open(f"{W}/meta.json"))
        srcs = {f: sha(os.path.join(tg.directory, f)) for f in m["sources"]}
        if (m["run"], m["harness"], m["sources"]) == (run, sha(c["harness"]), srcs):
            print(json.dumps(dict(task=t, label=label, kept=True, built=m["built"])))
            return
    except (OSError, ValueError, KeyError):
        pass
    if os.path.exists(W):
        shutil.rmtree(W)
    os.makedirs(Q)
    notes = []
    htext, nblob, missing = mkunits2.inline_regions(open(c["harness"], errors="replace").read(), tool, c["tdir"])
    if missing:
        raise RuntimeError("region blob not found: " + ", ".join(missing))
    harness = os.path.join(W, "harness.c")
    open(harness, "w").write(htext)
    if os.path.exists(c["closure"]):
        shutil.copy(c["closure"], os.path.join(W, "closure.h"))
    defs = [f"-DVP_N={N}"] + [f"-D{x}" for x in engine.sink_defines(tg, N, c["harness"])]
    # the object size the contract records, where the define computed here is smaller
    size = (so.get("E_off") or 0) - (so.get("base_off") or 0)
    defs = [f"-DVP_S={size}" if x.startswith("-DVP_S=") and int(x[7:]) < size else x for x in defs]
    cflags = [f"-I{W}"] + list(tg.cflags) + [f"-I{L.CONTRACT_SYNTHESIS}", f"-I{engine.KINC}"]
    sh(["clang-14", "-O0", "-g", "-w", *defs, *cflags, "-c", harness, "-o", f"{Q}/harness.o"])
    files = [("vul", tg.vulnerable), ("cand", ("patched" if cand == "patched" else cand) + ".c")]
    built, chosen, stubbed = {}, None, {}
    for tag, f in files:
        p = os.path.join(tg.directory, f)
        sh(["clang-14", "-O0", "-g", "-w", "-fno-common", "-S", "-emit-llvm", *defs, *cflags, p, "-o", f"{Q}/{tag}.ll"])
        ll = open(f"{Q}/{tag}.ll").read()
        ll, chosen = engine.replay_redirect(tg, ll, c["harness"], chosen=chosen)
        open(f"{Q}/{tag}.ll", "w").write(ll)
        pf, pf_missing = pf_header(htext, ll)
        if pf_missing:
            notes.append(f"{tag}: vp_program_function null for {', '.join(pf_missing)}")
        os.makedirs(f"{Q}/{tag}_rt", exist_ok=True)
        open(f"{Q}/{tag}_rt/qpe_pf.h", "w").write(pf)
        sh(["clang-14", "-O0", "-g", "-w", *defs, f"-I{Q}/{tag}_rt", "-c", os.path.join(HERE, "qpe_main2.c"), "-o", f"{Q}/{tag}_main.o"])
        cmd = ["clang-14", "-no-pie", "-O0", "-w", f"{Q}/{tag}_main.o", f"{Q}/harness.o", f"{Q}/{tag}.ll", "-lm", "-o", f"{Q}/qpe_{tag}"]
        r, st = stubs.link_native(cmd, [ll], f"{Q}/stubs_{tag}", lambda cm: subprocess.run(cm, capture_output=True, text=True))
        stubbed[tag] = sorted(st or [])
        rt = [n for n in stubbed[tag] if n.startswith(("vp_", "klee_", "ext_local"))]
        built[tag] = r.returncode == 0 and os.path.exists(f"{Q}/qpe_{tag}") and not rt
        if rt:
            notes.append(f"{tag}: runtime names with no definition: {', '.join(rt)}")
        if r.returncode:
            open(f"{Q}/link_{tag}.err", "w").write(r.stderr[-3000:])
    meta = dict(task=t, cand=cand, label=label, run=run, N=N, D=D, space=cj["domain"]["space"], defs=defs,
                layout=so["input_layout"], ret=tg.ret, function=tg.function, harness=sha(c["harness"]), blobs=nblob,
                closure=sha(c["closure"]) if os.path.exists(c["closure"]) else None,
                sources={f: sha(os.path.join(tg.directory, f)) for _, f in files},
                redirected=sorted(chosen or []), stubbed=stubbed, built=built, notes=notes)
    json.dump(meta, open(f"{W}/meta.json", "w"), indent=1)
    print(json.dumps(dict(task=t, label=label, N=N, D=D, built=built, stubbed=stubbed, notes=notes)))


if __name__ == "__main__":
    try:
        main(sys.argv[1], sys.argv[2])
    except Exception as e:
        print(json.dumps(dict(run=sys.argv[1], label=sys.argv[2], error=(str(e) or traceback.format_exc())[-600:])))
        sys.exit(1)
