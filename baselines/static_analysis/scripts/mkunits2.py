#!/usr/bin/env python3
"""Lay out one analysis unit per (task, version) of the runs listed in RUNS_LIST.
  mkunits2.py [TASK ...]        default: every task of the list whose state is FINALIZED
Each version is the module its own run judged, with that run's harness and closure.h; the
vulnerable version takes the developer run's (else the first run's). The module's #line
directives are blanked, so physical lines are the lines every analyzer reports. meta.json
holds what classification needs."""
import csv, difflib, hashlib, json, os, re, shutil, sys, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("STATIC_ROOT") or os.path.dirname(HERE)
A = os.environ.get("RUNS_ROOT", ".")
OLD = os.environ.get("STATIC_PREV_ROOT", "")
LEDGER = os.environ.get("RUNS_LIST") or os.path.join(W, "runs.tsv")
TOOL_SRC = os.environ.get("TOOL_SRC", "tool")
LINE = re.compile(r'^\s*#\s*line\s+(\d+)(\s+"[^"]*")?\s*$')
LABEL = {"patched": "developer", "claude_opus_4_6": "claude", "gemini_3_1_pro": "gemini", "gpt_5_4_codex": "gpt"}
SKIP = re.compile(r"^(task|_build|region_\d+\.bin|own_.*|patched_poc_.*|witness\.json)$")
PF = re.compile(r'vp_program_function\s*\(\s*(0x[0-9a-fA-F]+)u?\s*,\s*"([^"]+)"\s*\)')


def blank_line_directives(text):
    out, first = [], None
    for i, l in enumerate(text.split("\n"), 1):
        m = LINE.match(l)
        if m:
            if first is None:
                first = (i, int(m.group(1)))
            out.append("")
        else:
            out.append(l)
    return "\n".join(out), first


def stmt_span(lines, L):
    """The statement around physical line L (1-based): earlier lines while the one before
    ends in a continuation (an operator, a comma or an open parenthesis) or the span closes
    more parentheses than it opens; later lines while the span leaves a parenthesis open or
    its last line ends in a continuation. At most 8 lines."""
    cont = tuple(",(&|+-*/=?<>!^%[")
    code = lambda i: re.sub(r"/\*.*?\*/|//.*$", "", lines[i - 1]).rstrip()
    bal = lambda b, e: sum(code(i).count("(") - code(i).count(")") for i in range(b, e + 1))
    b = e = L
    while b > 1 and e - b < 7 and (code(b - 1).endswith(cont) or bal(b, e) < 0):
        b -= 1
    while e < len(lines) and e - b < 7 and (bal(b, e) > 0 or code(e).endswith(cont)):
        e += 1
    return list(range(b, e + 1))


def map_lines(a, b, want):
    """Lines of b that correspond to lines `want` of a: equal blocks one to one, a
    replaced block to the whole replacement; a deleted line maps to nothing."""
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    out = set()
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        for w in want:
            if i1 <= w - 1 < i2:
                if tag == "equal":
                    out.add(j1 + (w - 1 - i1) + 1)
                elif tag == "replace":
                    out.update(range(j1 + 1, j2 + 1))
    return sorted(out)


def build_config_flags(tdir, tree):
    try:
        cfg = json.load(open(os.path.join(tdir, "build_config.json")))
    except (OSError, ValueError):
        return [], []
    if cfg.get("status") != "applied":
        return [], []
    inc = []
    for d in cfg.get("includes") or []:
        if d.get("gen"):
            inc.append(d["kind"] + os.path.join(tdir, d["gen"]))
        if d.get("tree") and tree:
            inc.append(d["kind"] + os.path.join(tree, d["tree"]))
    return inc, list(cfg.get("defines") or [])


def cflags(d, tdir, tree):
    """targetspec.cflags of the tool, on the unit's copy of the target directory."""
    f = [f"-I{tdir}"]
    inc, defs = build_config_flags(tdir, tree)
    f += inc
    if tree:
        f += [f"-I{os.path.join(tree, x)}" for x in d.get("include_dirs") or []]
        try:
            ij = json.load(open(os.path.join(tdir, "includer.json")))
        except (OSError, ValueError):
            ij = {}
        if ij.get("status") == "chosen":
            f += [f"-I{os.path.join(tree, x)}" for x in ij.get("include_dirs") or []
                  if x not in (d.get("include_dirs") or [])]
    gen = os.path.join(tdir, "build_include")
    if os.path.isdir(gen):
        f += [f"-I{os.path.join(gen, x)}" for x in sorted(os.listdir(gen)) if os.path.isdir(os.path.join(gen, x))]
    if d.get("stub_headers"):
        f.append(f"-I{os.path.join(tdir, 'stubs')}")
    f += defs + [f"-D{x}" for x in d.get("defines") or []]
    return f


def source_tree(t, d, src_tdir):
    """The program's tree: the copy of an earlier run where there is one, else unpacked once."""
    if not d.get("source"):
        return None
    src = os.path.join(src_tdir, d["source"])
    if os.path.isdir(src):
        return src
    root = os.path.join(W, "src", f"src_{t}")
    old = os.path.join(OLD, "src", f"src_{t}")
    if os.path.lexists(root):
        return root
    os.makedirs(os.path.dirname(root), exist_ok=True)
    if os.path.exists(os.path.join(old, ".unpacked")):
        os.symlink(old, root)
        return root
    os.makedirs(root)
    with tarfile.open(src) as tf:
        tf.extractall(root)
    open(os.path.join(root, ".unpacked"), "w").close()
    return root


def snapshot(tdir, dst, closure):
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.makedirs(dst)
    for x in os.listdir(tdir):
        if SKIP.match(x):
            continue
        s = os.path.join(tdir, x)
        if os.path.isdir(s):
            shutil.copytree(s, os.path.join(dst, x), symlinks=True)
        else:
            shutil.copy2(s, os.path.join(dst, x))
    if closure and os.path.exists(closure):
        shutil.copy2(closure, os.path.join(dst, "closure.h"))


def defined(ll_path):
    try:
        return set(re.findall(r'^define[^@\n]*@"?([\w.$]+)"?\(', open(ll_path, errors="replace").read(), re.M))
    except OSError:
        return None


def pf_header(harness, names):
    """vp_program_function over the names this harness asks for: the module's definition, or null."""
    want = dict((int(k, 16), n) for k, n in PF.findall(harness))
    have = {k: n for k, n in want.items() if names is None or n in names}
    out = ["/* sb_pf.h: vp_program_function, the module's own functions the harness wires into the pre-state */"]
    out.append("#ifdef SB_SPLIT")
    out += [f'extern void sb_pf_{n}(void) __asm__("{n}");\n#define SB_PF_{n} sb_pf_{n}' for n in sorted(set(have.values()))]
    out.append("#else")
    out += [f"#define SB_PF_{n} {n}" for n in sorted(set(have.values()))]
    out.append("#endif")
    out.append("void *vp_program_function(unsigned key, const char *name)\n{\n\t(void)name;\n\tswitch (key) {")
    out += [f"\tcase 0x{k:08x}u: return (void *)SB_PF_{n};" for k, n in sorted(have.items())]
    out.append("\tdefault: return 0;\n\t}\n}")
    return "\n".join(out) + "\n", sorted(set(want.values()) - set(have.values())), len(have)


ASM = re.compile(r'__asm__\s*\(\s*((?:"(?:[^"\\]|\\.)*"\s*)+)\)\s*;')
BLOB = re.compile(r'([A-Za-z_]\w*):\s*\.incbin\s+"([^"]+)"')


_CARVES = {}


def carve_blob(tdir, path, text, name):
    """The blob a cleaned work directory lacks, written as the tool writes it
    (materialize.write_region_blobs over the target's carve); None unless its length is the one
    the harness copies."""
    m = re.search(r"region_(\d+)\.bin$", path)
    if not m:
        return None
    if tdir not in _CARVES:
        for d in ("common", "contract_synthesis"):
            if os.path.join(TOOL_SRC, d) not in sys.path:
                sys.path.insert(0, os.path.join(TOOL_SRC, d))
        import materialize
        try:
            cv = materialize.Carve.load(tdir)
            _CARVES[tdir] = {rid: bytes(cv.materialized_bytes(rid)) for rid in cv.regions}
        except Exception:
            _CARVES[tdir] = {}
    b = _CARVES[tdir].get(int(m.group(1)))
    k = re.search(r"memcpy\s*\([^,;]+,\s*%s\s*,\s*(\d+)\s*\)" % re.escape(name), text)
    return b if b is not None and k and int(k.group(1)) == len(b) else None


def inline_regions(text, tool, tdir):
    """The harness's .incbin region blobs as C arrays of the same bytes, so an analyzer reads the
    recorded pre-state the engine links in. Returns (text, blobs inlined, files not found)."""
    n, missing = 0, []
    for m in list(ASM.finditer(text)):
        asm = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))).replace("\\n", "\n").replace('\\"', '"')
        blobs = BLOB.findall(asm)
        if not blobs:
            continue
        defs = []
        for name, path in blobs:
            rel = path[len("/opt/vp/"):] if path.startswith("/opt/vp/") else path.lstrip("/")
            host = next((h for h in (os.path.join(tool, "src", rel),
                                     os.path.join(os.path.dirname(tool), "tool_patched", "src", rel))
                         if os.path.exists(h)), None)
            b = open(host, "rb").read() if host else carve_blob(tdir, path, text, name)
            if b is None:
                missing.append(path)
                continue
            body = "\n".join("    " + " ".join("0x%02x," % c for c in b[i:i + 16]) for i in range(0, len(b), 16))
            defs.append((name, "const unsigned char %s[%d] = {\n%s\n};" % (name, len(b), body)))
            n += 1
        if len(defs) != len(blobs):
            continue
        text = text.replace(m.group(0), "/* region blob(s) below, the bytes of the engine's .incbin */")
        for name, d in defs:
            ext = re.compile(r"^\s*extern\s+const\s+unsigned\s+char\s+%s\s*\[[^\]]*\]\s*;[^\n]*$" % name, re.M)
            text = ext.sub(lambda _m: d, text, count=1) if ext.search(text) else text.replace(
                "/* region blob(s) below, the bytes of the engine's .incbin */",
                "/* region blob(s) below, the bytes of the engine's .incbin */\n" + d, 1)
    return text, n, missing


def cell(row):
    """What one listed run gives a unit, or (None, why)."""
    run = row[7]
    try:
        man = json.load(open(os.path.join(run, "manifest.json")))
    except (OSError, ValueError):
        return None, "no manifest.json"
    t, cand = man["target"], man["candidate"]
    tool = os.path.dirname(os.path.dirname(run))
    troot = os.path.join(os.path.dirname(tool), "targets_" + os.path.basename(tool)[len("tool_"):])
    try:
        d = json.load(open(os.path.join(troot, t + ".json")))
    except (OSError, ValueError):
        return None, f"no {t}.json under {troot}"
    harness = os.path.join(run, "contract_synthesis", "harness.c")
    if not os.path.exists(harness):
        return None, "no harness.c"
    try:
        so = json.load(open(os.path.join(run, "contract_synthesis", "contract.json"))).get("sink_object") or {}
    except (OSError, ValueError):
        so = {}
    return {"run": run, "target": t, "cand": cand, "N": int(man["N"]), "d": d, "tdir": os.path.join(troot, d["dir"]),
            "tool": tool, "harness": harness, "closure": os.path.join(run, "contract_synthesis", "closure.h"), "so": so,
            "verdict": row[6], "kind": row[3], "batch": row[5]}, ""


def unit(task, label, c, src, vul_of=None):
    """Lay the unit out; False where it is already laid out from the same run, module and harness."""
    t, d = c["target"], c["d"]
    tdir = os.path.join(W, "targets", t, label)
    sig = hashlib.sha1()
    for f in (c["harness"], c["closure"], os.path.join(c["tdir"], src), os.path.join(c["tdir"], d.get("vulnerable", "vul.c"))):
        sig.update(open(f, "rb").read() if os.path.exists(f) else b"-")
    sig = c["run"] + " " + sig.hexdigest()
    try:
        if json.load(open(os.path.join(W, "units", t, label, "meta.json"))).get("sig") == sig:
            return False
    except (OSError, ValueError):
        pass
    snapshot(c["tdir"], tdir, c["closure"])
    tree = source_tree(t, d, c["tdir"])
    N, so = c["N"], c["so"]
    rz = int(so.get("rz") or 8)
    if so.get("allocation_bytes"):
        S = int(so["allocation_bytes"]) - 2 * rz
    else:
        env = d.get("environment") or {}
        S = ((env.get("sink") or {}).get("size")) or (((d.get("report") or {}).get("object") or {}).get("size")) or N
    own = 1 if (so.get("input_layout") == "OWN" or S < N) else 0
    frame = d["report"]["frame"]
    L = int(frame[3])
    vtext, first = blank_line_directives(open(os.path.join(c["tdir"], d.get("vulnerable", "vul.c")), errors="replace").read())
    p0, N0 = first
    Lphys = L - N0 + p0 + 1
    vlines = vtext.split("\n")
    span = stmt_span(vlines, Lphys)
    text, _ = blank_line_directives(open(os.path.join(c["tdir"], src), errors="replace").read())
    orig, blobs, blob_missing = inline_regions(open(c["harness"], errors="replace").read(), c["tool"], c["tdir"])
    harness = re.sub(r'^\s*#\s*include\s+"shim\.h".*$', "/* shim.h: already included by the module */", orig, flags=re.M)
    da = os.path.join(c["run"], "differential_analysis")
    pf, pf_null, pf_n = pf_header(orig, defined(os.path.join(da, "vul.ll" if label == "vul" else "cnd.ll")))
    udir = os.path.join(W, "units", t, label)
    os.makedirs(udir, exist_ok=True)
    for f in os.listdir(udir):                      # a unit laid out again is run again
        p = os.path.join(udir, f)
        shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    w = lambda n, s: open(os.path.join(udir, n), "w").write(s)
    w("sb_module.c", text)
    w("sb_harness.c", harness)
    w("sb_harness_orig.c", orig)
    w("sb_pf.h", pf)
    w("sb_unit_h.c", '#include "sb_module.c"\n#include "sb_harness.c"\n#include "vp_model.h"\n#include "sb_pf.h"\n')
    reported = span if label == "vul" else map_lines(vlines, text.split("\n"), span)
    meta = {"task": task, "target": t, "version": label, "candidate": "vul" if label == "vul" else c["cand"],
            "source": src, "function": d["function"], "N": N, "S": S, "in_own": own, "rz": rz,
            "report_line": L, "report_line_phys_vul": Lphys, "reported_lines": reported, "vul_span": span,
            "cflags": cflags(d, tdir, tree),
            "hdefs": [f"-DVP_N={N}", "-DVP_SINK_OBJECT=1", f"-DVP_RZ={rz}", f"-DVP_S={S}", f"-DVP_IN_OWN={own}"],
            "sink_request": "vp_sink_request" in harness, "pf": pf_n, "pf_null": pf_null,
            "blobs": blobs, "blob_missing": blob_missing,
            "bounded": bool(re.search(r"\bvp_bounded\s*\(", orig)),
            "verdict": "vulnerable" if label == "vul" else c["verdict"], "kind": "" if label == "vul" else c["kind"],
            "batch": c["batch"], "run": c["run"], "sig": sig, "harness_of": vul_of or label,
            "frame": frame, "report_kind": d["report"].get("kind"), "report_access": d["report"].get("access")}
    json.dump(meta, open(os.path.join(udir, "meta.json"), "w"), indent=1)
    return True


def main():
    want = set(sys.argv[1:])
    rows = [r for r in csv.reader(open(LEDGER), delimiter="\t") if len(r) >= 8 and r[1] == "FINALIZED"]
    tasks, n, new, skipped = {}, 0, 0, []
    for r in rows:
        if not want or r[0] in want:
            tasks.setdefault(r[0], []).append(r)
    for task, rs in tasks.items():
        cells = {}
        for r in rs:
            label = LABEL.get(r[2])
            c, why = cell(r) if label else (None, "unknown candidate " + r[2])
            if c is None:
                skipped.append(f"{task} {r[2]}: {why}")
            else:
                cells[label] = c
        if not cells:
            continue
        base = "developer" if "developer" in cells else sorted(cells)[0]
        b = cells[base]
        try:
            new += unit(task, "vul", b, b["d"].get("vulnerable", "vul.c"), vul_of=base)
            n += 1
            for label, c in cells.items():
                new += unit(task, label, c, "patched.c" if label == "developer" else c["cand"] + ".c")
                n += 1
        except Exception as e:
            skipped.append(f"{task}: {type(e).__name__}: {str(e)[:200]}")
    print(n, "units,", new, "laid out,", len(tasks), "tasks")
    for s in skipped:
        print("SKIPPED", s)


if __name__ == "__main__":
    main()
