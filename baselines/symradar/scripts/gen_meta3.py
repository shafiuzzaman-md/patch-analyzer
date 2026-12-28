# SymRadar poc-mode meta-program generator (function-level dispatcher).
# A patch is applied as PatchAnalyzer applies it. Files that are not C or C++ sources are left out, and a
# patch that git rejects is placed hunk by hunk with the placement code of PatchAnalyzer (contract_synthesis/from_task.py).
# Patch text and patched code are never printed: output is ids, file names, line numbers and status codes only.
# Usage: python3 -I gen_meta3.py <spec.json>
# spec: {"vul": F's file in a pristine tree, "rel": F's file relative to the patch root, "name": F,
#        "out": meta file, "ids": ids json, "work": scratch dir, "noop": bool (add an unchanged copy as the last id),
#        "patches": [{"label": ..., "file": ...}, ...]}
import json, os, re, shutil, subprocess, sys

spec = json.load(open(sys.argv[1]))
NAME = spec["name"]


def strip_c(text):
    """Blank comments and string/char literal contents (same length); blank preprocessor lines."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j): out[k] = " "
            i = j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if text[k] != "\n": out[k] = " "
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                if text[j] == "\\": j += 1
                j += 1
            for k in range(i + 1, min(j, n)):
                if text[k] != "\n": out[k] = " "
            i = j + 1
        else:
            i += 1
    s = "".join(out)
    lines = s.split("\n")
    res, cont = [], False
    for ln in lines:
        if cont or ln.lstrip().startswith("#"):
            cont = ln.rstrip().endswith("\\")
            res.append(" " * len(ln))
        else:
            res.append(ln)
    return "\n".join(res)


def find_def(text):
    """Single definition of NAME at brace depth 0: dict with decl (declaration start), name, lp, rp (parens), end."""
    s = strip_c(text)
    n = len(s)
    depth, last_stop, hits = 0, 0, []
    pat = re.compile(r"\b" + re.escape(NAME) + r"\s*\(")
    i = 0
    while i < n:
        c = s[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0: last_stop = i + 1
        elif c == ";" and depth == 0:
            last_stop = i + 1
        elif depth == 0 and (c.isalpha() or c == "_"):
            m = pat.match(s, i)
            if m and (i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_")):
                lp = m.end() - 1
                j, pd = lp, 0
                while j < n:
                    if s[j] == "(": pd += 1
                    elif s[j] == ")":
                        pd -= 1
                        if pd == 0: break
                    j += 1
                rp = j
                k = rp + 1
                while k < n and s[k].isspace(): k += 1
                if k < n and s[k] == "{":
                    e, bd = k, 0
                    while e < n:
                        if s[e] == "{": bd += 1
                        elif s[e] == "}":
                            bd -= 1
                            if bd == 0: break
                        e += 1
                    d = last_stop
                    while d < i and s[d].isspace(): d += 1
                    hits.append({"decl": d, "name": i, "lp": lp, "rp": rp, "end": e + 1})
                    depth, last_stop, i = 0, e + 1, e + 1
                    continue
                i = m.end()
                continue
            while i < n and (s[i].isalnum() or s[i] == "_"): i += 1
            continue
        i += 1
    if len(hits) != 1:
        return "E_DEFCOUNT_%d" % len(hits)
    return hits[0]


def norm(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def param_names(params):
    p = norm(params)
    if p in ("", "void"): return []
    parts, depth, cur = [], 0, ""
    for ch in p:
        if ch in "([": depth += 1
        if ch in ")]": depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur); cur = ""
        else:
            cur += ch
    parts.append(cur)
    names = []
    for q in parts:
        q = q.strip()
        if q == "...": return None
        m = re.search(r"\(\s*\*\s*(\w+)\s*\)", q)          # function pointer
        if m: names.append(m.group(1)); continue
        q = re.sub(r"\[[^\]]*\]", "", q).strip()           # arrays
        m = re.search(r"(\w+)\s*$", q)
        if not m: return None
        names.append(m.group(1))
    return names


SRC = (".c", ".h", ".cc", ".cpp", ".cxx", ".C", ".hh", ".hpp")
NOISE_LINE = re.compile(r"^(?:$|//|/\*|\*(?:\s|$)|.*\*/$)")


def parse_diff(text):
    """{file: [hunk]}; a hunk is (old_start, [(tag, line)]). From PatchAnalyzer."""
    files, cur, hunk, left = {}, None, None, [0, 0]
    for line in text.split("\n"):
        if line.startswith("+++ "):
            cur = re.sub(r"^\+\+\+ (?:b/)?", "", line).split("\t")[0]
            files[cur] = []
        elif line.startswith("@@ ") and cur is not None:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if not m:
                hunk = None; continue
            hunk = (int(m.group(1)), [])
            left = [int(m.group(2) or 1), int(m.group(4) or 1)]
            files[cur].append(hunk)
        elif hunk is not None and left != [0, 0] and (
                (line[:1] in (" ", "+", "-") and not line.startswith(("--- ", "+++ "))) or line == ""):
            tag, body = (line[0], line[1:]) if line else (" ", "")
            hunk[1].append((tag, body))
            if tag in (" ", "-"): left[0] -= 1
            if tag in (" ", "+"): left[1] -= 1
    return files


def _match_at(lines, i, old, fuzz):
    if i < 0 or i + len(old) > len(lines):
        return False
    slack = 0
    for k, (tag, text) in enumerate(old):
        if lines[i + k] == text:
            continue
        if tag == "-":
            return False
        slack += 1
        if slack > fuzz:
            return False
    return True


def locate(lines, hunk, offset=0):
    """Where the hunk's old side occurs, nearest its stated position; -1 if nowhere. From PatchAnalyzer."""
    old_start, body = hunk
    old = [(tag, text) for tag, text in body if tag in (" ", "-")]
    at = old_start - 1 + offset
    if not old:
        return at
    want = [t for _, t in old]
    hits = [i for i in range(len(lines) - len(want) + 1) if lines[i:i + len(want)] == want]
    if hits:
        return min(hits, key=lambda i: abs(i - at))
    order = sorted(range(len(lines) - len(old) + 1), key=lambda i: abs(i - at))
    cap = min(3, max(1, sum(tag == " " for tag, _ in old) // 3), len(old) - 1)
    for fuzz in range(1, cap + 1):
        for i in order:
            if _match_at(lines, i, old, fuzz):
                return i
    return -1


def split_hunk(hunk, context=3):
    old_start, body = hunk
    runs = []
    for k, (tag, _) in enumerate(body):
        if tag == " ":
            continue
        if runs and k - runs[-1][1] <= 2 * context + 1:
            runs[-1][1] = k
        else:
            runs.append([k, k])
    out = []
    for a, b in runs:
        lo, hi = max(0, a - context), min(len(body), b + context + 1)
        out.append((old_start + sum(tag != "+" for tag, _ in body[:lo]), body[lo:hi]))
    return out


def place_hunks(lines, hunks):
    placed, failed, offset = [], [], [0]

    def place(h):
        j = locate(lines, h, offset[0])
        if j >= 0:
            placed.append((j, h))
            offset[0] = j - (h[0] - 1)
        return j >= 0
    for hunk in hunks:
        if not place(hunk):
            failed += [h for h in split_hunk(hunk) if not place(h)]
    return placed, failed


def apply_hunks(lines, placed):
    """The file with the hunks applied where their context occurs; a context line is kept as the file has it."""
    out, pos = [], 0
    for start, hunk in sorted(placed, key=lambda p: p[0]):
        if start < pos:
            raise ValueError("overlap")
        out.extend(lines[pos:start]); pos = start
        for tag, text in hunk[1]:
            if tag in (" ", "-"):
                if tag == " ":
                    out.append(lines[pos] if pos < len(lines) else text)
                pos += 1
            else:
                out.append(text)
    out.extend(lines[pos:])
    return out


def comment_hunk(hunk):
    changed = [text.strip() for tag, text in hunk[1] if tag in ("+", "-")]
    return all(NOISE_LINE.match(t) and not t.endswith((";", "{", "}")) for t in changed)


def place_patch(pf, dst, rel):
    """Apply the patch's hunks for `rel` to dst by placement. Returns "" or a status code; prints nothing."""
    diff = parse_diff(open(pf, errors="surrogateescape").read())
    same = lambda f: f == rel or f.endswith("/" + rel) or rel.endswith("/" + f)
    srcs = [f for f in diff if f.endswith(SRC) and diff[f]]
    own = [f for f in srcs if same(f)]
    if len(own) != 1:
        return "N_APPLY_NOFILE"
    if len(srcs) != 1:
        return "N1_FILES:" + ",".join(sorted(srcs))
    lines = open(dst, errors="surrogateescape").read().split("\n")
    placed, failed = place_hunks(lines, diff[own[0]])
    if not placed or any(not comment_hunk(h) for h in failed):
        return "N_APPLY_PLACE"
    try:
        out = apply_hunks(lines, placed)
    except ValueError:
        return "N_APPLY_OVERLAP"
    open(dst, "w", errors="surrogateescape").write("\n".join(out))
    return ""


vul = open(spec["vul"], errors="surrogateescape").read()
d0 = find_def(vul)
if isinstance(d0, str):
    print(json.dumps({"status": "N5_VUL_" + d0})); sys.exit(0)
prefix0 = vul[d0["decl"]:d0["name"]]
params0 = vul[d0["lp"] + 1:d0["rp"]]
args = param_names(params0)
if args is None:
    print(json.dumps({"status": "N6_PARAMS"})); sys.exit(0)
is_void = re.search(r"(^|\W)void\s*$", norm(prefix0)) is not None
head_flat = norm(vul[d0["decl"]:d0["rp"] + 1])
outside0 = norm(vul[:d0["decl"]] + vul[d0["end"]:])

work = spec["work"]
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)
eligible, report = [], []
for p in spec["patches"]:
    lab, pf = p["label"], p["file"]
    t = os.path.join(work, lab)
    dst = os.path.join(t, spec["rel"])
    os.makedirs(os.path.dirname(dst))
    shutil.copy(spec["vul"], dst)
    applied, how = False, ""
    for lev in (1, 2, 0, 3, 4):
        r = subprocess.run(["git", "apply", "-p%d" % lev, "--numstat", pf], cwd=t, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if r.returncode != 0: continue
        files = [ln.split("\t")[-1] for ln in r.stdout.strip().split("\n") if ln.strip()]
        srcf = [f for f in files if f.endswith(SRC)]
        if srcf != [spec["rel"]]:
            if spec["rel"] in files and not how:
                how = "N1_FILES:" + ",".join(srcf)
            continue
        only = ["--include=" + spec["rel"]] if len(files) > 1 else []
        r2 = subprocess.run(["git", "apply", "-p%d" % lev] + only + [pf], cwd=t, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if r2.returncode == 0:
            applied, how = True, "git -p%d%s" % (lev, " sources-only" if only else "")
            break
        how = "N_APPLY_p%d" % lev
    if not applied and not how.startswith("N1_FILES"):
        shutil.copy(spec["vul"], dst)
        st = place_patch(pf, dst, spec["rel"])
        if st == "":
            applied, how = True, "placed"
        else:
            how = st if st.startswith("N1_FILES") else (how or "N_APPLY") + "+" + st
    if not applied:
        report.append({"label": lab, "status": how or "N_APPLY"}); continue
    pk = open(dst, errors="surrogateescape").read()
    dk = find_def(pk)
    if isinstance(dk, str):
        report.append({"label": lab, "status": "N5_" + dk}); continue
    if lab not in spec.get("force", []) and norm(pk[:dk["decl"]] + pk[dk["end"]:]) != outside0:
        report.append({"label": lab, "status": "N1_OUTSIDE_F", "work": dst}); continue
    if norm(pk[dk["decl"]:dk["rp"] + 1]) != head_flat:
        report.append({"label": lab, "status": "N1_SIGNATURE"}); continue
    line_k = pk.count("\n", 0, dk["decl"]) + 1
    body = pk[dk["decl"]:dk["name"]] + NAME + "__ukK" + pk[dk["name"] + len(NAME):dk["end"]]
    eligible.append((lab, line_k, body))
    report.append({"label": lab, "status": "eligible", "how": how, "line": line_k})

if spec.get("noop"):
    body = vul[d0["decl"]:d0["name"]] + NAME + "__ukK" + vul[d0["name"] + len(NAME):d0["end"]]
    eligible.append(("noop", vul.count("\n", 0, d0["decl"]) + 1, body))

# Rename F in place; put a one-line prototype at the declaration start, so no original line moves.
meta = vul[:d0["decl"]] + head_flat + "; " + vul[d0["decl"]:d0["name"]] + NAME + "__uk0" + vul[d0["name"] + len(NAME):]
base = os.path.basename(spec["rel"])
tail = ["", "/* SymRadar poc-mode scaffold: one renamed copy of F per patch, selected by __uni_klee_poc_choice(). */"]
ids = {}
for idx, (lab, line_k, body) in enumerate(eligible, start=1):
    ids[str(idx)] = lab
    tail.append('#line %d "%s.uk%d"' % (line_k, base, idx))
    tail.append(body.replace(NAME + "__ukK", NAME + "__uk%d" % idx, 1))
tail.append('#line 1 "%s.ukdispatch"' % base)
tail.append("int __uni_klee_poc_choice() { return 0; }")
tail.append("void __uni_klee_poc_record_value(unsigned long long value, int size, int type, char *name, int loc) {}")
tail.append(head_flat)
tail.append("{")
tail.append("\tint __uk_p = __uni_klee_poc_choice();")
a = ", ".join(args)
calls = [(idx, "%s__uk%d(%s)" % (NAME, idx, a)) for idx in range(1, len(eligible) + 1)]
c0 = "%s__uk0(%s)" % (NAME, a)
if is_void:
    for j, (idx, call) in enumerate(calls):
        tail.append("\t%s (__uk_p == %d) %s;" % ("if" if j == 0 else "else if", idx, call))
    tail.append(("\telse " if calls else "\t") + c0 + ";")
    tail.append('\t__uni_klee_poc_record_value(0, 0, 0, "__uni_klee_path", 1);')
    tail.append("\treturn;")
else:
    tail.append("\t__typeof__(%s) __uk_r;" % c0)
    for j, (idx, call) in enumerate(calls):
        tail.append("\t%s (__uk_p == %d) __uk_r = %s;" % ("if" if j == 0 else "else if", idx, call))
    tail.append(("\telse " if calls else "\t") + "__uk_r = " + c0 + ";")
    tail.append('\t__uni_klee_poc_record_value(0, 0, 0, "__uni_klee_path", 1);')
    tail.append("\treturn __uk_r;")
tail.append("}")
tail.append("")
open(spec["out"], "w", errors="surrogateescape").write(meta + "\n".join(tail))
res = {"status": "ok", "ids": ids, "n": len(eligible), "void": is_void, "nargs": len(args),
       "report": [{k: v for k, v in r.items() if k != "work"} for r in report]}
json.dump(dict(res, report=report), open(spec["ids"], "w"), indent=1)
print(json.dumps(res))
