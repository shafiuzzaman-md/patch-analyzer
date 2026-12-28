#!/usr/bin/env python3
"""stub_validation.py -- validation of the harness's stubs against the callees they stand for.

Contract validation replays a witness through the harness, so a stub that omits a check of its callee is replayed
with the same omission. Here each witness on which M fails is replayed natively once more per stubbed callee, with
the callee's own definition from the program's tree in place of its stub (own_boundary.extension). Per witness:
  consistent       M still fails with every checked callee's own code;
  inconsistent     M no longer fails with the own code of one callee, which is named with what its calls returned;
  unchecked        a callee could not run from the witness state, with the reason.
The check makes no agent call. VP_STUB_VALIDATION selects it: unset, it does not run; "report", its result is
recorded and nothing else changes; "enforce", an inconsistent witness refuses the contract."""
from __future__ import annotations
import json, os, re, shutil

import engine, stubs
from engine import read_text, write_text

ENV = "VP_STUB_VALIDATION"
REAL = "VP_REAL_CALLEES"            # callees left to their own definitions (engine.replay_redirect)
WITNESSES = "VP_STUB_VALIDATION_WITNESSES"   # a directory of recorded witnesses to check instead of this run's own
WITNESS_CAP = int(os.environ.get("VP_STUB_VALIDATION_MAX", "64"))
CLOSURE_ROUNDS, CLOSURE_CAP = 3, 24
CONSISTENT, INCONSISTENT, UNCHECKED, NOT_REPLAYED = "consistent", "inconsistent", "unchecked", "not replayed"
PREFIX = "vp_sv_real__"
LIBC = "vp_sv_libc__"
REPLAY_CAP = 2048

RUNTIME_C = r'''
/* The validation replay's record: entries and returns of the callee under check, and calls its own code makes
   to functions the build stands in. Raw system calls only, since a harness may stand in C library names. */
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
extern char **environ;
static int vp_sv_depth;
static const char *vp_sv_path(void) {
  for (char **e = environ; e && *e; e++) {
    const char *k = "VP_SV_OUT=", *p = *e;
    while (*k && *p == *k) { k++; p++; }
    if (!*k) return p;
  }
  return 0;
}
static void vp_sv_line(const char *tag, long long a, long long b) {
  const char *path = vp_sv_path();
  char buf[96]; int n = 0;
  if (!path) return;
  while (*tag) buf[n++] = *tag++;
  for (int k = 0; k < 2; k++) {
    long long v = k ? b : a; unsigned long long u = v < 0 ? 0ULL - (unsigned long long)v : (unsigned long long)v;
    char d[24]; int m = 0;
    buf[n++] = ' ';
    if (v < 0) buf[n++] = '-';
    do { d[m++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (m) buf[n++] = d[--m];
  }
  buf[n++] = '\n';
  long fd = syscall(SYS_open, path, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (fd < 0) return;
  syscall(SYS_write, fd, buf, (unsigned long)n);
  syscall(SYS_close, fd);
}
void vp_sv_enter(int callee) { vp_sv_depth++; vp_sv_line("enter", callee, 0); }
void vp_sv_leave(int callee, long long value, int has_value) { vp_sv_depth--; vp_sv_line(has_value ? "return" : "leave", callee, value); }
void vp_sv_left(int name) { if (vp_sv_depth > 0) vp_sv_line("left", name, 0); }
'''


def mode():
    v = (os.environ.get(ENV) or "").strip().lower()
    return v if v in ("report", "enforce") else ""


# ---------------------------------------------------------------- which callees
def rr_names(text):
    m = re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', text or "")
    return [s for s in (m.group(1).split(",") if m else []) if s]


def stubbed_callees(target, harness_text, closure_text=""):
    """[(callee, kind)]: the program functions the harness answers with code of its own. kind is "defined" (the
    harness defines the name), "replayed" (a replay channel the stub plan says decides the vulnerability or an
    output), or "closure" (the stand-in is in closure.h, which the module includes). A replay channel with no such plan entry
    answers recorded calls only. A callee whose return the harness makes an input of F (its replay name defined by
    the harness) is a variable of the domain, which the domain rules bound, and not a stub."""
    import harness_check as hc
    plan = hc.stub_plan(harness_text, closure_text)
    keep = set(getattr(target, "harness_callbacks", None) or ()) | {target.function, "main"}
    out, seen = [], set()

    def add(name, kind):
        if name in seen or name in keep or stubs.engine_provided(name) or name.startswith("vp"):
            return
        seen.add(name)
        out.append((name, kind))
    for name in sorted(hc.defined_functions(harness_text)):
        if name.startswith(stubs.RR_DEFINED):
            seen.add(name[len(stubs.RR_DEFINED):])
        else:
            add(name, "defined")
    for name in rr_names(harness_text):
        entry = plan.get(name)
        if entry and not (entry.get("influences") or "").strip().lower().startswith("none"):
            add(name, "replayed")
    for name in sorted(hc.defined_functions(closure_text)):
        add(name, "closure")
    return out


def access_site_callees(target, ll):
    """The callees F calls at the reported line where the report places the error in a frame below F: the reported
    access happens inside such a callee (a library routine the build wraps, say), so its stand-in models the access
    itself, which PoC reproduction validates, and the tree's copy of it need not be what the reported build ran."""
    rep = getattr(target, "report", None) or {}
    frame = rep.get("frame") or []
    if len(frame) < 4 or not frame[0]:
        return set()
    lines = {m.group(1): int(m.group(2)) for m in stubs._LOC.finditer(ll)}
    body = stubs._bodies(ll).get(target.function, "")
    out = set()
    for ln in body.split("\n"):
        m = stubs._CALLEE.search(ln)
        d = re.search(r"!dbg !(\d+)", ln)
        if m and d and lines.get(d.group(1)) == int(frame[3]):
            out.add(m.group(1))
    return out


def _tree_defines(target, name):
    """Whether the program's tree, the module's own file aside, defines `name`."""
    import boundary
    try:
        files = boundary._project_files(target)
        own = os.path.basename(target.source_file or "")
        return bool(boundary._find(files, name, own) or boundary._find_expanded(files, name, own, target))
    except Exception:
        return False


# ---------------------------------------------------------------- the callee's own code in the module
def _module_ir(target, text, work, tag):
    import boundary
    tmp = os.path.join(work, f"sv_module_{tag}.c")
    write_text(tmp, text)
    return boundary._ir(target, tmp)


def _unit_defs(target, units):
    import own_boundary
    out, texts = set(), []
    for u in units or []:
        try:
            ll = own_boundary._unit_ir(target, u["path"], tuple(u.get("flags") or ()))
        except RuntimeError:
            continue
        out |= own_boundary._defined(ll)
        texts.append(ll)
    return out, texts


def own_code(target, module_text, callee, answered, inert, work):
    """The module's text with `callee`'s own definition, and the definitions it reaches that the program's tree
    gives, appended: {"text", "ll", "units", "added", "stood_in", "inner", "globals"} or {"error"}. `stood_in`
    are the functions its code reaches that nothing defines; `inner` those the harness answers with a stub that
    decides something. A file that would come in whole is taken only for the callee itself, and only where it
    defines nothing the harness answers, since its definitions would replace the harness's."""
    import own_boundary
    known = set(answered) | set(inert)
    keep = getattr(target, "harness_callbacks", ()) or ()
    try:
        base_ll = _module_ir(target, module_text, work, "base")
    except RuntimeError as e:
        return {"error": f"the module does not compile here: {str(e)[:160]}"}
    names, ext = [callee], {"text": "", "units": [], "added": [], "missing": []}
    in_module = callee in set(stubs.DEFINE.findall(base_ll))
    if not in_module:
        ext = own_boundary.extension(target, names)
        if callee not in (ext.get("added") or []):
            why = next((m for m in ext.get("missing") or [] if m.startswith(callee + " ")), "no definition")
            return {"error": f"the program's tree gives no definition of it that compiles with the module ({why})"}
    unit_defs, unit_lls = _unit_defs(target, ext.get("units"))
    clash = sorted((unit_defs & known) - {callee})
    if clash:
        return {"error": "its file comes in whole and defines functions the harness answers: " + ", ".join(clash[:6])}

    def reach_of(ext):
        text = module_text.rstrip("\n") + "\n" + (ext.get("text") or "")
        ll = _module_ir(target, text, work, "ext")
        return text, ll, stubs.leaves_module("\n".join([ll] + unit_lls), callee, keep=keep, indirect=True)
    try:
        text, ll, reach = reach_of(ext)
        for _ in range(CLOSURE_ROUNDS):
            more = [n for n in reach if not n.startswith(("@", "<")) and n not in known and n not in names]
            got = []
            for n in more[:CLOSURE_CAP - len(names)]:
                tried = own_boundary.extension(target, names + got + [n])
                if n in (tried.get("added") or []) and len(tried.get("units") or []) == len(ext.get("units") or []):
                    got.append(n)
            if not got:
                break
            names += got
            ext = own_boundary.extension(target, names)
            text, ll, reach = reach_of(ext)
    except RuntimeError as e:
        return {"error": f"its definition does not compile with the module: {str(e)[:160]}"}
    funcs = [n for n in reach if not n.startswith(("@", "<"))]
    return {"text": text, "ll": "\n".join([ll] + unit_lls),
            "units": [u if isinstance(u, str) else u.get("path") for u in ext.get("units") or []],
            "added": names[1:] if in_module else names,
            "stood_in": [n for n in funcs if n not in known], "inner": [n for n in funcs if n in answered],
            "globals": [n[1:] for n in reach if n.startswith("@")], "indirect": "<indirect>" in reach}


STUB_NAME = "vp_sv_stub__"


def own_code_closure(target, module_text, callee, answered, inert, work, name):
    """own_code for a callee whose stand-in the module itself compiles (closure.h): the module's text with that
    stand-in under another name (a define ahead of it) and the callee's own definition appended under its own.
    `observed` then sends the module's calls from the stand-in to it. Only the callee's own definition is taken."""
    import boundary
    known = set(answered) | set(inert)
    try:
        files, tree = boundary._project_files(target), target.source_tree()
        own = os.path.basename(target.source_file or "")
        hit = boundary._find(files, callee, own) or boundary._find_expanded(files, callee, own, target)
        if hit is None:
            return {"error": "the program's tree gives no single definition of it"}
        chunk = boundary._chunk(hit[0], hit[1], hit[2], tree, hit[3] if len(hit) > 3 else None)
        text = (f'#define {callee} {STUB_NAME}{callee}\n#line 1 "{name}"\n' + module_text.rstrip("\n")
                + f"\n#undef {callee}\n" + chunk)
        ll = _module_ir(target, text, work, "ext")
    except RuntimeError as e:
        return {"error": f"its definition does not compile with the module: {str(e)[:160]}"}
    except Exception as e:
        return {"error": f"its definition was not found: {type(e).__name__}: {str(e)[:120]}"}
    reach = stubs.leaves_module(ll, callee, keep=getattr(target, "harness_callbacks", ()) or (), indirect=True)
    funcs = [n for n in reach if not n.startswith(("@", "<")) and n != STUB_NAME + callee]
    return {"text": text, "ll": ll, "units": [], "added": [callee],
            "stood_in": [n for n in funcs if n not in known], "inner": [n for n in funcs if n in answered],
            "globals": [n[1:] for n in reach if n.startswith("@")], "indirect": "<indirect>" in reach}


def from_stand_in(ll, callee):
    """The IR with every use of the closure's renamed stand-in sent to the callee's own definition; the stand-in's
    definition stays, unused."""
    old, dead = "@" + STUB_NAME + callee, "@vp_sv_unused__" + callee
    out = []
    for line in ll.split("\n"):
        m = stubs._DEF_LINE.match(line)
        if m and m.group(2) == STUB_NAME + callee:
            line = line.replace(old + "(", dead + "(", 1)
        elif old in line:
            line = re.sub(re.escape(old) + r"(?![\w.$])", "@" + callee, line)
        out.append(line)
    return "\n".join(out)


def _ret(pre):
    words = [w for w in pre.split() if not w.startswith(("dso_local", "hidden", "noundef", "internal", "nonnull",
                                                         "zeroext", "signext", "noalias", "align", "dereferenceable"))]
    attrs = " ".join(w for w in pre.split() if w in ("zeroext", "signext"))
    return stubs.ret_type(words), attrs


def observed(ll, callee, index):
    """The module's IR with `callee`'s definition renamed and a definition under its name that records the entry,
    calls the renamed one and records the return. Unchanged where the signature is one the record does not take
    (variable arguments, an aggregate passed or returned in memory)."""
    m = next((m for m in stubs._DEF_LINE.finditer(ll) if m.group(2) == callee), None)
    if m is None:
        return ll, False
    pre, params = m.group(1), m.group(3)
    ps = stubs._params(params)
    if any(t == "..." or re.search(r"\b(sret|byval|inalloca|swifterror|nest)\b", a) for t, a in ps):
        return ll, False
    rt, rattrs = _ret(pre)
    head = m.group(0)
    renamed = head.replace("@" + callee + "(", "@" + PREFIX + callee + "(", 1)
    renamed = renamed.replace('@"' + callee + '"(', "@" + PREFIX + callee + "(", 1)
    if renamed == head:
        return ll, False
    plist = ", ".join(f"{t} {a} %a{k}".replace("  ", " ") for k, (t, a) in enumerate(ps))
    args = ", ".join(f"{t} %a{k}" for k, (t, _a) in enumerate(ps))
    body = [f"define {rattrs} {rt} @{callee}({plist}) {{".replace("  ", " "), "entry:",
            f"  call void @vp_sv_enter(i32 {index})"]
    if rt == "void":
        body += [f"  call void @{PREFIX}{callee}({args})", f"  call void @vp_sv_leave(i32 {index}, i64 0, i32 0)",
                 "  ret void"]
    else:
        body.append(f"  %r = call {rattrs} {rt} @{PREFIX}{callee}({args})".replace("call  ", "call "))
        w = re.fullmatch(r"i(\d+)", rt)
        if w and int(w.group(1)) < 64:
            body += [f"  %v = {'zext' if rt == 'i1' or 'zeroext' in rattrs else 'sext'} {rt} %r to i64",
                     f"  call void @vp_sv_leave(i32 {index}, i64 %v, i32 1)"]
        elif rt == "i64":
            body.append(f"  call void @vp_sv_leave(i32 {index}, i64 %r, i32 1)")
        elif rt.endswith("*"):
            body += [f"  %v = ptrtoint {rt} %r to i64", f"  call void @vp_sv_leave(i32 {index}, i64 %v, i32 1)"]
        else:
            body.append(f"  call void @vp_sv_leave(i32 {index}, i64 0, i32 0)")
        body.append(f"  ret {rt} %r")
    body.append("}")
    decl = "".join(d + "\n" for d in ("declare void @vp_sv_enter(i32)", "declare void @vp_sv_leave(i32, i64, i32)")
                   if d.split("@")[1].split("(")[0] not in ll)
    out = ll.replace(head, renamed, 1)
    return out.rstrip("\n") + "\n\n" + "\n".join(body) + "\n" + decl, True


def stand_ins(ll, names, alt=False):
    """Zero stand-ins for `names` that record a call made inside the callee under check (stubs.ir_stubs with the
    record added), as one IR unit, and {name: "void" | "int" | "other"} by what each returns. With `alt` an integer
    stand-in returns all ones instead of zero, so a result that depends on it shows."""
    text = stubs.ir_stubs(ll, names)
    index = {n: i for i, n in enumerate(names)}
    kinds = {}

    def mark(m):
        rt, name = m.group(1).strip().split()[-1] if m.group(1).strip() else "void", m.group(2)
        if name not in index:
            return m.group(0)
        kinds[name] = "void" if rt == "void" else "int" if re.fullmatch(r"i\d+", rt) else "other"
        return m.group(0) + f"  call void @vp_sv_left(i32 {index[name]})\n"
    text = re.sub(r'^define([^@\n]*)@"?([\w.$]+)"?\([^\n]*\{\nentry:\n', mark, text, flags=re.M)
    if alt:
        text = re.sub(r"^  ret (i\d+) 0$", r"  ret \1 -1", text, flags=re.M)
    return text + "declare void @vp_sv_left(i32)\n", kinds


def own_libc(ll, names, in_libc):
    """The IR with the calls that the definitions of `names` make to C library functions sent to LIBC + name, which
    the runtime jumps to the library's own from: the callee's own code runs the C library as itself, while the
    function under test keeps the stand-ins the symbolic run gives it. Returns (ll, the library names)."""
    declared = {m.group(2): m.group(0) for m in stubs.DECLARE.finditer(ll)}
    used, out, cur = set(), [], None

    def rep(m):
        n = m.group(1)
        if n in declared and n not in stubs.KEPT and not n.startswith(stubs.KEPT_PREFIXES) and in_libc(n):
            used.add(n)
            return "@" + LIBC + n
        return m.group(0)
    for line in ll.split("\n"):
        m = stubs._DEF_LINE.match(line)
        if m:
            cur = m.group(2)
        elif cur is not None and line.startswith("}"):
            cur = None
        elif cur in names and "@" in line:
            line = re.sub(r'@"?([\w.$]+)"?(?=\()', rep, line)
        out.append(line)
    ll = "\n".join(out)
    for n in sorted(used):
        ll += "\n" + re.sub(r'@"?' + re.escape(n) + r'"?\s*\(', "@" + LIBC + n + "(", declared[n], count=1)
    return ll + ("\n" if used else ""), sorted(used)


def libc_jumps(names):
    """C text defining LIBC + name as a jump to the C library's `name`, arguments untouched."""
    return "".join(f'__asm__(".text\\n.globl {LIBC}{n}\\n.type {LIBC}{n},@function\\n{LIBC}{n}:\\n\\tjmp {n}@PLT\\n");\n'
                   for n in names)


# ---------------------------------------------------------------- one witness, one callee
def _events(path, n_callees=1):
    ev = {"calls": 0, "returns": [], "left": []}
    if not os.path.exists(path):
        return ev
    for line in read_text(path).splitlines():
        p = line.split()
        if len(p) < 3:
            continue
        if p[0] == "enter":
            ev["calls"] += 1
        elif p[0] == "return":
            ev["returns"].append(int(p[2]))
        elif p[0] == "left":
            ev["left"].append(int(p[1]))
    return ev


def _violates(rec):
    return bool(rec) and (bool(rec[0]) or (bool(rec[1]) and bool(rec[5])))


def judge(base, real, ev, own, wrapped=True, kinds=None, alt=None):
    """(outcome, reason) of one witness under one callee's own code. `base` and `real` are the replay records with
    the stub and with the own code, `ev` the validation record of the run with the own code. `alt` is the same run
    with the integer stand-ins returning other values, (record, validation record), where one was made: a callee
    whose result does not change with what a stand-in returns did not depend on it."""
    if not _violates(base):
        return NOT_REPLAYED, "M does not fail on it in the native replay through the harness"
    if real is None:
        return UNCHECKED, "the replay with the callee's own code did not run"
    if _violates(real):
        return CONSISTENT, ""
    if real[2]:
        return UNCHECKED, "with the callee's own code the input is outside the domain"
    if real[1]:
        return UNCHECKED, "the run with the callee's own code faults outside the target object"
    if ev["left"]:
        names = sorted({own["stood_in"][i] for i in ev["left"] if i < len(own["stood_in"])})
        kinds = kinds or {}
        said = "the callee's own code calls outside the module: " + ", ".join(names[:6])
        if any(kinds.get(n, "other") == "other" for n in names):
            return UNCHECKED, said
        if any(kinds.get(n) == "int" for n in names):
            if alt is None or alt[0] is None:
                return UNCHECKED, said
            if _violates(alt[0]) or alt[0][1] or alt[0][2] or alt[1]["returns"] != ev["returns"]:
                return UNCHECKED, said + ", and its result changes with what they return"
    if wrapped and not ev["calls"]:
        return UNCHECKED, "M holds although the callee is not called on this witness"
    if own.get("inner"):
        return UNCHECKED, "the callee's own code calls functions the harness answers: " + ", ".join(own["inner"][:6])
    if own.get("globals"):
        return UNCHECKED, "the callee's own code reads globals the harness does not set: " + ", ".join(own["globals"][:6])
    return INCONSISTENT, ""


def _define_away(text, callee):
    """The harness with its definition of `callee` under another name, so the program's own is the one linked."""
    return f"#define {callee} vp_sv_stub__{callee}\n#line 1 \"harness.c\"\n" + text


def check(target, harness_c, N, work, lines, module=None, extra_sources=(), closure_text=None, inert=(),
          detail=None, cap=None):
    """The validation of the harness's stubs on `lines` (replay lines of witnesses on which M fails), for the
    version `module` (the vulnerable one by default). `inert` names replayed callees whose stub plan says they
    influence nothing: a callee's own calls to them do not leave the outcome open. Returns the record. `detail`,
    a dict, is filled with line -> (outcome, the callees it is inconsistent with) for each checked witness;
    `cap` replaces WITNESS_CAP."""
    import contract as C
    import harness_check as hc
    os.makedirs(work, exist_ok=True)
    htext = read_text(harness_c, errors="replace")
    if closure_text is None:
        cp = os.path.join(target.directory, "closure.h")
        closure_text = read_text(cp, errors="replace") if os.path.exists(cp) else ""
    src = module or target.path(target.vulnerable)
    mtext = read_text(src, errors="replace")
    callees = stubbed_callees(target, htext, closure_text)
    try:
        # a function the harness defines stands for a callee only where the module calls that name and does not
        # define it; a closure's stand-in only where the program's tree defines the name
        base_ll = _module_ir(target, mtext, work, "base")
        called = set(stubs.undefined_functions(base_ll))
        site = access_site_callees(target, base_ll)
        callees = [(c, k) for c, k in callees
                   if c not in site and ((k == "defined" and c in called)
                                         or (k == "closure" and _tree_defines(target, c)) or k == "replayed")]
    except RuntimeError:
        pass
    plan = hc.stub_plan(htext, closure_text)
    inert = set(inert) | {n for n in rr_names(htext)
                          if (plan.get(n, {}).get("influences") or "none").strip().lower().startswith("none")}
    answered = (set(rr_names(htext)) | hc.defined_functions(htext) | hc.defined_functions(closure_text)) - inert
    lines = list(dict.fromkeys(lines))
    total = len(lines)
    rec = {"mode": mode() or "report", "version": os.path.basename(src), "harness": os.path.basename(harness_c),
           "witnesses": total, "reproduced": 0, "checked": 0, "callees": [], "outcomes": {}, "inconsistent": [],
           "unchecked": []}
    if not lines:
        return rec
    if not callees:
        rec["note"] = "the harness answers no program function with code of its own"
        return rec
    if total > REPLAY_CAP:
        step = total / REPLAY_CAP
        lines = [lines[int(i * step)] for i in range(REPLAY_CAP)]
    try:
        base_bin, _ = C._build_replay_sink(target, harness_c, N, os.path.join(work, "base"), extra_sources, module=module)
        got = list(C._replay_lines_full(base_bin, lines, os.path.join(work, "base", "runs"), apart=True))
    except Exception as e:
        rec["error"] = f"the native replay through the harness was not built: {type(e).__name__}: {str(e)[:200]}"
        return rec
    # the witnesses on which M fails natively through the harness, as concrete replay requires
    kept = [(ln, r) for ln, r in zip(lines, got) if _violates(r)]
    rec["reproduced"] = len(kept)
    limit = WITNESS_CAP if cap is None else cap
    if len(kept) > limit:
        step = len(kept) / limit
        kept = [kept[int(i * step)] for i in range(limit)]
    lines, base = [k[0] for k in kept], [k[1] for k in kept]
    rec["checked"] = len(lines)
    if not lines:
        rec["outcomes"] = {NOT_REPLAYED: min(total, REPLAY_CAP)}
        return rec
    per = [dict() for _ in lines]            # witness -> callee -> (outcome, reason, events)
    for callee, kind in callees:
        entry = {"callee": callee, "stub": kind}
        rec["callees"].append(entry)
        d = os.path.join(work, "own_" + re.sub(r"\W", "_", callee))
        os.makedirs(d, exist_ok=True)
        if kind == "closure":
            own = own_code_closure(target, mtext, callee, answered | {callee}, inert, d, os.path.basename(src))
        else:
            own = own_code(target, mtext, callee, answered | {callee}, inert, d)
        if own.get("error"):
            entry["built"], entry["why"] = False, own["error"]
            continue
        mod = os.path.join(d, os.path.basename(src))
        write_text(mod, own["text"])
        hpath = harness_c
        if kind == "defined":
            hpath = os.path.join(d, "harness.c")
            write_text(hpath, _define_away(htext, callee))
            for f in os.listdir(os.path.dirname(os.path.abspath(harness_c))):
                if f.endswith(".h") and not os.path.exists(os.path.join(d, f)):
                    shutil.copy(os.path.join(os.path.dirname(os.path.abspath(harness_c)), f), os.path.join(d, f))
        mine = set(own["added"]) | {callee}
        _ll, libc = own_libc(own["ll"], mine, engine._host_symbol)
        own["stood_in"] = [n for n in own["stood_in"] if n not in libc]
        rt_c = os.path.join(d, "vp_sv.c")
        write_text(rt_c, RUNTIME_C + libc_jumps(libc))
        wrapped = [False]

        def hook(ll, callee=callee, wrapped=wrapped, mine=mine, kind=kind):
            if kind == "closure":
                ll = from_stand_in(ll, callee)
            ll, _ = own_libc(ll, mine, engine._host_symbol)
            ll, wrapped[0] = observed(ll, callee, 0)
            return ll

        def build(alt):
            extra = [rt_c] + [u for u in own["units"] if u]
            kinds = {}
            if own["stood_in"]:
                si = os.path.join(d, "vp_sv_stand_ins_alt.ll" if alt else "vp_sv_stand_ins.ll")
                text, kinds = stand_ins(own["ll"], own["stood_in"], alt=alt)
                write_text(si, text)
                extra.append(si)
            prev = os.environ.get(REAL)
            os.environ[REAL] = callee
            try:
                binary, _ = C._build_replay_sink(target, hpath, N, os.path.join(d, "build_alt" if alt else "build"),
                                                 tuple(extra_sources) + tuple(extra), module=mod, ll_hook=hook)
            finally:
                if prev is None:
                    os.environ.pop(REAL, None)
                else:
                    os.environ[REAL] = prev
            return binary, kinds

        def run(binary, i, line, tag):
            of = os.path.abspath(os.path.join(d, f"sv_{tag}{i}.txt"))
            if os.path.exists(of):
                os.remove(of)
            old = os.environ.get("VP_SV_OUT")
            os.environ["VP_SV_OUT"] = of
            try:
                real = next(iter(C._replay_lines_full(binary, [line], os.path.join(d, f"run_{tag}{i}"), apart=True)), None)
            except Exception:
                real = None
            finally:
                if old is None:
                    os.environ.pop("VP_SV_OUT", None)
                else:
                    os.environ["VP_SV_OUT"] = old
            return real, _events(of)
        try:
            binary, kinds = build(False)
        except Exception as e:
            entry["built"], entry["why"] = False, f"the replay with its own code does not build: {str(e)[:200]}"
            continue
        entry.update(built=True, added=own["added"], stood_in=own["stood_in"], library=libc, inner=own["inner"],
                     globals=own["globals"], recorded=wrapped[0])
        alt_bin = None
        for i, line in enumerate(lines):
            real, ev = run(binary, i, line, "")
            alt = None
            if real is not None and not _violates(real) and not real[1] and not real[2] and ev["left"] \
                    and any(kinds.get(own["stood_in"][k]) == "int" for k in ev["left"] if k < len(own["stood_in"])):
                try:
                    alt_bin = alt_bin or build(True)[0]
                    alt = run(alt_bin, i, line, "alt")
                except Exception:
                    alt = None
            out = judge(base[i], real, ev, own, wrapped[0], kinds, alt)
            if out[0] == INCONSISTENT and ev["left"]:
                entry["independent_of"] = sorted({own["stood_in"][k] for k in ev["left"] if k < len(own["stood_in"])})
            per[i][callee] = out + (ev,)
    unbuilt = [c for c in rec["callees"] if not c.get("built")]
    tally = {}
    for i, line in enumerate(lines):
        bad = [(c, r) for c, r in per[i].items() if r[0] == INCONSISTENT]
        open_ = [(c, r) for c, r in per[i].items() if r[0] == UNCHECKED]
        if bad:
            out = INCONSISTENT
            for c, r in bad:
                rec["inconsistent"].append({"witness": line[:400], "callee": c, "calls": r[2]["calls"],
                                            "returns": r[2]["returns"][:8]})
        elif open_ or unbuilt:
            out = UNCHECKED
            why = "; ".join([f"{c}: {r[1]}" for c, r in open_] + [f"{c['callee']}: {c['why']}" for c in unbuilt])
            rec["unchecked"].append({"witness": line[:400], "why": why[:600]})
        else:
            out = CONSISTENT
        tally[out] = tally.get(out, 0) + 1
        if detail is not None:
            detail[line] = (out, [c for c, _ in bad])
    rec["outcomes"] = tally
    return rec


# ---------------------------------------------------------------- reading and reporting
def lines_of(kleeout, stems):
    """Replay lines of the ktests `stems` under `kleeout`, unreadable ones left out."""
    import contract as C
    import ktest
    out = []
    for s in stems:
        try:
            out.append(C._witness_line(ktest.read(os.path.join(kleeout, s + ".ktest"))))
        except (OSError, ValueError, KeyError):
            pass
    return [x for x in out if x]


def recorded_witnesses(side):
    """Replay lines of the witnesses under WITNESSES for `side` ("f" or "p"), from its classes.json
    ({"f": [stems], "p": [stems]}), or None where no directory is named."""
    d = os.environ.get(WITNESSES)
    if not d or not os.path.isdir(d):
        return None
    try:
        with open(os.path.join(d, "classes.json")) as fh:
            stems = json.load(fh).get(side) or []
    except (OSError, ValueError):
        return []
    return lines_of(d, stems)


def summary(rec):
    """One line for a transcript."""
    if rec.get("error"):
        return f"stub validation: not checked ({rec['error']})"
    o = rec.get("outcomes") or {}
    parts = [f"{o[k]} {k}" for k in (CONSISTENT, INCONSISTENT, UNCHECKED, NOT_REPLAYED) if o.get(k)]
    bad = sorted({x["callee"] for x in rec.get("inconsistent") or []})
    return (f"stub validation ({rec.get('version')}): {rec.get('witnesses', 0)} witness(es) on which M fails, "
            f"{rec.get('reproduced', 0)} reproduced natively, {rec.get('checked', 0)} replayed with each stubbed "
            f"callee's own code"
            + (": " + ", ".join(parts) if parts else "")
            + (f"; M no longer fails with the own code of {', '.join(bad)}" if bad else ""))


def feedback(rec):
    """What the agent is told for an inconsistent witness: the callee, what its own code returned, the witness."""
    out = []
    for x in (rec.get("inconsistent") or [])[:4]:
        rets = ", ".join(str(v) for v in x.get("returns") or []) or "nothing recorded"
        out.append(f"with the program's own {x['callee']} in place of your stub, M no longer fails on the witness "
                   f"{x['witness'][:160]}: its {x['calls']} call(s) there returned {rets}. Your stub lets the path "
                   f"continue where the callee's own code does not. Read its definition (read_source) and make the "
                   f"stub keep the checks that decide this path, or run it (run_callee) to see its results.")
    return out


def write(rec, path):
    with open(path, "w") as fh:
        json.dump(rec, fh, indent=1, default=str)
