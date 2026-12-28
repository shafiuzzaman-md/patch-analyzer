#!/usr/bin/env python3
"""test_leaf_standin_external_name.py -- a C1 leaf stand-in never defines the real external name.

A leaf whose callee's recorded return is an input of F is defined in the harness. A definition under the
callee's own name, with an empty parameter list and a return type guessed from the leaf's bit width
("unsigned long long malloc() {...}", "unsigned int sc_select_file() {...}"), conflicts with the real
prototype that the harness's own include of <stdlib.h> or <string.h> brings into the translation unit, and
clang-14 refuses the file with "conflicting types".

The leaf is always emitted under the redirect name (stubs.RR_DEFINED), stubs.redirect_replayed
builds the "declare @vprr__<name>" from the module's declaration where the module only declares the
callee, and engine.replay_redirect puts such a callee in `chosen` so F's call sites are rewritten.

Also here: compiler_errors keeps the note that names the declaration an error conflicts with, and a
BuildError inside the relaxation is reported as a tool fault instead of as a verdict on the domain.

The emitter and the IR rewrites run for real; section 2 compiles the emitter's own output and needs
clang-14 (skipped without it). Ends with ALL TESTS PASSED.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
import vp_layout as L                                                     # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize, stubs, engine                                         # noqa: E402
import widen as WD, domain_gate as DG                                     # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


def le(v, n=8):
    return int(v).to_bytes(n, "little").hex()


# Leaf callees of four targets, each with the width the plan gave it. Some conflict with
# <stdlib.h>, some with opensc's own headers, reached from
# <string.h> through the target's -I on src/ui.
LEAVES = {"idn2_lookup_u8": 32, "malloc": 64, "u32_to_u8": 64,
          "calloc": 64, "pixGetWpl": 32,
          "sc_select_file": 32,
          "sc_list_files": 32, "sc_pkcs15init_authenticate": 32}


def emit(rets, recorded=(), defined=()):
    """The draft harness for a plan whose leaves are `rets` ({callee: bits}); `recorded` are the
    callees the PoC run recorded, which the replay hands back."""
    records = {n: [{"seq": 0, "line": 3, "ret": le(5, 4), "writes": []}] for n in recorded}
    cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 1},
                            "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                            "regions": [{"id": 0, "base_addr": "4096", "size": 16, "role": "target",
                                         "bytes_inline": "00" * 16}],
                            "calls": {"records": records}}, "/nonexistent")
    plan = {"layout": "OWN", "n": len(rets), "assume": None, "rz": 8,
            "callee_returns": dict(rets), "callee_return_seq": {n: 0 for n in recorded if n in rets},
            "defined_returns": list(defined),
            "parts": [{"kind": "ret", "callee": n, "byte": 0} for n in sorted(rets)],
            "poc": [0] * len(rets), "decide_region": 0, "decide_off": 0, "decide_len": 0, "reason": "t"}
    return materialize.emit_harness(cv, plan, "", {"ret": "int", "params": [["char *", "p"]]})


def defines_bare(text, name):
    """A definition of `name` itself, which the program's own prototype would conflict with."""
    return re.search(r"^[A-Za-z_][\w ]*\b" + re.escape(name) + r"\s*\(\s*\)\s*\{", text or "", re.M) is not None


print("\n[1.] the leaf emitter defines the redirect name and never the real one")

h = emit(LEAVES, recorded=("sc_select_file", "pixGetWpl"))
for nm in sorted(LEAVES):
    check("%s: defined under the redirect name" % nm,
          defines_bare(h, stubs.RR_DEFINED + nm), [l for l in h.splitlines() if nm in l][:3])
    check("%s: the real external name is not defined" % nm, not defines_bare(h, nm),
          [l for l in h.splitlines() if defines_bare(l, nm)])

check("the input's bytes still reach the leaf's own array",
      "vp_ret_sc_select_file[0] = vp_in[" in h and "static unsigned char vp_ret_malloc[8];" in h,
      [l for l in h.splitlines() if "vp_ret_" in l][:6])
check("a recorded leaf still replays its call, by index",
      re.search(r"vprr__sc_select_file\(\) \{ unsigned vp_k = vp_rr_seq\[\d+\];", h) is not None,
      [l for l in h.splitlines() if "sc_select_file()" in l])
check("the width still decides the return type",
      ("unsigned int %spixGetWpl()" % stubs.RR_DEFINED) in h
      and ("unsigned long long %smalloc()" % stubs.RR_DEFINED) in h,
      [l for l in h.splitlines() if "pixGetWpl()" in l or "malloc()" in l])
check("the emitted comment says where F's calls go",
      "redirected here, never to the real name" in h,
      [l for l in h.splitlines() if "leaves:" in l])

# defined_returns does not decide the name, so a plan that carries it and
# one that does not give the same harness.
check("a leaf the module defines and one it only declares are emitted alike",
      emit(LEAVES, recorded=("sc_select_file",), defined=("sc_select_file", "malloc"))
      == emit(LEAVES, recorded=("sc_select_file",)))

print("\n[1b.] the emitter survives the shapes a plan can take")

for name, rets in (("no leaf at all", {}), ("a width with no C type", {"odd_width": 7}),
                   ("a zero width", {"zero_width": 0})):
    try:
        t = emit(rets)
        ok, detail = isinstance(t, str) and not defines_bare(t, "odd_width") \
            and not defines_bare(t, "zero_width"), t[-300:]
    except Exception as e:
        ok, detail = False, "%s: %s" % (type(e).__name__, e)
    check("emit_harness survives: " + name, ok, detail)

check("no leaf, no leaf block", "vp_ret_" not in emit({}))
check("a width with no C type falls back to the widest return",
      ("unsigned long long %sodd_width()" % stubs.RR_DEFINED) in emit({"odd_width": 7}))

print("\n[2.] the emitter's own output compiles beside the real prototypes")

# What the harness itself includes (harness_check.c of all four), plus a project prototype of the
# shape opensc's headers give, and the replay helpers the leaf's body calls.
PROLOG = """#include <string.h>
#include <stdlib.h>
#include <stdint.h>
struct sc_card; struct sc_path; struct sc_file;
extern int sc_select_file(struct sc_card *card, const struct sc_path *path, struct sc_file **file);
extern int pixGetWpl(void *pix);
static unsigned vp_rr_seq[16];
static unsigned long long vp_rr_ret(int k) { return (unsigned long long)k; }
int main(void) { return 0; }
"""
CLANG = shutil.which("clang-14") or shutil.which("clang")


def syntax_only(text, tag):
    """(returncode, output) of clang -fsyntax-only over `text`."""
    d = tempfile.mkdtemp(prefix="vp_leaf_standin_external_name_")
    p = os.path.join(d, tag + ".c")
    with open(p, "w") as fh:
        fh.write(text)
    r = subprocess.run([CLANG, "-fsyntax-only", "-w", p], capture_output=True, text=True)
    return r.returncode, (r.stderr or r.stdout)


if CLANG:
    leaf = [l for l in h.splitlines() if "vp_ret_" in l and not l.startswith("    ")]
    check("the leaf block was found in the harness", len(leaf) == 2 * len(LEAVES), leaf)
    rc, out = syntax_only(PROLOG + "\n".join(leaf) + "\n", "fixed")
    check("the leaf stand-ins compile beside <stdlib.h> and the project's prototypes", rc == 0, out[-600:])
    # the same block with the definition under the real name, which is the only
    # difference, and the error clang gives for it
    rc_old, out_old = syntax_only(PROLOG + "\n".join(leaf).replace(stubs.RR_DEFINED, "") + "\n", "bare")
    check("the old shape is what clang refused", rc_old != 0 and "conflicting types" in out_old,
          out_old[:600])
    check("and it refused it over the real symbols, not something else",
          "malloc" in out_old and "sc_select_file" in out_old, out_old[:600])
else:
    print("  skip: no clang")

print("\n[3.] redirect_replayed declares the redirect name from a declaration too")

LL = """\
declare noalias i8* @malloc(i64 noundef) local_unnamed_addr #1
declare dso_local i32 @sc_select_file(%struct.sc_card* noundef, %struct.sc_path* noundef, %struct.sc_file** noundef) #2
declare i32 @printf(i8*, ...) #2
define dso_local i32 @own(i32 %n) #0 {
entry:
  ret i32 %n
}
define dso_local i32 @f(%struct.sc_card* %card) #0 {
entry:
  %p = call noalias i8* @malloc(i64 noundef 8)
  %r = call i32 @sc_select_file(%struct.sc_card* noundef %card, %struct.sc_path* noundef null, %struct.sc_file** noundef null)
  %o = call i32 @own(i32 %r)
  ret i32 %o
}
"""
out = stubs.redirect_replayed(LL, "f", ["malloc", "sc_select_file", "own"])
body = re.search(r"^define[^\n]*@f\(.*?^\}", out, re.M | re.S).group(0)
check("F's call to a callee the module only declares is redirected",
      "@%ssc_select_file(" % stubs.RR_DEFINED in body and "@sc_select_file(" not in body, body)
check("so is its call to the allocator", "@%smalloc(" % stubs.RR_DEFINED in body
      and "@malloc(" not in body, body)
check("and a callee the module defines is still redirected",
      "@%sown(" % stubs.RR_DEFINED in body and "@own(" not in body, body)
for nm, want in (("sc_select_file", "declare i32 @%ssc_select_file(%%struct.sc_card* noundef, "
                                   "%%struct.sc_path* noundef, %%struct.sc_file** noundef)"),
                 ("malloc", "declare noalias i8* @%smalloc(i64 noundef)"),
                 ("own", "declare i32 @%sown(i32)")):
    check("the declare of %s carries that name's own signature" % nm, (want % stubs.RR_DEFINED) in out,
          [l for l in out.splitlines() if nm in l and l.startswith("declare")])
check("one declare per redirected name",
      all(out.count("@%s%s(" % (stubs.RR_DEFINED, n)) == 2 for n in ("malloc", "sc_select_file", "own")),
      [l for l in out.splitlines() if stubs.RR_DEFINED in l])
check("the module still declares the real names it declared",
      "declare noalias i8* @malloc(i64 noundef)" in out and "@sc_select_file(%struct.sc_card*" in out)
check("a name declared and defined both gets one declare, with the definition's signature",
      stubs.redirect_replayed(LL + "declare i32 @own(i32)\n", "f", ["own"]).count(
          "declare i32 @%sown(" % stubs.RR_DEFINED) == 1)
check("a varargs declaration keeps its ellipsis",
      "declare i32 @%sprintf(i8*, ...)" % stubs.RR_DEFINED
      in stubs.redirect_replayed(LL, "f", ["printf"]))
check("declared_names sees declarations whether or not they are defined",
      {"malloc", "sc_select_file", "printf"} <= stubs.declared_names(LL)
      and "f" not in stubs.declared_names(LL), sorted(stubs.declared_names(LL)))

print("\n[3b.] redirect_replayed on hostile input")

for name, args in (("no names", (LL, "f", [])), ("no names, None", (LL, "f", None)),
                   ("an empty module", ("", "f", ["malloc"])),
                   ("a module with no F", ("declare i32 @malloc(i64)\n", "nosuch", ["malloc"])),
                   ("a name nothing mentions", (LL, "f", ["nosuch"])),
                   ("a declaration with no parameters", ("declare void @g()\ndefine i32 @f() {\n"
                                                         "entry:\n  call void @g()\n  ret i32 0\n}\n",
                                                         "f", ["g"]))):
    try:
        r = stubs.redirect_replayed(*args)
        ok, detail = isinstance(r, str), r[:200]
    except Exception as e:
        ok, detail = False, "%s: %s" % (type(e).__name__, e)
    check("redirect_replayed survives: " + name, ok, detail)
check("no names leaves the module byte for byte", stubs.redirect_replayed(LL, "f", []) == LL)
check("a name nothing mentions adds no declare",
      stubs.RR_DEFINED not in stubs.redirect_replayed(LL, "f", ["nosuch"]))
check("declared_names on nothing is empty",
      stubs.declared_names("") == set() and stubs.declared_names(None) == set())

print("\n[4.] replay_redirect rewrites F's calls to a leaf the module only declares")


class T:
    function = "f"
    harness_callbacks = ()
    directory = "/nonexistent"
    frontier = False
    report, ret, params, poc = {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow"}, "int", [], {}

    def path(self, n):
        return os.path.join(tempfile.gettempdir(), "vp_test_leaf_standin_external_name_" + n)


hdir = tempfile.mkdtemp(prefix="vp_leaf_standin_external_name_h")
hpath = os.path.join(hdir, "harness.c")
with open(hpath, "w") as fh:
    fh.write('static const char vp_rr_names[] = "sc_select_file,own";\n'
             'unsigned int %ssc_select_file() { return 0; }\n'
             'unsigned long long %smalloc() { return 0; }\n'
             'unsigned int %sown() { return 0; }\n'
             % (stubs.RR_DEFINED, stubs.RR_DEFINED, stubs.RR_DEFINED))
ll2, chosen = engine.replay_redirect(T(), LL, hpath, sites={})
check("a leaf the module only declares is chosen", "sc_select_file" in chosen and "malloc" in chosen, chosen)
check("so is a leaf the module defines", "own" in chosen, chosen)
body2 = re.search(r"^define[^\n]*@f\(.*?^\}", ll2, re.M | re.S).group(0)
check("and F's call sites are rewritten for all three",
      all("@%s%s(" % (stubs.RR_DEFINED, n) in body2 for n in ("sc_select_file", "malloc", "own"))
      and not re.search(r"@(?:sc_select_file|malloc|own)\(", body2), body2)
check("the redirect names are declared, so the module is well formed",
      all("declare" in l for l in ll2.splitlines() if stubs.RR_DEFINED in l and not l.startswith("  ")),
      [l for l in ll2.splitlines() if stubs.RR_DEFINED in l])
check("a harness that redirects nothing chooses nothing",
      engine.replay_redirect(T(), LL, None, sites={})[1] == [])
check("a name the module neither declares nor defines is not chosen",
      "nosuch" not in engine.replay_redirect(T(), LL, hpath, sites={})[1])

print("\n[4b.] the rewritten module assembles, links against the harness and verifies")

TOOLS = [shutil.which(t) for t in ("clang-14", "llvm-as-14", "llvm-link-14", "opt-14", "llvm-dis-14")]
if all(TOOLS):
    d = tempfile.mkdtemp(prefix="vp_leaf_standin_external_name_ir")
    # F calls the allocator and a project function the module only declares, the shape of all four
    with open(d + "/mod.c", "w") as fh:
        fh.write("#include <stdlib.h>\nint sc_select_file(void *a, int b);\n"
                 "int f(void *card) {\n    char *p = (char *)malloc(16);\n"
                 "    int r = sc_select_file(card, 3);\n    p[r] = 1;\n    return p[0];\n}\n")
    with open(d + "/harness.c", "w") as fh:
        fh.write('#include <string.h>\n#include <stdlib.h>\n'
                 'static const char vp_rr_names[] = "sc_select_file";\n'
                 'static unsigned char vp_ret_malloc[8];\n'
                 'unsigned long long %smalloc() { unsigned long long v = 0;'
                 ' memcpy(&v, vp_ret_malloc, sizeof v); return v; }\n'
                 'static unsigned char vp_ret_sc_select_file[8];\n'
                 'unsigned int %ssc_select_file() { unsigned int v = 0;'
                 ' memcpy(&v, vp_ret_sc_select_file, sizeof v); return v; }\n'
                 % (stubs.RR_DEFINED, stubs.RR_DEFINED))
    rcs = [subprocess.run(["clang-14", "-O0", "-w", "-S", "-emit-llvm", "%s/%s.c" % (d, f),
                           "-o", "%s/%s.ll" % (d, f)], capture_output=True, text=True)
           for f in ("mod", "harness")]
    check("the fixture compiles", all(r.returncode == 0 for r in rcs), [r.stderr[-200:] for r in rcs])
    with open(d + "/mod.ll") as fh:
        ir, chosen3 = engine.replay_redirect(T(), fh.read(), d + "/harness.c", sites={})
    check("both callees are chosen from the real IR", sorted(chosen3) == ["malloc", "sc_select_file"], chosen3)
    with open(d + "/mod2.ll", "w") as fh:
        fh.write(ir)
    steps = [(["llvm-as-14", d + "/mod2.ll", "-o", d + "/mod2.bc"], "the rewritten module assembles"),
             (["llvm-as-14", d + "/harness.ll", "-o", d + "/harness.bc"], "the harness assembles"),
             (["llvm-link-14", d + "/mod2.bc", d + "/harness.bc", "-o", d + "/linked.bc"],
              "the two link"),
             (["opt-14", "-verify", "-disable-output", d + "/linked.bc"], "and the result verifies")]
    for cmd, label in steps:
        r = subprocess.run(cmd, capture_output=True, text=True)
        check(label, r.returncode == 0, (r.stderr or r.stdout)[-400:])
    linked = subprocess.run(["llvm-dis-14", d + "/linked.bc", "-o", "-"], capture_output=True, text=True).stdout
    check("F's calls land on the harness's definitions",
          linked.count("@%smalloc" % stubs.RR_DEFINED) >= 2
          and ("define dso_local i32 @%ssc_select_file()" % stubs.RR_DEFINED) in linked
          and not re.search(r"call[^\n]*@malloc\(", linked),
          [l for l in linked.splitlines() if stubs.RR_DEFINED in l][:6])
    check("and the module still declares the real allocator, for every other caller",
          re.search(r"^declare[^\n]*@malloc\(", ir, re.M) is not None,
          [l for l in ir.splitlines() if "@malloc" in l][:4])
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skip: no clang-14 and LLVM 14 tools")

print("\n[5.] compiler_errors keeps the note that names the conflict")

CONFLICT = """h.c:207:20: error: conflicting types for 'malloc'
unsigned long long malloc() { unsigned vp_k = vp_rr_seq[2]; }
                   ^
/usr/include/stdlib.h:539:14: note: previous declaration is here
extern void *malloc (size_t __size) __THROW __attribute_malloc__;
              ^
1 error generated.
"""
got = engine.compiler_errors(CONFLICT)
check("the error leads", got.splitlines()[0].endswith("conflicting types for 'malloc'"), got)
check("the note survives, so the feedback names the header it conflicts with",
      "note: previous declaration is here" in got and "/usr/include/stdlib.h" in got, got)
check("the source line and the caret are still dropped",
      "unsigned long long malloc()" not in got and "^" not in got, got)
check("a note with no error above it is not promoted to one",
      engine.compiler_errors("a.c:1:1: warning: w\nb.h:2:2: note: n").startswith("a.c:1:1: warning"))
check("output with no error at all is still shown, so nothing is swallowed",
      engine.compiler_errors("ld returned 1\nsome note").startswith("ld returned 1"))
check("many errors are still capped with a count over the errors alone",
      "... and 28 more error(s)" in engine.compiler_errors(
          "\n".join("a.c:%d:1: error: e%d\nb.h:1:1: note: n%d" % (i, i, i) for i in range(40))))
check("the cap counts errors, not the notes kept with them",
      len([l for l in engine.compiler_errors(
          "\n".join("a.c:%d:1: error: e%d\nb.h:1:1: note: n%d" % (i, i, i) for i in range(40))
      ).splitlines() if ": error" in l]) == 12)
check("the linker's own line still leads over the summary",
      engine.compiler_errors("/usr/bin/ld: undefined reference to `sc_select_file'\n"
                             "clang: error: linker command failed with exit code 1"
                             ).splitlines()[0].startswith("/usr/bin/ld:"))
check("no output is no error", engine.compiler_errors(None) == "" and engine.compiler_errors("") == "")
check("at most %d notes per error, so one error cannot fill the message" % engine.NOTES_PER_ERROR,
      engine.compiler_errors("a.c:1:1: error: e\n" + "\n".join("b.h:%d:1: note: n%d" % (i, i)
                                                              for i in range(9))
                             ).count(": note:") == engine.NOTES_PER_ERROR)

print("\n[6.] a build failure in the relaxation is a tool fault, not a verdict on the domain")

cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                        "pointer_bytes": 8, "crash": {"line": 1},
                        "args": [{"index": 2, "kind": "int", "value": 26}],
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00" * 16}]}, "/nonexistent")
saved = (WD.run, WD.contributing, materialize.emit_harness, materialize.write_region_blobs,
         DG.plan_for, DG.signature_of, DG.probe)
BUILD_ERR = ("clang-14 -O0 -g\nh.c:207:20: error: conflicting types for 'malloc'\n"
             "/usr/include/stdlib.h:539:14: note: previous declaration is here")
try:
    materialize.emit_harness = lambda *a, **k: "void s(void) {}\n"
    materialize.write_region_blobs = lambda *a, **k: None
    DG.plan_for = lambda carve, ls, n, *a: {"poc": bytes([0x41, 0x05, 0x07])[:n]}
    DG.signature_of = lambda t: None
    WD.contributing = lambda *a, **k: [{"kind": "argument", "line": 9, "bytes": [("arg", 2, 0), ("arg", 2, 1)]},
                                       {"kind": "captured", "line": 7, "bytes": [(0, 4)]}]
    WD.run = lambda *a, **k: {"violating": 1, "paths": 2, "completed": True, "safe": True, "used": [0]}

    def boom(*a, **k):
        raise engine.BuildError(BUILD_ERR)

    DG.probe = boom
    w = WD.relax(T(), cv, "", tempfile.mkdtemp(prefix="vp_leaf_standin_external_name_w"), 5, 600)
    check("no domain", w["ok"] is False, w)
    check("the stop names a tool fault", "a tool fault" in str(w.get("stop")), w.get("stop"))
    check("and does not say the PoC's values do not fail M",
          "fail M natively" not in str(w.get("stop")), w.get("stop"))
    check("the harness is not blamed on the environment", w.get("environment") is False, w.get("environment"))
    check("the compiler's own text is kept for the fix",
          "conflicting types" in str(w.get("build_error")), w.get("build_error"))
    check("the concrete reproduction is recorded as not run",
          w["concrete"]["ok"] is False and "compile" in w["concrete"]["detail"], w.get("concrete"))
    check("and no relaxation step was run", not w["steps"], w.get("steps"))

    # the path that is not a build failure keeps the verdict it had: a run that does not fail M is
    # still the environment, which the relaxation tells the agent to repair
    def nofail(*a, **k):
        raise RuntimeError("replay died")

    DG.probe = nofail
    w2 = WD.relax(T(), cv, "", tempfile.mkdtemp(prefix="vp_leaf_standin_external_name_w2"), 5, 600)
    check("another failure is still the environment, not a tool fault",
          w2["ok"] is False and "fail M natively" in str(w2.get("stop"))
          and w2.get("environment") is True and "a tool fault" not in str(w2.get("stop")), w2.get("stop"))
    DG.probe = lambda *a, **k: {"poc": {"declared": False, "excluded": False, "faulted": True},
                                "poc_bytes": "41", "locs": {}}
    w3 = WD.relax(T(), cv, "", tempfile.mkdtemp(prefix="vp_leaf_standin_external_name_w3"), 5, 600)
    check("a concrete run that does not fail M is still the environment",
          w3["ok"] is False and "do not fail M natively" in str(w3.get("stop"))
          and w3.get("environment") is True, w3.get("stop"))
finally:
    (WD.run, WD.contributing, materialize.emit_harness, materialize.write_region_blobs,
     DG.plan_for, DG.signature_of, DG.probe) = saved
    shutil.rmtree(hdir, ignore_errors=True)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
