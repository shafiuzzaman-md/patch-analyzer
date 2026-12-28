#!/usr/bin/env python3
"""An array the module declares at file scope, which the function under test names directly, is made the
engine's object. local_rewrite.rewrite_global rewrites its
declaration and every use in the module on their own lines, and the recognisers of the local form read the global
form too: undo, resized, blind, oracle.sink, materialize, own_harness, harness_check, the prompt, run.py.
Needs clang-14. Ends with ALL TESTS PASSED."""
import json, os, shutil, subprocess, sys, tempfile
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import vp_layout as L                                                               # noqa: E402
import local_rewrite as R, oracle, blind, harness_check, materialize, engine         # noqa: E402
import synthesize, targetspec, own_harness                                           # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


MOD = """#include <string.h>
#define N_TAB 6
struct holder { int tab_len; int *tab; };
static int tab[N_TAB - 1];          /* the report's object */

static void reset(void)
{
    unsigned i;
    for (i = 0; i < sizeof (tab) / sizeof (tab[0]); i++)
        tab[i] = 0;
}

int fill(const unsigned char *s, unsigned n, struct holder *h)
{
    unsigned i;
    reset();
    for (i = 0; i < n; i++)
        tab[i] = s[i];              /* writes past tab where n > 5 */
    h->tab = tab;
    h->tab_len = (int) (sizeof tab / sizeof tab[0]);
    return h->tab_len + (int) strlen("tab");
}
"""
print("\n[the rewrite]")
new, rec = R.rewrite_global(MOD, "tab")
check("the declaration is taken on its own line, static kept as ext_static_tab",
      "void *vp_sink_global(void); typedef int ext_static_tab[N_TAB - 1];" in new, new[:400])
check("every use in both functions is rewritten, a field, a string and a comment are not",
      rec and rec["uses"] == 5 and "h->tab = (*(ext_static_tab *)vp_sink_global());" in new
      and 'strlen("tab")' in new and "struct holder { int tab_len; int *tab; };" in new
      and "/* the report's object */" in new, rec)
check("no line moves", new.count("\n") == MOD.count("\n"))
check("the record names the declaration", rec and rec["declaration"] == "static int tab[N_TAB - 1];"
      and rec["line"] == 4, rec)
again, rec2 = R.rewrite_global(new, "tab")
check("a module rewritten before stands as it is, read back", again == new and rec2
      and rec2["declaration"] == rec["declaration"], rec2)
back, names = R.undo(new)
check("undo gives the program's text back", back == MOD and names == ["tab"], names)
check("blind reverses it, so the no-op still compares equal", blind._unrewrite(new) == MOD)
check("a module without the array is left as is", R.rewrite_global("int f(void) { return 0; }\n", "tab")[1] is None)
pub, prec = R.rewrite_global(MOD.replace("static int tab[", "int tab["), "tab")
check("a global with external linkage takes ext_global_NAME", prec and "typedef int ext_global_tab[" in pub
      and "(*(ext_global_tab *)vp_sink_global())" in pub and R.undo(pub)[0] == MOD.replace("static int tab[", "int tab["))

print("\n[the rewrite compiles, and sizeof keeps its value]")
w = tempfile.mkdtemp(prefix="vp_file_scope_array_object_")
with open(os.path.join(w, "m.c"), "w") as fh:
    fh.write(new)
with open(os.path.join(w, "main.c"), "w") as fh:
    fh.write("""#include <stdio.h>
struct holder { int tab_len; int *tab; };
int fill(const unsigned char *s, unsigned n, struct holder *h);
static int obj[5];
void *vp_sink_global(void) { return obj; }
int main(void) { struct holder h; unsigned char s[3] = {7, 8, 9};
  int r = fill(s, 3, &h); printf("%d %d %d %d\\n", r, h.tab_len, h.tab == obj, obj[2]); return 0; }
""")
b = subprocess.run(["clang-14", "-O0", "-w", "-o", os.path.join(w, "run"), os.path.join(w, "m.c"),
                    os.path.join(w, "main.c")], capture_output=True, text=True)
out = subprocess.run([os.path.join(w, "run")], capture_output=True, text=True).stdout if b.returncode == 0 else ""
check("the rewritten module builds and reads and writes the engine's object, 5 elements by sizeof",
      out.split() == ["8", "5", "1", "9"], b.stderr[-400:] + out)
ll = subprocess.run(["clang-14", "-O0", "-S", "-emit-llvm", "-o", "-", os.path.join(w, "m.c")],
                    capture_output=True, text=True).stdout
check("own_harness.local_bytes reads the global's size from the IR", own_harness.local_bytes(ll) == 20,
      own_harness.local_bytes(ll))

print("\n[what is refused]")
def refused(text, frag, name="tab"):
    try:
        R.rewrite_global(text, name)
    except R.Refused as e:
        return frag in str(e), str(e)
    return False, "not refused"
for label, text, frag in [
        ("an initializer", MOD.replace("static int tab[N_TAB - 1];", "static int tab[N_TAB - 1] = {0};"),
         "declared alone with no initializer"),
        ("a scalar", MOD.replace("static int tab[N_TAB - 1];", "static int tab;"), "declared alone with no initializer"),
        ("an extern declaration", MOD.replace("static int tab[N_TAB - 1];", "extern int tab[N_TAB - 1];"),
         "not defined here"),
        ("a macro naming it", MOD.replace("#define N_TAB 6", "#define N_TAB 6\n#define FIRST tab[0]"),
         "preprocessor line names tab"),
        ("a second declaration", MOD.replace("static int tab[N_TAB - 1];", "static int tab[N_TAB - 1];\nstatic int tab[N_TAB - 1];"),
         "both declare tab"),
        ("a local that shadows it", MOD.replace("    unsigned i;\n    reset();", "    unsigned i; int tab[2];\n    reset();"),
         "declared or shadowed here"),
        ("a use before its declaration", MOD.replace("struct holder { int tab_len; int *tab; };",
                                                       "struct holder { int tab_len; int *tab; };\nstatic int first(void) { return tab[0]; }"),
         "used before its declaration"),
        ("a use at file scope", MOD.replace("static void reset(void)", "static int *alias = tab;\nstatic void reset(void)"),
         "outside a function's body")]:
    ok, why = refused(text, frag)
    check(f"{label} is refused", ok, why)

print("\n[the versions, the headers and the extent]")
tmp = tempfile.mkdtemp(prefix="vp_file_scope_array_object_t_")
def tdir(name, files):
    d = os.path.join(tmp, name)
    os.makedirs(d)
    for f, text in files.items():
        with open(os.path.join(d, f), "w") as fh:
            fh.write(text)
    return d
grown = MOD.replace("static int tab[N_TAB - 1];", "static int tab[N_TAB + 4];")
d = tdir("a", {"vul.c": MOD, "patched.c": grown, "noop.c": MOD, "harness_x.c": "int tab;\n"})
got = R.rewrite_global_versions(d, "tab")
check("every version is rewritten alike, never a harness", sorted(got) == ["noop.c", "patched.c", "vul.c"]
      and open(os.path.join(d, "harness_x.c")).read() == "int tab;\n", sorted(got))
check("taken_global reads the name back", R.taken_global(d) == "tab")
check("a version with other dimensions keeps them, and resized names it",
      R.resized(open(os.path.join(d, "vul.c")).read(), open(os.path.join(d, "patched.c")).read())
      == ("tab", "[N_TAB - 1]", "[N_TAB + 4]"))
d = tdir("b", {"vul.c": MOD, "patched.c": MOD.replace("static int tab[", "static long tab[")})
try:
    R.rewrite_global_versions(d, "tab"); ok = False; why = "not refused"
except R.Refused as e:
    ok, why = "patched.c declares" in str(e), str(e)
check("a version with another element type is refused, and nothing is written",
      ok and open(os.path.join(d, "vul.c")).read() == MOD, why)
d = tdir("c", {"vul.c": MOD, "closure.h": "#define tab (*vp_tab())\n"})
try:
    R.rewrite_global_versions(d, "tab"); ok = False; why = "not refused"
except R.Refused as e:
    ok, why = "closure.h names tab" in str(e), str(e)
check("a header beside the module that names it is refused", ok, why)
d = tdir("d", {"vul.c": "int f(void) { return 0; }\n"})
try:
    R.rewrite_global_versions(d, "tab"); ok = False; why = "not refused"
except R.Refused as e:
    ok, why = "declares no array tab at file scope" in str(e), str(e)
check("a vulnerable module that does not declare it is refused", ok, why)

print("\n[the recognisers]")
obj = {"kind": "global", "size": 20, "name": "tab", "line": None, "frame": None, "at": None}
rep = {"kind": "global-buffer-overflow", "access": "WRITE of size 4", "frame": [0, "fill", "m.c", 18], "object": obj}
sl = {"sink": {"origin": {"kind": "call", "callee": "vp_sink_global"}},
      "access": {"line": 18, "kind": "store", "write": True}}
sk = oracle.sink(rep, sl)
check("oracle.sink names the global where the access goes through vp_sink_global()",
      sk.get("status") == oracle.READY and sk.get("origin") == {"kind": "global", "name": "tab"}, sk)
other = dict(rep, object=dict(obj, kind="heap", name=None))
check("and only for a report that names a global", oracle.sink(other, sl).get("origin", {}).get("kind") == "call",
      oracle.sink(other, sl))
check("harness_check counts vp_sink_global as the runtime's", "vp_sink_global" in harness_check.RUNTIME)
check("vp_sink_global is an engine symbol", "vp_sink_global" in engine.engine_symbols())

print("\n[synthesis]")
TG = os.path.join(tmp, "targets")
os.makedirs(TG)
SPEC = {"name": "g1", "dir": "g1", "function": "fill", "ret": "int", "sink_arg": 0, "runtime": "object-gated",
        "params": [["const unsigned char *", "a_s"], ["unsigned int", "a_n"], ["struct holder *", "a_h"]],
        "report": rep, "environment": {"status": "UNKNOWN", "pending": True}}
g = os.path.join(TG, "g1")
os.makedirs(g)
for f, text in (("vul.c", MOD), ("patched.c", MOD), ("noop.c", MOD)):
    with open(os.path.join(g, f), "w") as fh:
        fh.write(text)
with open(os.path.join(TG, "g1.json"), "w") as fh:
    json.dump(SPEC, fh)
with open(os.path.join(g, "carve.json"), "w") as fh:
    json.dump({"format": "carve/v1", "target": "g1", "target_region": None, "regions": {},
               "crash": {"kind": "global-buffer-overflow", "object_kind": "global", "object_name": "tab",
                         "object_size": 20}}, fh)
targetspec.TARGETS.update(targetspec._from_dir(TG) if hasattr(targetspec, "_from_dir") else {})
tgt = targetspec._from_dict(dict(SPEC), TG) if hasattr(targetspec, "_from_dict") else None
check("the test target loads", tgt is not None and tgt.directory == g, getattr(tgt, "directory", None))
os.environ.pop("VP_LOCAL_OBJECT", None)
check("no carve: take_global does not apply", synthesize.take_global(
    targetspec._from_dict(dict(SPEC, name="g0", dir="g0"), TG)) is None and "VP_LOCAL_OBJECT" not in os.environ)
why = synthesize.take_global(tgt)
check("where no carved region holds it, take_global rewrites the module and sets VP_LOCAL_OBJECT",
      why is None and os.environ.get("VP_LOCAL_OBJECT") == "1" and R.taken_global(g) == "tab"
      and open(os.path.join(g, "patched.c")).read() == MOD, why)
check("materialize reads the module as taking the engine's object", materialize._takes_local(tgt))
os.environ.pop("VP_LOCAL_OBJECT", None)
check("a second run reads it back", synthesize.take_global(tgt) is None and os.environ.get("VP_LOCAL_OBJECT") == "1")
os.environ["VP_SINK_OBJECT"] = "1"
rule = synthesize.object_rule(tgt)
check("the prompt says the module takes the global from the engine and compares its bytes",
      "AN ARRAY THE MODULE DECLARES AT FILE SCOPE" in rule and "vp_sink_global()" in rule
      and "compared after the call" in rule, rule[-700:])
os.environ.pop("VP_SINK_OBJECT", None)
os.environ.pop("VP_LOCAL_OBJECT", None)
h = os.path.join(TG, "g2")
shutil.copytree(g, h)
with open(os.path.join(h, "vul.c"), "w") as fh:
    fh.write(MOD.replace("static int tab[N_TAB - 1];", "static int tab[N_TAB - 1] = {1};"))
t2 = targetspec._from_dict(dict(SPEC, name="g2", dir="g2"), TG)
why = synthesize.take_global(t2)
check("a refusal says why, and nothing is set", why and "cannot take it" in why
      and "no initializer" in why and "VP_LOCAL_OBJECT" not in os.environ, why)
check("the CARVE_NO_TARGET clause carries the same reason", "no initializer" in materialize._global_refusal(t2, "tab"),
      materialize._global_refusal(t2, "tab"))

print("\n[the runtime]")
rt = os.path.join(SRC, "runtime")
w2 = tempfile.mkdtemp(prefix="vp_file_scope_array_object_rt_")
shutil.copy(os.path.join(rt, "vp_undolog.h"), w2)
cmds = [["clang-14", "-O0", "-g", "-DVP_SINK_OBJECT=1", "-I", w2, "-c", os.path.join(rt, "vp_probes.c"), "-o", w2 + "/p.o"],
        ["clang-14", "-O0", "-g", "-DVP_LOG_CAP=512", "-I", w2, "-c", os.path.join(rt, "vp_undolog.c"), "-o", w2 + "/u.o"],
        ["clang-14", "-O0", "-g", "-I", w2, "-c", os.path.join(rt, "test", "test_sink.c"), "-o", w2 + "/t.o"],
        ["clang-14", w2 + "/p.o", w2 + "/u.o", w2 + "/t.o", "-o", w2 + "/run_sink"]]
err = ""
for c in cmds:
    r = subprocess.run(c, capture_output=True, text=True)
    if r.returncode:
        err = r.stderr[-500:]
        break
out = "" if err else subprocess.run([w2 + "/run_sink"], capture_output=True, text=True).stdout
check("vp_sink_global() returns the engine's object and leaves its bytes observed",
      "the global is the engine's object" in out and "and its bytes stay observed" in out
      and "ALL TESTS PASSED" in out, err or out[-600:])

shutil.rmtree(w, ignore_errors=True); shutil.rmtree(w2, ignore_errors=True); shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
