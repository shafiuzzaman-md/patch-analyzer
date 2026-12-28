#!/usr/bin/env python3
"""Where the carve holds the reported global as its target region, the module still takes that global from
the engine (synthesize.take_global), and the engine's object is the carved region, filled with its bytes: the plan
does not mark it sink_local (materialize.carved_global, stands_for_own).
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
import local_rewrite as R, materialize, synthesize, targetspec                       # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


MOD = """#define N_TAB 6
static int tab[N_TAB - 1];          /* the report's object */
static int last = 0;

static void note(int v)
{
    tab[last] = v;                  /* writes before tab where last is -1 */
}

int fill(const unsigned char *s, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; i++)
        note(s[i]);
    return tab[0] + (int) (sizeof tab / sizeof tab[0]);
}
"""


def region(rid, name, size, role="target", raw=None):
    raw = bytes(size) if raw is None else raw
    return {"id": rid, "role": role, "base_addr": str(4096 + 256 * rid), "size": size, "alloc_size": None,
            "alloc_kind": "unknown", "ownership": False, "shadow_span": size, "truncated": False,
            "global_name": name, "read_only": False, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": []}


def doc(target, tr, regions, kind="global", name="tab"):
    return {"format": "carve/v1", "target": target, "target_region": tr, "regions": regions, "args": [],
            "crash": {"kind": "global-buffer-overflow", "object_kind": kind, "object_name": name, "object_size": 20}}


tmp = tempfile.mkdtemp(prefix="vp_reported_global_module_")
TG = os.path.join(tmp, "targets")
os.makedirs(TG)
obj = {"kind": "global", "size": 20, "name": "tab", "line": None, "frame": None, "at": None}
rep = {"kind": "global-buffer-overflow", "access": "WRITE of size 4", "frame": [0, "note", "m.c", 7], "object": obj}
SPEC = {"name": "g1", "dir": "g1", "function": "fill", "ret": "int", "sink_arg": 0, "runtime": "object-gated",
        "params": [["const unsigned char *", "a_s"], ["unsigned int", "a_n"]],
        "report": rep, "environment": {"status": "UNKNOWN", "pending": True}}


def target(name, carve, mod=MOD):
    g = os.path.join(TG, name)
    os.makedirs(g)
    for f in ("vul.c", "patched.c", "noop.c"):
        with open(os.path.join(g, f), "w") as fh:
            fh.write(mod)
    with open(os.path.join(g, "carve.json"), "w") as fh:
        json.dump(carve, fh)
    return targetspec._from_dict(dict(SPEC, name=name, dir=name), TG), g


def load(g):
    return materialize.Carve.load(materialize.carve_dir(g))


print("\n[the carve that holds the reported global]")
RAW = bytes(range(1, 21))
held = doc("g1", 0, [region(0, "tab", 20, raw=RAW), region(1, "last", 4, role="path")])
t1, g1 = target("g1", held)
c1 = load(g1)
check("the target region is the reported global", materialize.carved_global(c1) and materialize.carved_global(c1, "tab"))
check("another name is not it", not materialize.carved_global(c1, "last"))
t3, g3 = target("g3", doc("g3", 1, [region(0, "tab", 20, role="path"), region(1, "buf", 64)]))
check("a target region that is another object is not it", not materialize.carved_global(load(g3)))
t4, g4 = target("g4", doc("g4", 0, [region(0, "tab", 20)], kind="heap"))
check("a report that names no global is not it", not materialize.carved_global(load(g4)))
t5, g5 = target("g5", doc("g5", None, []))
check("a carve with no target region is not it", not materialize.carved_global(load(g5)))

print("\n[what the engine's object stands for]")
LL_L = "declare i8* @vp_sink_local()\n"
LL_G = "declare i8* @vp_sink_global()\n"
call_g = {"kind": "call", "callee": "vp_sink_global"}
check("a local the module takes is the module's own, whatever the carve holds",
      materialize.stands_for_own(LL_L, {"kind": "local"}, c1)
      and materialize.stands_for_own(LL_L, {"kind": "call", "callee": "vp_sink_local"}, c1))
check("a global no carved region holds is the module's own",
      materialize.stands_for_own(LL_G, call_g, load(g5)) and materialize.stands_for_own(LL_G, {"kind": "global"}, load(g5)))
check("a global the carve holds as its target region is that region, not the module's own",
      not materialize.stands_for_own(LL_G, call_g, c1) and not materialize.stands_for_own(LL_G, {"kind": "global"}, c1))
check("a module that takes nothing from the engine has none",
      not materialize.stands_for_own("", call_g, load(g5)) and not materialize.stands_for_own(LL_G, {"kind": "param"}, c1))

print("\n[synthesis]")
os.environ.pop("VP_LOCAL_OBJECT", None)
why = synthesize.take_global(t1)
check("take_global rewrites the module where the carve holds the global, and sets VP_LOCAL_OBJECT",
      why is None and os.environ.get("VP_LOCAL_OBJECT") == "1" and R.taken_global(g1) == "tab"
      and "(*(ext_static_tab *)vp_sink_global())[last] = v;" in open(os.path.join(g1, "vul.c")).read(), why)
check("the candidates are left for run.py", open(os.path.join(g1, "patched.c")).read() == MOD)
check("materialize reads the module as taking the engine's object", materialize._takes_local(t1))
os.environ.pop("VP_LOCAL_OBJECT", None)
check("a second run reads it back", synthesize.take_global(t1) is None and os.environ.get("VP_LOCAL_OBJECT") == "1")
os.environ.pop("VP_LOCAL_OBJECT", None)
check("a target region that is another object: take_global stands aside",
      synthesize.take_global(t3) is None and "VP_LOCAL_OBJECT" not in os.environ
      and open(os.path.join(g3, "vul.c")).read() == MOD)
check("no carved region holds it: taken as before",
      synthesize.take_global(t5) is None and os.environ.get("VP_LOCAL_OBJECT") == "1" and R.taken_global(g5) == "tab")
os.environ.pop("VP_LOCAL_OBJECT", None)
t6, g6 = target("g6", dict(held, target="g6"), MOD.replace("static int tab[N_TAB - 1];", "static int tab[N_TAB - 1] = {1};"))
why = synthesize.take_global(t6)
check("a refusal says the carve holds it and why it stays the module's own, and nothing is set",
      why and "carved, but the function names the module's own array" in why and "no initializer" in why
      and "VP_LOCAL_OBJECT" not in os.environ, why)

print("\n[the function reads the carved bytes and its callee writes the engine's object]")
w = tempfile.mkdtemp(prefix="vp_reported_global_module_c_")
shutil.copy(os.path.join(g1, "vul.c"), os.path.join(w, "m.c"))
with open(os.path.join(w, "main.c"), "w") as fh:
    fh.write("""#include <stdio.h>
#include <string.h>
int fill(const unsigned char *s, unsigned n);
static int obj[5];
void *vp_sink_global(void) { return obj; }
int main(void) { static const int carved[5] = {40, 2, 3, 4, 5}; unsigned char s[1] = {7};
  memcpy(obj, carved, sizeof obj);                 /* the harness fills the engine's object with the carve */
  printf("%d\\n", fill(s, 0)); printf("%d %d\\n", fill(s, 1), obj[0]); return 0; }
""")
b = subprocess.run(["clang-14", "-O0", "-w", "-o", os.path.join(w, "run"), os.path.join(w, "m.c"),
                    os.path.join(w, "main.c")], capture_output=True, text=True)
out = subprocess.run([os.path.join(w, "run")], capture_output=True, text=True).stdout if b.returncode == 0 else ""
check("the carved bytes are what the function reads, and a write lands in the same object",
      out.split() == ["45", "12", "7"], b.stderr[-400:] + out)

shutil.rmtree(w, ignore_errors=True); shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
