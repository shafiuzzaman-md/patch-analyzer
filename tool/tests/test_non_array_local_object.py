#!/usr/bin/env python3
"""A reported local that is no array, `T NAME;`, is the engine's object whole.

A report names `struct sc_path path` (64 bytes). With the field path.value (16 bytes) as the engine's object,
the write past the field changes path.len, and M fails a line before the next write, at the report's line,
leaves the struct. local_rewrite.rewrite takes the struct as it takes an array, with the dimensions left out.

A toy target: struct P { v[8]; len; } p. The PoC a = 0 writes p.v[8] (line 8, inside p, the low byte of p.len)
and then p.v[p.len - 1] one byte left of p (line 9, the report's line). The sanitizer part needs clang-14 and the
KLEE headers. Ends with ALL TESTS PASSED.
"""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_non_array_local_object_")
TD = os.path.join(TMP, "targets")
os.makedirs(TD)
fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:900]))
    if not ok:
        fails.append(name)


SHIM = """#ifndef TOY_SHIM_H
#define TOY_SHIM_H
#include <stddef.h>
#include <string.h>
struct P { unsigned char v[8]; unsigned long len; };
#endif
"""
PROG = """#include "shim.h"

int put(unsigned a)
{
\tstruct P p;
\tmemset(&p, 0, sizeof(p));
\tp.len = 10;
\tp.v[p.len - 2] = (unsigned char)a;
\tp.v[p.len - 1] = 1;
\treturn (int)p.len;
}
"""
FIXED = PROG.replace("\tp.len = 10;\n", "\tp.len = 10; if (p.len > sizeof p.v) return -1;\n")
TAKEN = "\tvoid *vp_sink_local(void); struct P (*const ext_local_p) = (struct P (*))vp_sink_local();"
FIELD = """#include "shim.h"

int put(unsigned i)
{
\tvoid *vp_sink_local(void); struct P ext_local_p_s, *const ext_local_p = &ext_local_p_s; unsigned char *const ext_local_v = (unsigned char *)vp_sink_local();
\t(*ext_local_p).len = 0; memset(ext_local_v, 0, sizeof ext_local_p_s.v);
\text_local_v[i] = 1;
\treturn (int)(*ext_local_p).len;
}
"""
HARNESS = """#include "vp_harness.h"
#include "shim.h"
int put(unsigned a);
#ifndef VP_N
#define VP_N 1
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN
static unsigned char *in;
void vp_harness_setup(void)
{
    /* the engine's object (vp_sink_object), a local of F that F fills */
    (void)vp_sink_object();
    in = (unsigned char *)vp_input();
}
int vp_harness_call(void) { return put(in[0]); }
"""
STACK = {"kind": "stack", "size": 16, "name": "p", "line": 5, "frame": "put", "at": None}
os.makedirs(os.path.join(TD, "whole"))
for f, text in (("shim.h", SHIM), ("vul.c", PROG), ("patched.c", FIXED), ("noop.c", PROG), ("harness_reference.c", HARNESS)):
    open(os.path.join(TD, "whole", f), "w").write(text)
json.dump({"name": "whole", "function": "put", "ret": "int", "params": [["unsigned", "a_a"]], "sink_arg": 0,
           "dir": "whole", "headers": ["shim.h"], "vulnerable": "vul.c", "runtime": "object-gated",
           "replay_call": "{ vp_obs = 0; }", "truth_call": "{ vp_obs = 0; }", "expect": {}, "poc": {"1": "00"},
           "report": {"kind": "stack-buffer-overflow", "access": "WRITE of size 1", "file": "vul.c", "lines": [3, 11],
                      "frame": [0, "put", "vul.c", 9], "object": STACK},
           "environment": {"sink": {"size": 16}, "checker": {"status": "READY", "base": {"kind": "local", "name": "p"}}}},
          open(os.path.join(TD, "whole.json"), "w"), indent=1)
os.environ.update(VP_TARGETS=TD, VP_SINK_OBJECT="1", VP_RZ="8", VP_HARNESS="reference")
os.environ.pop("VP_BOUND_T", None)
os.environ.pop("VP_LOCAL_OBJECT", None)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import vp_layout as L                                                      # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import targetspec, contract, synthesize, from_task, blind, local_rewrite as R   # noqa: E402

print("\n[1.] the rewrite")
new, rec = R.rewrite(PROG, "put", "p")
lines = new.split("\n")
check("a struct declared alone takes the engine's object, in the array's form with no dimensions",
      lines[4] == TAKEN and rec == {"line": 5, "declaration": "struct P p;", "uses": 5}, (lines[4], rec))
check("each use reads it there", lines[5] == "\tmemset(&(*ext_local_p), 0, sizeof((*ext_local_p)));"
      and lines[7] == "\t(*ext_local_p).v[(*ext_local_p).len - 2] = (unsigned char)a;"
      and lines[9] == "\treturn (int)(*ext_local_p).len;", "\n".join(lines[5:10]))
check("no line moves", new.count("\n") == PROG.count("\n"))
check("rewritten before, it is read back", R.rewrite(new, "put", "p") == (new, {"line": 5, "declaration": "struct P p;",
                                                                             "uses": 0}), R.rewrite(new, "put", "p")[1])
check("undo declares it as the program does", R.undo(new) == (PROG, ["p"]), repr(R.undo(new)))
check("the blind view reads the program's text", blind._unrewrite(new) == PROG, blind._unrewrite(new))
byval = "struct P get(unsigned a)\n{\n\tstruct P p;\n\tp.len = a;\n\treturn p;\n}\n"
got = R.rewrite(byval, "get", "p")
check("`return NAME;` is a use, not a declaration", got[1] and got[1]["line"] == 3
      and "\treturn (*ext_local_p);" in got[0], got)
scal = "int one(unsigned char *s)\n{\n\tunsigned long n;\n\tmemcpy(&n, s, 16);\n\treturn (int)n;\n}\n"
got = R.rewrite(scal, "one", "n")
check("a scalar declared alone is taken alike", got[1] and "unsigned long (*const ext_local_n) = (unsigned long (*))"
      "vp_sink_local();" in got[0] and "memcpy(&(*ext_local_n), s, 16);" in got[0], got)
arr = PROG.replace("struct P p;", "unsigned char p[16];").replace("&p", "p").replace("p.len = 10;", "p[9] = 10;") \
          .replace("p.v[p.len - 2]", "p[a]").replace("p.v[p.len - 1]", "p[a + 8]").replace("(int)p.len", "p[0]")
got = R.rewrite(arr, "put", "p")
check("an array is taken as before", got[1] and got[0].split("\n")[4] ==
      "\tvoid *vp_sink_local(void); unsigned char (*const ext_local_p)[16] = (unsigned char (*)[16])vp_sink_local();", got)
for what, text, said in (("an initializer", PROG.replace("struct P p;", "struct P p = {0};"), "`T p[N];` or `T p;`"),
                         ("a struct among other declarators", PROG.replace("struct P p;", "struct P p, q;"),
                          "among other declarators")):
    try:
        R.rewrite(text, "put", "p")
        check(f"{what} is refused", False, "taken")
    except R.Refused as e:
        check(f"{what} is refused", said in str(e), str(e))
check("two structs of one type are not resized", R.resized(new, new) is None)

print("\n[2.] the target")
t = targetspec.TARGETS["whole"]
why = synthesize.take_local(t)
vul = open(os.path.join(TD, "whole", "vul.c")).read()
check("take_local makes the struct the engine's object in the vulnerable module", why is None and vul == new
      and os.environ.get("VP_LOCAL_OBJECT") == "1" and R.taken(t.directory, "put") == "p", why)
check("and no candidate is touched", open(os.path.join(TD, "whole", "patched.c")).read() == FIXED)
got = R.rewrite_versions(t.directory, "put", "p", only=["patched.c"])
check("a candidate is rewritten alike before it is judged", (got.get("patched.c") or {}).get("line") == 5
      and TAKEN in open(os.path.join(TD, "whole", "patched.c")).read(), got)

print("\n[3.] the field form is no longer read")
check("undo leaves a field of a local as it stands", R.undo(FIELD) == (FIELD, []), R.undo(FIELD)[1])
check("its readers are removed", not hasattr(R, "_UNDO_FIELD") and not hasattr(synthesize, "field_object")
      and not hasattr(from_task, "local_field_size") and not hasattr(contract, "_restored_local"))
env = {"status": "READY", "sink": {"size": 16}}
t.environment = env
check("a derived environment keeps the report's size", synthesize.derive_environment(t) is env)

print("\n[4.] under the sanitizer")
if not shutil.which("clang-14") or not os.path.exists(os.path.join(L.klee_include(), "klee", "klee.h")):
    print("SKIPPED: no clang-14 or no KLEE headers (run it in the image)")
else:
    sc = contract.sanitizer_check(t, os.path.join(TD, "whole", "harness_reference.c"), 1, os.path.join(TMP, "san"))
    got = sc.get("got") or {}
    check("the PoC faults at the report's line, left of the struct, after the write inside it changed p.len",
          (got.get("function"), got.get("line")) == ("put", 9) and "restored" not in sc,
          (got, sc.get("report", "")[-700:]))
    check("so the report is reproduced, and M fails on the same build", sc.get("reproduced") and sc.get("assertion_failed")
          and sc.get("line_matches"), {k: sc.get(k) for k in ("reproduced", "assertion_failed", "line_matches")})

shutil.rmtree(TMP, ignore_errors=True)
print()
if fails:
    print("FAILURES: " + "; ".join(fails)); sys.exit(1)
print("ALL TESTS PASSED")
