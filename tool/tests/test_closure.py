#!/usr/bin/env python3
"""test_closure.py -- the closure is the agent's second deliverable, and the first loop drives it.

A module whose configuration header the tree lacks does not compile as it stands.
The loop's first feedback is the compiler's error; a closure that defines what the
header would have makes the module compile, the harness then admits, and the
contract records what the closure supplied.
"""
import json, os, subprocess, sys, tempfile, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

import synthesize                                                                  # noqa: E402
print("[the reply, read as files]")
reply = "text\n```c\n/* closure.h */\n#define REC_MAX 8\ntypedef struct rec rec_t;\nstatic int helper(int x) { return x; }\n```\nmore\n```c\n/* harness.c */\n#include \"vp_harness.h\"\nvoid vp_harness_setup(void) {}\nint vp_harness_call(void) { return 0; }\n```"
files = synthesize.extract_files(reply)
check("two named blocks are two files", sorted(files) == ["closure.h", "harness.c"] and "REC_MAX" in files["closure.h"])
check("what the closure supplies is read off it", synthesize.closure_facts(files["closure.h"]) == {"bytes": len(files["closure.h"]), "macros": ["REC_MAX"], "types": ["rec_t"], "functions": ["helper"]},
      str(synthesize.closure_facts(files["closure.h"])))
check("one unnamed block defining the setup is the harness", sorted(synthesize.extract_files("```c\nvoid vp_harness_setup(void) {}\n```")) == ["harness.c"])

FILES = {
    "include/rec.h": "#include <stddef.h>\n#include \"config.h\"\nint rec_first(const unsigned char *data, size_t len);\n",
    "src/parse.c": """#include "rec.h"

int rec_first(const unsigned char *data, size_t len)
{
    unsigned char buf[REC_MAX];
    size_t n = data[0];
    for (size_t i = 0; i < n; i++)
        buf[i % REC_MAX] = data[1 + i];
    return buf[0] + (int)len;
}
""",
}
PATCH = """--- a/src/parse.c
+++ b/src/parse.c
@@ -4,6 +4,8 @@ int rec_first(const unsigned char *data, size_t len)
 {
     unsigned char buf[REC_MAX];
     size_t n = data[0];
+    if (n + 1 > len)
+        return -2;
     for (size_t i = 0; i < n; i++)
         buf[i % REC_MAX] = data[1 + i];
     return buf[0] + (int)len;
"""
REPORT = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000012 at pc 0x0000004c1234
READ of size 1 at 0x602000000012 thread T0
    #0 0x4c1233 in rec_first /src/parse.c:8:28
"""
HARNESS = """#include "vp_harness.h"
#include "shim.h"
#include "rec.h"
#ifndef VP_N
#define VP_N 2
#endif
static unsigned char *h_p;
void vp_harness_setup(void)
{
    h_p = vp_sink_object();
    vp_bound_set(h_p, h_p + VP_N);
}
int vp_harness_call(void) { return rec_first(h_p, VP_N); }
"""
tmp = tempfile.mkdtemp(prefix="vp_closure_")
try:
    for rel, text in FILES.items():
        os.makedirs(os.path.dirname(os.path.join(tmp, "tree", rel)), exist_ok=True)
        open(os.path.join(tmp, "tree", rel), "w").write(text)
    open(os.path.join(tmp, "patch.diff"), "w").write(PATCH)
    open(os.path.join(tmp, "crash.txt"), "w").write(REPORT)
    targets = os.path.join(tmp, "targets"); os.makedirs(targets)
    print("[a module that does not compile without its configuration header]")
    r = subprocess.run([sys.executable, L.script("from_task.py"), "--name", "recmax", "--source", os.path.join(tmp, "tree"),
                        "--patch", os.path.join(tmp, "patch.diff"), "--report", os.path.join(tmp, "crash.txt"),
                        "--targets", targets, "--function", "rec_first"], capture_output=True, text=True)
    spec = json.load(open(os.path.join(targets, "recmax.json"))) if r.returncode == 0 else {}
    check("the target is handed to the loop, its need named", r.returncode == 0 and spec.get("closure", {}).get("missing") == ["REC_MAX"]
          and spec.get("stub_headers") == ["config.h"], r.stdout[-500:] + r.stderr[-300:] + str(spec.get("closure")))
    os.environ.update(VP_TARGETS=targets, VP_TARGET="recmax", VP_SINK_OBJECT="1", VP_WORK_ROOT=os.path.join(tmp, "work"))
    import importlib, targetspec
    targetspec.TARGETS = targetspec.load_targets(targets)
    import contract as contract_mod
    target = targetspec.TARGETS["recmax"]
    hpath = os.path.join(tmp, "harness.c"); open(hpath, "w").write(HARNESS)
    print("[the loop: the compiler's error first, then a closure that closes the module]")
    prop = synthesize.ScriptedProposer([(hpath, None), (hpath, "/* closure.h */\n#define REC_MAX 8\n")], target=target)
    c, hist = synthesize.synthesize(target, 2, prop, 3, os.path.join(tmp, "work", "synth"), verbose=False)
    check("round one fails to build and says what is undeclared", hist and hist[0]["signal"] == "BUILD_FAILED" and "REC_MAX" in hist[0]["detail"], str(hist[:1])[:300])
    check("round two, with the closure, is admitted", c is not None and c.get("admitted"), str(hist)[:400])
    check("the contract records what the closure supplied", c is not None and (c.get("closure") or {}).get("macros") == ["REC_MAX"], str((c or {}).get("closure")))
    check("and the crashing input was found through the harness", c is not None and (c.get("poc") or {}).get("searched", {}).get("found"), str((c or {}).get("poc")))
    print("[what the agent is told]")
    text = synthesize.prompt_for(target, 2, synthesize.report_for(target))
    check("the prompt names the module's need and the closure's place", "REC_MAX" in text and "THE CLOSURE" in text and "closure.h" in text and "mcp__src__read" in text)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("[a build failure shows the error, not the include chain]")
import engine as _eng
_noise = "\n".join(f"In file included from h{i}.h:{i}:" for i in range(80)) + (
    "\n/x/proto.h:78:13: error: typedef redefinition with different types\n"
    "typedef int ssize_t;\n            ^\n"
    "/x/y.c:12:3: error: unknown type name 'u_char'\n")
_out = _eng.compiler_errors(_noise)
check("the errors lead, where the include chain would have filled the whole message",
      _out.startswith("/x/proto.h:78:13: error:") and "In file included from" not in _out, _out[:90])
check("and every error is kept, not just the first",
      "unknown type name" in _out)
check("output with no error at all is still shown, so nothing is swallowed",
      _eng.compiler_errors("ld returned 1\nsome note") .startswith("ld returned 1"))
check("and many errors are capped with a count, so one round's message stays readable",
      "more error(s)" in _eng.compiler_errors("\n".join(f"a.c:{i}:1: error: e{i}" for i in range(40))))

print("[the derivation waits for the closure, then runs]")
_pend = targetspec._from_dict({"name": "pend", "function": "f", "ret": "int",
    "params": [["const char *", "a_s"]], "sink_arg": 0, "dir": ".",
    "environment": {"status": "UNKNOWN", "pending": True, "reason": "needs REC_MAX"}}, tmp)
check("a target whose module needs a closure records that it is waiting, not that it failed",
      (_pend.environment or {}).get("pending") is True)
_done = targetspec._from_dict({"name": "done", "function": "f", "ret": "int",
    "params": [], "sink_arg": 0, "dir": ".",
    "environment": {"status": "READY", "domain": {"n": 7}}}, tmp)
check("one already derived is left alone",
      synthesize.derive_environment(_done)["domain"]["n"] == 7)
_no = targetspec._from_dict({"name": "no", "function": "f", "ret": "int", "params": [],
    "sink_arg": 0, "dir": ".", "environment": {"status": "UNKNOWN", "pending": False,
                                               "reason": "the report names no object"}}, tmp)
check("and one whose module cannot be read again keeps the reason found before",
      synthesize.derive_environment(_no)["reason"].startswith("the report names no object"))

print("[the agent is shown what the slice found]")
_at = targetspec._from_dict({"name": "at", "function": "f", "ret": "int",
    "params": [["const char *", "a_base"], ["int", "a_index"]], "sink_arg": 0, "dir": ".",
    "environment": {"status": "READY", "access": {
        "kind": "load", "line": 92, "write": False,
        "through": {"kind": "param", "index": 0, "name": "base"},
        "index_drivers": [{"kind": "param", "index": 1, "name": "index"}],
        "index_is_loop": False, "index_constants": [0],
        "reads_through": [], "callees": ["strnlen"], "length_args": [],
        "guards": [{"pred": "slt", "params": ["%1"], "constants": [0], "excludes": True}]}}}, "/tmp")
_f = synthesize.access_facts(_at)
check("the access is named with its kind, line and the object it goes through",
      "load at line 92" in _f and "argument 0 (base)" in _f, _f[:100])
check("and what drives the offset, which is what the agent must declare symbolic",
      "offset it reads at comes from argument 1 (index)" in _f)
check("the branches on the way are counted, since the pre-state must satisfy them",
      "1 branch(es) lie on the way there" in _f)
_nod = targetspec._from_dict({"name": "nod", "function": "f", "ret": "int", "params": [],
    "sink_arg": 0, "dir": ".", "environment": {"status": "UNKNOWN", "pending": True}}, tmp)
check("a target with no derivation adds nothing to the prompt",
      synthesize.access_facts(_nod) == "")
_disp = targetspec._from_dict({"name": "dp", "function": "f", "ret": "int",
    "params": [["const char *", "a_base"]], "sink_arg": 0, "dir": ".",
    "environment": {"status": "READY", "access": {
        "kind": "load", "line": 92, "write": False,
        "through": {"kind": "param", "index": 0, "name": "base"},
        "index_drivers": [], "index_is_loop": False, "index_constants": [0],
        "reads_through": [], "callees": [], "length_args": [], "guards": []}}}, "/tmp")
_fd = synthesize.access_facts(_disp)
check("an access at a fixed offset is named as a displaced pointer, not a large index",
      "must already be outside the object" in _fd and "where it points, not what it reads" in _fd, _fd[:160])
check("and the prompt template has a place for it",
      "{access}" in synthesize.PROMPT and "WHAT THE ENGINE FOUND" in _f)

print("[what varies is the agent's to declare]")
_r = synthesize.object_rule(target)
check("the prompt says the domain is what the harness declares symbolic",
      "WHAT VARIES IS YOURS TO DECLARE" in _r and "klee_make_symbolic" in _r)
check("and warns both ways: too much is unreadable, too little cannot reach the crash",
      "counts unreadable" in _r and "cannot be reached" in _r)
check("naming the two shapes a bug takes",
      "index or a length the caller passes" in _r and "bytes of the object itself" in _r)

print("[the module the prompt carries]")
import tempfile as _tf, shutil as _sh
_d = _tf.mkdtemp(prefix="vp_budget_")
try:
    _big = ["/* a target kept in place */", '#line 1 "src/p.c"'] + \
           [f"int pad_{i}(void) {{ return {i}; }}" for i in range(1, 400)] + \
           ["int f(const char *s)", "{", "    return s[3];", "}"] + \
           [f"int tail_{i}(void) {{ return {i}; }}" for i in range(1, 400)]
    open(os.path.join(_d, "vul.c"), "w").write("\n".join(_big))
    _t = targetspec._from_dict({"name": "b", "function": "f", "ret": "int",
                                "params": [["const char *", "a_s"]], "sink_arg": 0, "dir": ".",
                                "report": {"file": "src/p.c", "lines": [400, 403]}}, _d)
    _whole = open(os.path.join(_d, "vul.c")).read()
    check("a module under the budget is carried whole",
          synthesize.source_text(_t, budget=len(_whole) + 1) == _whole)
    _cut = synthesize.source_text(_t, budget=4000)
    check("one over it is shorter", len(_cut) < len(_whole), f"{len(_cut)} vs {len(_whole)}")
    check("the function under test is still there in full",
          "int f(const char *s)" in _cut and "return s[3];" in _cut)
    check("the file's top matter is kept", "int pad_1(void)" in _cut)
    check("what was left out is named, with where to read it",
          "not shown" in _cut and "mcp__src__read" in _cut and "src/p.c" in _cut)
    check("and the elision is on line boundaries", all(
        l.startswith(("/*", "int", "{", "}", "    ", "#line")) or not l for l in _cut.split("\n")))
finally:
    _sh.rmtree(_d, ignore_errors=True)

print("[what a later round is told]")
check("with no earlier rounds the feedback is the last one alone", synthesize.earlier_rounds([]) == "")
_h = [{"round": 1, "signal": "POC_NOT_FOUND", "detail": "no 2-byte input faults at line 293"},
      {"round": 2, "signal": "BUILD_FAILED", "detail": "unknown type name"}]
_e = synthesize.earlier_rounds(_h)
check("every round already spent is named, with its signal and detail",
      "round 1: POC_NOT_FOUND" in _e and "round 2: BUILD_FAILED" in _e and "line 293" in _e, _e[:120])
_fb = synthesize.PREVIOUS.format(signal="POC_NOT_FOUND", why=synthesize.SIGNALS["POC_NOT_FOUND"],
                                 detail="no input faulted at all", harness="void f(void) {}", earlier=_e)
check("and it reaches the prompt", "ROUNDS YOU HAVE ALREADY SPENT" in _fb and "void f(void) {}" in _fb)

print("[what the module still needs is named, not left to be rediscovered]")
_st = synthesize.closure_state({"missing": ["ntohl"], "kinds": {"ntohl": "name"}, "error": None})
check("a module missing one name says which name", "ntohl" in _st and "name(s)" in _st, _st)
check("and says to leave the module's own includes alone", "include guards" in _st, _st)
_st = synthesize.closure_state({"missing": ["netsnmp_session", "ntohl"],
                                "kinds": {"netsnmp_session": "type", "ntohl": "name"}, "error": None})
check("a type and a name are told apart",
      "type(s) netsnmp_session" in _st and "name(s) ntohl" in _st, _st)
_st = synthesize.closure_state({"missing": ["x"], "kinds": {}, "error": "types.h:78: error: redefinition"})
check("a module that does not compile leads with the error", "types.h:78" in _st, _st)
check("and names what is missing besides, since supplying it will not clear the error",
      "will not clear the error" in _st and "x" in _st, _st)
_st = synthesize.closure_state({"missing": [], "kinds": {}, "error": "types.h:78: error: redefinition"})
check("a module that only fails to compile names no missing names",
      "types.h:78" in _st and "Separately" not in _st, _st)
check("a module that needs nothing says so",
      "only if the harness needs more" in synthesize.closure_state({}), "")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
