#!/usr/bin/env python3
"""A callee-return leaf whose callee counts the object at its pointer stays below that object's extent, and an
agent's cited bound on a return leaf has an accepted, checked form.

  A string length is below what is left of its object from the pointer on, and a NULL-terminated vector's count below
  its pointer slots. The leaf of such a callee takes the pointer it measures and assumes its domain value under the
  extent at run time (vp_object_end: the sink object's or a tracked carve region's), never the recorded value; an
  unknown object is not bounded. In the test, shim_strlen is below 80 at run time (end_tag at offset 48 of the
  128-byte object) and g_strv_length below 8 (the 64-byte tag array's slots).
  Only where the object ends what is counted before its own end (a NUL, a NULL slot): an unterminated string is read
  on past its object by the callee, which can be the bug, and stays unbounded.
  The agent may bound a leaf its callee's code bounds, inside its leaf with a VP_STUB_PLAN entry
  `callee: constraint=source <file:line>; bound=<name> <relation>` that evidence.py checks. An assume over vp_in
  in vp_rr_ret is refused, and the refusal names the accepted form. A plan entry written `callee (case N, k=K):`
  is read.

Needs a C compiler for the run-time check (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, re, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize as M                                                 # noqa: E402
import harness_check as HC                                              # noqa: E402
import stubs                                                            # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

print("[ret_bounds: a length callee's leaf gets the extent rule, a predicate keeps {0,1}]")
BODY = ["%r = call i32 @pred(i8* %x)", "%c = icmp ne i32 %r, 0",
        "%n = call i64 @shim_strlen(i8* %y)", "%g = getelementptr inbounds i8, i8* %b, i64 %n",
        "%v = call i32 @g_strv_length(i8** %z)", "%w = icmp ult i32 %q, %v",
        "%o = call i32 @other(i8* %p)", "%h = getelementptr inbounds i8, i8* %b, i32 %o"]
SSA = "declare i32 @pred(i8*)\ndeclare i64 @shim_strlen(i8*)\ndeclare i32 @g_strv_length(i8**)\ndeclare i32 @other(i8*)\n"
fns = {"F": ([], BODY, {}, {})}
leaves = [("ret", nm, 10, 4) for nm in ("pred", "shim_strlen", "g_strv_length", "other")]
got = {b["callee"]: b for b in M.ret_bounds(fns, None, "F", leaves, SSA)}
check("pred keeps the predicate bound {0,1}", got.get("pred", {}).get("rule") == "predicate" and got["pred"]["max"] == 1)
check("shim_strlen gets the string extent rule", got.get("shim_strlen", {}).get("rule") == "extent"
      and got["shim_strlen"]["kind"] == "str")
check("g_strv_length gets the vector extent rule", got.get("g_strv_length", {}).get("kind") == "vec")
check("a callee of no known meaning is not bounded by the tool", "other" not in got, str(sorted(got)))

print("\n[a parameterized leaf is still redirected (stubs.harness_redirects)]")
d = tempfile.mkdtemp(prefix="vp_counting_return_leaf_extent_")
open(f"{d}/h.c", "w").write("unsigned long long vprr__shim_strlen(const void *vp_p) { return 0; }\n"
                            "unsigned int vprr__pred() { return 0; }\n")
red = stubs.harness_redirects([f"{d}/h.c"])
check("both the parameterized and the bare leaf are found", set(red) == {"shim_strlen", "pred"}, str(red))

print("\n[the run-time bound: below what is left of a terminated object; an unterminated one is the bug, not bounded]")
cc = shutil.which("clang-14") or shutil.which("cc")
if cc:
    prog = "\n".join([
        "#include <stdint.h>\n#include <stdio.h>\n#include <string.h>",
        "static int nviol, symb;",
        "void klee_assume(uintptr_t c) { if (!c) nviol++; }",
        "unsigned klee_is_symbolic(uintptr_t x) { (void)x; return symb; }",
        "static void *slots[8]; static char g1[256]; static unsigned char obj[128]; static char g2[256];",
        "static unsigned char raw[16]; static char g3[256]; static void *full[4]; static char g4[256];",
        "unsigned long vp_object_end(const void *p) {",
        "  uintptr_t a = (uintptr_t)p; (void)g1; (void)g2; (void)g3; (void)g4;",
        "#define IN(o) if (a >= (uintptr_t)o && a <= (uintptr_t)o + sizeof o) return (unsigned long)((uintptr_t)o + sizeof o);",
        "  IN(slots) IN(obj) IN(raw) IN(full)",
        "  return 0; }",
    ] + [ln.replace("__attribute__((weak)) unsigned long vp_object_end(const void *p);", "")
         for ln in M.EXTENT_BOUND] + [
        "int main(void) { int r = 0;",
        "  memset(obj, 'a', sizeof obj); obj[100] = 0;",            # a string terminated at 100
        "  memset(raw, 'b', sizeof raw);",                           # no terminator: strlen reads on past it
        "  slots[0] = slots[1] = (void *)1; slots[2] = 0;",          # a vector of 2, NULL at slot 2
        "  full[0] = full[1] = full[2] = full[3] = (void *)1;",      # no NULL slot
        "  nviol = 0; vp_extent_str(obj + 48, 79); r |= nviol != 0;",
        "  nviol = 0; vp_extent_str(obj + 48, 80); r |= (nviol != 1) << 1;",
        "  nviol = 0; vp_extent_vec(slots, 7); r |= (nviol != 0) << 2;",
        "  nviol = 0; vp_extent_vec(slots, 8); r |= (nviol != 1) << 3;",
        "  nviol = 0; vp_extent_str(raw, 1000000); r |= (nviol != 0) << 4;",
        "  nviol = 0; vp_extent_vec(full, 1000000); r |= (nviol != 0) << 5;",
        "  static unsigned char away[4]; nviol = 0; vp_extent_str(away, 1000000); r |= (nviol != 0) << 6;",
        "  symb = 1; nviol = 0; vp_extent_str(obj + 48, 1000000); r |= (nviol != 0) << 7; symb = 0;",
        "  printf(\"%d\\n\", r); return r; }"])
    open(f"{d}/t.c", "w").write(prog)
    b = subprocess.run([cc, "-O0", "-w", "-o", f"{d}/t", f"{d}/t.c"], capture_output=True, text=True)
    check("the helpers compile", b.returncode == 0, b.stderr[-300:])
    if b.returncode == 0:
        rr = subprocess.run([f"{d}/t"], capture_output=True, text=True)
        bits = int(rr.stdout.strip() or "-1")
        check("a length below what is left of a terminated object is allowed", not bits & 1)
        check("a length at that remainder is excluded", not bits & 2)
        check("a count below a NULL-ended vector's slots is allowed", not bits & 4)
        check("a count at the slots is excluded", not bits & 8)
        check("an unterminated string's length is not bounded (strlen reads on: the bug)", not bits & 16)
        check("a vector with no NULL slot is not bounded", not bits & 32)
        check("a pointer into no known object is not bounded", not bits & 64)
        check("a symbolic byte before the terminator: not bounded, no fork", not bits & 128)
else:
    print("  skip: no C compiler")

print("\n[the agent's cited bound on a leaf: accepted form, checked; round 6's form refused]")
tree = os.path.join(d, "prog"); os.makedirs(tree)
open(os.path.join(tree, "sub.c"), "w").write("\n" * 44 + "static const char *tags[] = {\"i\", \"b\", NULL};\n"
                                                         "int tag_count = 2;\n")
tgt = types.SimpleNamespace(source_tree=lambda: tree)
draft = ("unsigned int vprr__g_strv_length(const void *vp_p) { unsigned int vp_v = 0; return vp_v; }\n"
         "void vp_harness_setup(void){}\nint vp_harness_call(void){return 0;}\n")
plan_txt = "/* VP_STUB_PLAN\n * g_strv_length (case 13, k=0): constraint=source sub.c:46; bound=tag_count <= 2\n */\n"
agent = plan_txt + draft.replace("unsigned int vp_v = 0; return vp_v;",
                                  "unsigned int vp_v = 0; klee_assume(vp_v <= 2); return vp_v;")
plan = HC.stub_plan(agent)
check("the plan entry written `callee (case N, k=K):` is read", plan.get("g_strv_length", {}).get("bound") == "tag_count <= 2",
      str(plan))
fl, rec, ok = HC.leaf_bound_check(tgt, draft, agent, plan)
check("the cited leaf bound is admitted (its line names tag_count)", ok and not fl, f"{fl} {rec}")
out = HC.locked_check(draft, agent, "F", allowed_assume=HC.evidence_allows({}, ok))
check("the domain lock accepts it", not any("DOMAIN" in x for x in out), str(out))
bad = agent.replace("sub.c:46", "sub.c:45")
fl2, _r2, ok2 = HC.leaf_bound_check(tgt, draft, bad, HC.stub_plan(bad))
check("a citation whose line does not name the bound is refused", not ok2 and fl2, str(fl2))
r6 = ("unsigned long long vp_rr_ret(int c) { klee_assume((uintptr_t)(vp_in[4] == 3 || vp_in[4] == 7)); return 0; }\n"
      + draft)
out6 = HC.locked_check(draft, r6, "F", allowed_assume=HC.evidence_allows({}, set()))
msg = " ".join(x for x in out6 if "DOMAIN" in x)
check("round 6's assume over vp_in in vp_rr_ret stays refused", bool(msg))
check("the refusal names the accepted leaf form", "vprr__<callee>" in msg and "constraint=source" in msg, msg[:200])
shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
