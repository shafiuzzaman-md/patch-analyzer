"""test_escaping_store_address.py -- an escaping store says which address escaped, as a fact.

vp__mark_unsound has 15 call sites; two name a store and the rest name full engine tables. For a store,
the agent needs the address that escaped, not only that something did.

These pin: the address leaves the runtime as named ktest objects, which is how this runtime hands any
fact to the engine; the guard is set BEFORE the emit so the emit's own stores cannot re-enter; the other
fourteen call sites are untouched; and unsound_detail renders the addresses once they reach it.
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


RT = os.path.join(SRC, "runtime")
C = os.path.join(RT, "vp_undolog.c")
src = open(C).read()

print("\n[1.] the source: the fact is emitted the way this runtime emits facts")

check("vp__mark_unsound_at exists and takes an address and a width",
      re.search(r"static void vp__mark_unsound_at\(const char \*why, uintptr_t a, size_t n\)", src) is not None)
check("the plain vp__mark_unsound still exists, so the other call sites are unchanged",
      re.search(r"static void vp__mark_unsound\(const char \*why\)\s*\{\s*vp__mark_unsound_at\(why, 0, 0\);", src)
      is not None)
m = re.search(r"static void vp__mark_unsound_at.*?\n\}", src, re.S)
body = m.group(0) if m else ""
check("the guard is set BEFORE the symbolic emit, so the emit cannot re-enter",
      body.index("vp__unsound = 1") < body.index("klee_make_symbolic"), body[:300])
check("it emits a named object for the address", 'klee_make_symbolic(&va, sizeof va, "vp_unsound_addr")' in body)
check("and one for the width", 'klee_make_symbolic(&vw, sizeof vw, "vp_unsound_size")' in body)
check("both are pinned to the concrete value with klee_assume, as vp_reached and vp_hvr are",
      body.count("klee_assume(") == 2, body.count("klee_assume("))
check("nothing is emitted when there is no address, so the other reasons stay silent",
      re.search(r"if \(a\)\s*\{", body) is not None, body[:400])
check("the runtime still formats no strings, so no stdio reaches the store path",
      "snprintf" not in src and "#include <stdio" not in src)

print("\n[2.] the two store sites pass the address; the other reasons do not")

at_sites = re.findall(r"vp__mark_unsound_at\(\"store outside the registered pre-state\", ([^;]+)\);", src)
check("both VP__OUTSIDE sites pass an address", len(at_sites) == 2, at_sites)
check("the single-store site passes its own addr and size",
      any("(uintptr_t)addr, size" in a for a in at_sites), at_sites)
check("the bulk site passes the offending byte and width 1",
      any("(uintptr_t)(d + i), 1" in a for a in at_sites), at_sites)
others = re.findall(r"vp__mark_unsound\(\"([^\"]+)\"\)", src)
check("the other reasons still call the plain form", len(others) >= 10, len(others))
check("and none of them names a store", not any("registered pre-state" in o for o in others), others)
check("they are the engine-capacity reasons, which no harness change can reach",
      any("overflow" in o or "full" in o for o in others), others[:6])

print("\n[3.] it compiles and links both ways, and exports the native accessor")

CC = "clang-14"
d = tempfile.mkdtemp(prefix="vp_escaping_store_address_")
ir = {}
for tag, extra in (("native", []), ("klee", ["-DVP_UNDER_KLEE"])):
    o = os.path.join(d, tag + ".ll")
    r = subprocess.run([CC, "-O0", "-g0", "-S", "-emit-llvm", "-I", RT, C, "-o", o] + extra,
                       capture_output=True, text=True)
    check("the %s build compiles" % tag, r.returncode == 0, r.stderr[:300])
    if r.returncode == 0:
        ir[tag] = open(o).read()

if "klee" in ir:
    check("the KLEE build really emits the two names",
          '"vp_unsound_addr' in ir["klee"] and '"vp_unsound_size' in ir["klee"],
          [l for l in ir["klee"].splitlines() if "vp_unsound" in l][:3])
    check("it calls klee_make_symbolic", re.search(r"call[^\n]*@klee_make_symbolic", ir["klee"]) is not None)
if "native" in ir:
    check("the native build emits NO symbolic call, so the native replay is unaffected",
          re.search(r"call[^\n]*@klee_make_symbolic", ir["native"]) is None)
    check("vp_unsound_where is exported for the native replay, which has no ktest",
          re.search(r"define[^\n]*@vp_unsound_where", ir["native"]) is not None)

print("\n[4.] the engine renders the addresses once it has them")

import engine                                                               # noqa: E402
notes = {"unsound": True,
         "unsound_why": {"store outside the registered pre-state": (68, ["0x7ffd1234 +8", "0x7ffd1240 +1"])}}
s = engine.unsound_detail(notes)
check("unsound_detail names the reason", "registered pre-state" in s, s)
check("and prints the addresses it was given", "0x7ffd1234" in s and "0x7ffd1240" in s, s)
check("an empty example list still renders the path count, as before",
      "path(s)" in engine.unsound_detail({"unsound": True,
                                          "unsound_why": {"undo log overflow": (3, [])}}),
      engine.unsound_detail({"unsound": True, "unsound_why": {"undo log overflow": (3, [])}}))

print("\n[5.] the collection is wired where the boolean was")

eng = open(os.path.join(SRC, "common", "engine.py")).read()
i_bool = eng.index('notes["unsound"] |= rec["unsound"]')
check("the per-path collection sits at the boolean", "vp_unsound_addr" in eng[i_bool:i_bool + 900])
check("it records the ktest stem, so a path can be found again",
      '"ktest"' in eng[i_bool:i_bool + 900])
check("the examples slot is filled from the per-path records",
      "unsound_stores" in eng and eng.index("unsound_stores") > 0)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
