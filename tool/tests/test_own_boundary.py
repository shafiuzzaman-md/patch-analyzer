#!/usr/bin/env python3
"""A candidate's own run can reach program functions the module does not define, through exact function entries
in a block only its run carved (allocator_block_array: Ghostscript's chunk-allocator procs). Their
definitions extend the analysis boundary for BOTH versions in that candidate's judgment (own_boundary.py), the
way boundary.py brings F's callees in; F's own code is unchanged, and M's access checks reach the added code.
Ends with ALL TESTS PASSED."""
import os, re, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


try:
    import own_boundary
except ImportError as e:
    own_boundary = None
    check("own_boundary.py exists (the boundary can be extended for a candidate's judgment)", False, e)
if own_boundary is None:
    print(f"\n{len(fails)} FAILED: {fails}")
    sys.exit(1)
import engine, probes, boundary                                                # noqa: E402

tmp = tempfile.mkdtemp(prefix="vp_test_own_boundary_", dir=os.environ.get("TMPDIR"))
tdir, tree, work = os.path.join(tmp, "tgt"), os.path.join(tmp, "tree"), os.path.join(tmp, "work")
os.makedirs(os.path.join(tree, "proj", "src")), os.makedirs(tdir), os.makedirs(work)
# the program's own file of the reached function, in the program's tree
open(os.path.join(tree, "proj", "src", "chunk.c"), "w").write(
    "int chunk_free(int *q, int i) {\n  int s = 0;\n  s += q[i];\n  q[i] = 0;\n  return s;\n}\n")
VUL = "int chunk_free(int *q, int i);\nint F(int *p, int n) {\n  if (n > 4)\n    return -1;\n  return p[n];\n}\n"
CND = "int chunk_free(int *q, int i);\nint F(int *p, int n) {\n  if (n >= 4)\n    return -1;\n  return p[n];\n}\n"
open(os.path.join(tdir, "vul.c"), "w").write(VUL)
open(os.path.join(tdir, "patched.c"), "w").write(CND)
T = types.SimpleNamespace(vulnerable="vul.c", path=lambda n: os.path.join(tdir, n), directory=tdir,
                          source_tree=lambda: tree, source_file="proj/src/F.c", cflags=[], name="toy")

ext = own_boundary.extension(T, ["chunk_free"])
text, added, missing = ext["text"], ext["added"], ext["missing"]
check("the reached function's definition is brought in from the program's tree", added == ["chunk_free"]
      and not missing and "chunk_free(int *q, int i) {" in text, (added, missing, text[:300]))
check("its #line points at the program's own file", '"proj/src/chunk.c"' in text, text[:300])
_e = own_boundary.extension(T, ["nowhere_defined"])
a2, m2 = _e["added"], _e["missing"]
check("a function with no definition in the tree is not brought in (the build refuses it, as before)",
      a2 == [] and m2 and m2[0].startswith("nowhere_defined"), (a2, m2))
check("the files on disk are left as they are (the contract's source digests do not move)",
      open(os.path.join(tdir, "vul.c")).read() == VUL and open(os.path.join(tdir, "patched.c")).read() == CND)


def body(ll, fn):
    b = boundary._bodies(ll).get(fn)
    if b is None:
        return None
    return [re.sub(r"!\d+|__sancov_gen_[.\d]*|#\d+", "", x).rstrip() for x in b]


os.environ.pop(own_boundary.ENV, None)
v0 = engine.emit_instrumented(T, T.path("vul.c"), os.path.join(work, "vul0.ll"))
import json
p = os.path.join(work, "own_boundary.json")
json.dump(ext, open(p, "w"))
os.environ[own_boundary.ENV] = p
v1 = engine.emit_instrumented(T, T.path("vul.c"), os.path.join(work, "vul1.ll"))
c1 = engine.emit_instrumented(T, T.path("patched.c"), os.path.join(work, "cnd1.ll"))
defined = lambda ll, fn: re.search(r"^define\b[^\n]*@%s\(" % fn, ll, re.M) is not None
check("without the extension the module does not define the reached function", not defined(v0, "chunk_free"))
check("the boundary grows for BOTH versions: f and f_p define it", defined(v1, "chunk_free") and defined(c1, "chunk_free"))
check("both versions get the same definition", body(v1, "chunk_free") == body(c1, "chunk_free"))
check("f's own code is unchanged where f does not call the added code", body(v0, "F") == body(v1, "F"),
      (body(v0, "F"), body(v1, "F")))
def f_lines(ll):
    locs = {k: int(v) for k, v in re.findall(r"^!(\d+) = !DILocation\(line: (\d+)", ll, re.M)}
    return [locs.get(i) for i in re.findall(r"!dbg !(\d+)", "\n".join(boundary._bodies(ll).get("F") or []))]
check("F's reported lines are unchanged (the extension is appended after the file's own lines)",
      f_lines(v0) == f_lines(v1) and f_lines(v0), (f_lines(v0), f_lines(v1)))
ll, stats = probes.splice_access_checks(v1, 0)
check("M's access checks reach the added code: a load and a store in the added function are checked",
      (stats.get("per_fn") or {}).get("chunk_free", 0) >= 2, stats.get("per_fn"))
# a reached function that needs its own file's private type and static helper (a static allocator proc):
# the file comes in whole, as a second translation unit linked into both versions
open(os.path.join(tree, "proj", "src", "pool.c"), "w").write(
    "struct pool { int n; int slots[4]; };\n"
    "static int pool_take(struct pool *p, int i) {\n  return p->slots[i];\n}\n"
    "static int pool_free(int *q, int i) {\n  struct pool *p = (struct pool *)q;\n  q[0] = 1;\n"
    "  return p->n + pool_take(p, i);\n}\n"
    "int pool_procs_anchor(void) {\n  return pool_free(0, 0);\n}\n")
ext2 = own_boundary.extension(T, ["pool_free"])
check("a function needing its file's private type comes in with its whole file as a unit",
      ext2["added"] == ["pool_free"] and not ext2["missing"] and [u["rel"] for u in ext2["units"]] == ["proj/src/pool.c"],
      ext2)
json.dump(ext2, open(p, "w"))
v2 = engine.emit_instrumented(T, T.path("vul.c"), os.path.join(work, "vul2.ll"))
c2 = engine.emit_instrumented(T, T.path("patched.c"), os.path.join(work, "cnd2.ll"))
check("the unit is linked into BOTH versions", defined(v2, "pool_free") and defined(c2, "pool_free")
      and defined(v2, "pool_take") and defined(c2, "pool_take"))
check("f's own code is unchanged with the unit linked in", body(v0, "F") == body(v2, "F"))
_ll, st2 = probes.splice_access_checks(v2, 0)
check("M's access checks reach the unit's code too",
      (st2.get("per_fn") or {}).get("pool_free", 0) >= 1 and (st2.get("per_fn") or {}).get("pool_take", 0) >= 1,
      st2.get("per_fn"))
os.environ.pop(own_boundary.ENV, None)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
