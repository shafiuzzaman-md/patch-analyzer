#!/usr/bin/env python3
"""A pointer phi whose incoming values are one access path computed again on another path
(pts = &exec->pts at entry and again after the `retry:` label) is that path, so the
faulting access through it gets its target rule (carvecrit.access_chain, _same_chain_phi).

  accepted: p = s->zz; retry: ... p = s->zz; goto retry;      -> s, hop zz
  refused:  a loop cursor (p = p->next), and a phi over two different fields (s->zz / s->yy)

clang-14 (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import carvecrit, materialize as M                                     # noqa: E402
import slice as S                                                      # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


MOD = """
struct z { int n; int *v; struct z *next; };
struct q { long pad; struct z *zz; struct z *yy; };
extern int again(void);
int f_retry(struct q *s, int i) {
  struct z *p = s->zz;
retry:
  if (again()) { p = s->zz; goto retry; }
  return p->v[i];
}
int f_cursor(struct q *s, int i) {
  struct z *p = s->zz;
  while (again()) p = p->next;
  return p->v[i];
}
int f_two(struct q *s, int i) {
  struct z *p = again() ? s->zz : s->yy;
  return p->v[i];
}
"""


def chain(ssa, fn):
    p, lines, t = S._function(ssa, fn)
    defs = M.defs_of(lines)
    lay = M.Layout(M.parse_structs(ssa))
    ret = next(ln.strip() for ln in lines if ln.strip().startswith("ret "))
    v = S._value(M._DBGRX.sub("", ret)[len("ret "):])
    ptr = M._LOADRX.match(M._rhs(defs, v)).group(2)
    base = M.base_offset(defs, lay, ptr, set(p))[0]
    return carvecrit.access_chain(defs, lay, base, p, carvecrit._pointee_types(t),
                                  fns=carvecrit._module_functions(ssa))


if not shutil.which("clang-14"):
    print("    (skipped: no clang-14)")
else:
    d = tempfile.mkdtemp(prefix="vp_scp_")
    c = os.path.join(d, "m.c")
    open(c, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", c[:-2] + ".ll"], check=True)
    ssa = S.ssa_form(open(c[:-2] + ".ll").read())
    try:
        got = chain(ssa, "f_retry")
        check("a pointer computed again after retry: is the one chain s -> zz -> v",
              got[0] == {"param": 0} and [h["off"] for h in got[1]] == [8, 8], got[:3])
    except Exception as e:
        check("a pointer computed again after retry: is the one chain s -> zz -> v", False, str(e))
    try:
        got = chain(ssa, "f_two")
        check("a phi over two different fields is not one chain", False, got[:3])
    except (RuntimeError, ValueError):
        check("a phi over two different fields is not one chain", True)
    try:
        got = chain(ssa, "f_cursor")
        check("a loop cursor is left to the cursor rules (not taken as one chain)",
              not any("next" in str(h) for h in got[1]), got[:3])
    except (RuntimeError, ValueError):
        check("a loop cursor is left to the cursor rules (not taken as one chain)", True)

print()
if fails:
    print("%d CHECK(S) FAILED" % len(fails))
    for f in fails:
        print("  " + f)
    sys.exit(1)
print("ALL TESTS PASSED")
