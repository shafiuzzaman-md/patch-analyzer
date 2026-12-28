#!/usr/bin/env python3
"""The row count of the target object keeps its bound.

  A function reads line = data + i * wpl for i < h. The row count h sits beside the pointer to the image data,
  and symbolic with no bound every h above its captured value reads past the data in any version. extent_rules
  bounds a count whose captured value times a step a captured integer scales is what is left of the object, and
  the scaling integer with it.

Needs clang-14. Ends with ALL TESTS PASSED.
"""
import os, shutil, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize as M                                                 # noqa: E402
import domain_gate as DG                                                # noqa: E402
import slice as vp_slice                                                # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

MOD = """struct img { unsigned w; unsigned h; unsigned d; unsigned other; unsigned wpl; unsigned pad; unsigned *data; };
static int wplof(struct img *p) { return p->wpl; }
static void dims(struct img *p, int *w, int *h) { *w = p->w; *h = p->h; }
int f_rows(struct img *p) {
  int w, h, i, j, n = 0; dims(p, &w, &h); int wpl = wplof(p); unsigned *d = p->data;
  for (i = 0; i < h; i++) { unsigned *line = d + i * wpl;
    for (j = 0; j < w; j++)
      n += *(unsigned char *)((unsigned long)((unsigned char *)line + j) ^ 3); /*F:f_rows*/
  }
  return n; }
int f_plain(struct img *p) {
  int w, h, i, j, n = 0; dims(p, &w, &h); int wpl = wplof(p); unsigned *d = p->data;
  for (i = 0; i < h; i++) { unsigned *line = d + i * wpl;
    for (j = 0; j < w; j++)
      n += line[j]; /*F:f_plain*/
  }
  return n; }
int f_box(struct img *p, int y, int f) {
  int i, n = 0; int wpl = wplof(p); unsigned *d = p->data; int h = p->h;
  for (i = 0; i < 4; i += f) { if (y + i >= h) continue;
    unsigned *line = d + (y + i) * wpl;
    n += line[0]; /*F:f_box*/
  }
  return n; }
int f_other(struct img *p) {
  int i, n = 0; int wpl = wplof(p); unsigned *d = p->data; int o = p->other;
  for (i = 0; i < o; i++) { unsigned *line = d + i * wpl;
    n += line[0]; /*F:f_other*/
  }
  return n; }
int f_unrel(struct img *p, int k, int i) {
  int wpl = wplof(p); unsigned *d = p->data; int h = p->h;
  if (k >= h) return 0;
  unsigned *line = d + i * wpl;
  return line[0]; /*F:f_unrel*/
}
int f_const(struct img *p) {
  int i, n = 0; unsigned *d = p->data; int h = p->h;
  for (i = 0; i < h; i++) { unsigned *line = d + i * 2;
    n += line[0]; /*F:f_const*/
  }
  return n; }
"""
LINE = {ln.split("/*F:")[1].split("*/")[0]: k + 1 for k, ln in enumerate(MOD.splitlines()) if "/*F:" in ln}


def carve(h=4, wpl=4):
    # an image of h rows of wpl words beside its 64 bytes of data; w is 8 bytes of a row
    s = struct.pack("<IIIIIIQ", 8, h, 8, 5, wpl, 0, 0)
    return M.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1,
                    "pointer_bytes": 8, "crash": {"line": 3, "past_bytes": 1, "access_bytes": 1, "write": False},
                    "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                    "regions": [{"id": 0, "size": len(s), "role": "reachable", "bytes_inline": s.hex(),
                                 "pointers": [{"off": 24, "to_region": 1, "to_off": 0}]},
                                {"id": 1, "size": 64, "role": "target", "bytes_inline": bytes(64).hex()}]},
                   "/nonexistent")


d = tempfile.mkdtemp(prefix="vp_test_row_count_bound_")
src = os.path.join(d, "m.c")
open(src, "w").write(MOD)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", src, "-o", src[:-2] + ".ll"], check=True)
ssa = vp_slice.ssa_form(open(src[:-2] + ".ll").read())
c = carve()
H = {"region": 0, "off": 4, "width": 4, "max": 4}
WPL = {"region": 0, "off": 16, "width": 4, "max": 4}


def rules(fn, cv=None):
    return M.extent_rules(cv or c, fn, ssa, (LINE[fn], False))


print("[extent_rules: the target object's row count]")
r = rules("f_rows")
check("i < h before data + i * wpl: h rows of wpl words are the object, both keep their captured value",
      r == [H, WPL], str(r))
r = rules("f_plain")
check("the same through an indexed read of the row", r == [H, WPL], str(r))
r = rules("f_box")
check("the row index compared as a second sum of the same leaves", r == [H, WPL], str(r))
check("a count whose rows are not the object is not bounded", rules("f_other") == [], str(rules("f_other")))
check("nor a count F orders another value against", rules("f_unrel") == [], str(rules("f_unrel")))
check("nor a count over a constant step that does not fill the object", rules("f_const") == [],
      str(rules("f_const")))
check("nor h where the captured rows fall short of the object", rules("f_rows", carve(h=3)) == [],
      str(rules("f_rows", carve(h=3))))
check("nor where the captured step does", rules("f_rows", carve(wpl=2)) == [], str(rules("f_rows", carve(wpl=2))))
r = rules("f_rows", carve(h=2, wpl=8))
check("2 rows of 8 words are the object too",
      r == [dict(H, max=2), dict(WPL, max=8)], str(r))
check("the call leaves the plan's PoC-placed record and the PoC source alone",
      M._POC_PLACED == [] and M.POC_SOURCE is None)

print("\n[row_strides: the steps of the faulting address a captured integer scales]")
fns = M._functions(ssa)
lay = M.Layout(M.parse_structs(ssa))


def strides(fn):
    lines = fns[fn][1]
    acc = vp_slice.crash_access(lines, vp_slice._line_of(
        lines, {m.group(1): int(m.group(2)) for m in vp_slice.DBG_LINE.finditer(ssa)}),
        LINE[fn], False, vp_slice.cols_of(lines, ssa))
    return [(s, k) for s, k, _f in M.row_strides(fns, lay, c, fn, acc[2])]


check("through the casts to an integer and the xor of a byte's place", strides("f_rows") == [(16, (0, 16, 4, 4))],
      str(strides("f_rows")))
check("through a getelementptr of the row", strides("f_plain") == [(16, (0, 16, 4, 4))], str(strides("f_plain")))
check("a constant step is none", strides("f_const") == [], str(strides("f_const")))

print("\n[plan_for: the agent's plan takes the bounds of the locations it names]")
full = rules("f_rows")
check("a plan naming a byte of h bounds h",
      DG.plan_for(c, [(0, 5)], 1, {"extent_rules": full}).get("count_bounds") == [H])
check("a plan naming h and wpl bounds both",
      DG.plan_for(c, [(0, 4), (0, 16)], 2, {"extent_rules": full}).get("count_bounds") == [H, WPL])
have = dict(WPL, rule="count")
got = DG.plan_for(c, [(0, 4), (0, 16)], 2, {"extent_rules": full, "count_bounds": [have]}).get("count_bounds")
check("a step the analysis already bounded keeps that one bound", got == [have, H], str(got))
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
