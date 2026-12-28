"""The capture probe in projects that build strictly: the splice precedes F's declarations, so a
-Werror=declaration-after-statement build (ghostpdl) must still accept it; a parameter whose
written type is a pointer typedef (yara's PSTREAM_HEADER) is carved as a pointer, by its rule
and as an argument; a task tarball whose file is not UTF-8 compares equal to the image's copy."""
import io, os, shutil, subprocess, sys, tarfile, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture                                                        # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

tmp = tempfile.mkdtemp(prefix="vp_test_capture_splice_")
def path(n): return os.path.join(tmp, n)

# a non-UTF-8 source in the task tarball equals the image's copy, read as sh_in reads it
raw = b"/* \xa9 1999 */\nint f(void) { return 0; }\n"
os.makedirs(path("t/task"))
with tarfile.open(path("t/task/repo-vul.tar.gz"), "w:gz") as tf:
    ti = tarfile.TarInfo("./src-vul/p/f.c"); ti.size = len(raw)
    tf.addfile(ti, io.BytesIO(raw))
img = raw.decode("utf-8", "surrogateescape")
spec = {"source_file": "src-vul/p/f.c"}
check("a latin-1 file equal to the image's copy is the target's program",
      capture.task_source_differs(tmp, "t", spec, img) == "")
check("a file that differs is reported",
      capture.task_source_differs(tmp, "t", spec, img.replace("0;", "1;")) != "")

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(1 if fails else 0)

# ASan maps its shadow at fixed addresses, which high mmap randomisation can break
pre = ["setarch", "-R"] if shutil.which("setarch") else []

F = """typedef struct H { int off; int size; } H, *PH;
struct S { int a; };

int F(PH h, struct S s, long n)
{
  int i = 0;
  int v = h->off + s.a + (int)n;
  for (i = 0; i < h->size; i++)
    v += i;
  return v;
}
"""
rules = [{"root": {"param": 0}, "hops": [], "role": "arg", "why": "sink.origin",
          "object": {"size": 8, "enclosing": False, "array": None}},
         {"root": {"param": 1}, "hops": [], "role": "arg", "why": "byval",
          "object": {"size": 4, "enclosing": False, "array": None}}]
params = [("PH", "h"), ("struct S", "s"), ("long", "n")]
probed, _a, _b = capture.instrument(F, "F", params, [], rules=rules)
main = probed + """
int main(void) { H h = {3, 2}; struct S s = {1}; return F(&h, s, 4) == 9 ? 0 : 1; }
"""
open(path("p.c"), "w").write(main)
r = subprocess.run(["clang-14", "-std=gnu99", "-Wall", "-Werror", "-Wdeclaration-after-statement",
                    "-fsanitize=address", "-g", path("p.c"), "-o", path("p")],
                   capture_output=True, text=True)
check("the probed F builds under -Werror -Wdeclaration-after-statement", r.returncode == 0,
      r.stderr[:600])
if r.returncode == 0:
    out = subprocess.run(pre + [path("p")], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1"))
    regions, args = capture.parse_carve(out.stderr)
    a = {x["index"]: x for x in args}
    check("the probed F computes what F computes", out.returncode == 0, out.stderr[:300])
    check("the pointer typedef argument is a pointer to a carved region",
          a.get(0, {}).get("kind") == "ptr" and a[0].get("to_region") is not None, str(a.get(0)))
    check("the struct argument is recorded by value, not as a pointer",
          a.get(1, {}).get("kind") == "bytes" and a[1].get("hex") == "01000000", str(a.get(1)))
    check("the integer argument keeps its value", a.get(2, {}).get("value") == 4, str(a.get(2)))
check("declean restores the source", capture.declean(probed).rstrip("\n") == F.rstrip("\n"))

# A[i]->T[j]: the criteria follow every element
# of the array of pointers, so the faulting element's table is carved whichever i it is
import carvecrit, slice as S                                          # noqa: E402
G = """struct C { long n; unsigned short *Table16; };
struct T { long nCurves; struct C **TheCurves; };
int G(struct T *Tables)
{
  unsigned long i, j; int v = 0;
  for (i = 0; i < Tables->nCurves; i++)
    for (j = 0; j < 4; j++)
            v += Tables->TheCurves[i]->Table16[j];
  return v;
}
"""
open(path("g.c"), "w").write(G)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", path("g.c"), "-o", path("g.ll")], check=True)
gr = carvecrit.vulnerability_rules(open(path("g.ll")).read(), "G", S.at(8, 18, 2), False,
                                   [["struct T *", "Tables"]], ["struct T *"], {"object_size": 4})
tgt = [r for r in gr if r["role"] == "target" and r["hops"]]
check("the target rule follows every element of the array of pointers",
      any(h.get("each") == 8 for r in tgt for h in r["hops"]), str(tgt))
probed, _a, _b = capture.instrument(G, "G", [("struct T *", "Tables")], [], rules=gr)
gmain = probed + """
#include <stdlib.h>
int main(void) {
  struct C *c0 = malloc(sizeof *c0), *c1 = malloc(sizeof *c1);
  struct C **cs = malloc(2 * sizeof *cs);
  struct T *t = malloc(sizeof *t);
  c0->n = 4; c0->Table16 = calloc(1, 64); c1->n = 4; c1->Table16 = calloc(1, 24);
  cs[0] = c0; cs[1] = c1; t->nCurves = 2; t->TheCurves = cs;
  return G(t);
}
"""
open(path("g2.c"), "w").write(gmain)
r = subprocess.run(["clang-14", "-fsanitize=address", "-g", path("g2.c"), "-o", path("g2")],
                   capture_output=True, text=True)
check("the probed G builds", r.returncode == 0, r.stderr[:400])
if r.returncode == 0:
    out = subprocess.run(pre + [path("g2")], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1"))
    regions, _args = capture.parse_carve(out.stderr)
    sizes = sorted(r_["size"] for r_ in regions)
    check("both elements' tables are carved", 64 in sizes and 24 in sizes, str(sizes))
# a pointer deep into memory no allocator owns, longer than the region cap (a name
# inside libFuzzer's copy of the input): the region keeps the bytes from the pointer on, so
# the pointer lands inside its region
H = """int H(const char *s)
{
  return s[0] + s[1];
}
"""
hp, _a, _b = capture.instrument(H, "H", [("const char *", "s")], [],
                                rules=[carvecrit._rule({"param": 0}, [], 65584, True, None, "target", "index")])
hmain = hp.replace("%%", "%") + """
static char big[300000];
int main(void) { big[200000] = 1; return H(big + 200000) == 1 ? 0 : 1; }
"""
open(path("h.c"), "w").write(hmain)
r = subprocess.run(["clang-14", "-fsanitize=address", "-g", "-w", path("h.c"), "-o", path("h")],
                   capture_output=True, text=True)
check("the probed H builds", r.returncode == 0, r.stderr[:400])
if r.returncode == 0:
    out = subprocess.run(pre + [path("h")], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1"))
    regions, hargs = capture.parse_carve(out.stderr)
    a0 = next((a for a in hargs if a["index"] == 0), {})
    rg = {r_["id"]: r_ for r_ in regions}.get(a0.get("to_region"))
    check("a pointer into a span past the cap lands inside its region",
          rg is not None and int(a0.get("to_off", -1)) < rg["size"] and rg["size"] >= 65584,
          "%s %s" % (a0, rg and rg["size"]))
# a bit-field argument of a wrapped call (binutils' ecoff.c): __auto_type takes no bit-field
B = """struct S { unsigned a:3; int b; };
int g(int x, int y);
int B(struct S *s) {
    return g(s->a, s->b);
}
"""
open(path("b.c"), "w").write(B)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-O0", path("b.c"), "-o", path("b.ll")], check=True)
bp, _a, _b = capture.instrument(B, "B", [("struct S *", "s")], [], rules=[],
                                calls=capture.call_sites(open(path("b.ll")).read(), "B"))
open(path("bp.c"), "w").write(bp)
r = subprocess.run(["clang-14", "-c", "-Wall", "-Wextra", "-Werror", path("bp.c"), "-o", path("bp.o")],
                   capture_output=True, text=True)
check("a call with a bit-field argument wraps and builds under -Werror",
      "vpc_rr(" in bp and r.returncode == 0, r.stderr[:400])
shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED")
sys.exit(1 if fails else 0)
