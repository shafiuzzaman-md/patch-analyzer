"""The slice finds the reported access: a bulk access made through a prefixed stand-in (a
closure that routes memset to a module-defined hz_memset, leaves a call to
@hz_memset at the report's line), and, of two loads at one column, the one of the report's
size (Tables->TheCurves[i]->Table16[j])."""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import slice as S                                                     # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

SRC = """typedef unsigned long size_t;
#define memset hz_memset
static void *hz_memset(void *d, int c, size_t n)
{
  unsigned char *p = d;
  while (n--) *p++ = (unsigned char)c;
  return d;
}
struct E { long a[4]; };
struct E *files;
unsigned files_allocated;
int slot(unsigned long i)
{
  unsigned old = files_allocated;
  memset(files + old, 0, (i + 32 - old) * sizeof(struct E));
  return 0;
}
"""
tmp = tempfile.mkdtemp(prefix="vp_test_slice_standin_")
c, ll = os.path.join(tmp, "f.c"), os.path.join(tmp, "f.ll")
open(c, "w").write(SRC)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", ll], check=True)
sl = S.analyse(open(ll).read(), "slot", S.at(15, 3), True, ["i"])
check("the write at the stand-in's call is the access", sl is not None
      and sl["access"]["kind"] == "bulk:hz_memset", str(sl and sl["access"]))
check("its object is the global the call writes through", sl is not None
      and "files" in str(sl["sink"]["origin"]), str(sl and sl["sink"]))

T = """struct C { int n; unsigned short *Table16; };
struct T { int nCurves; struct C **TheCurves; };
int w(struct T *Tables)
{
  unsigned i, j, v = 0;
  for (i = 0; i < 2; i++)
    for (j = 0; j < 4; j++)
            v += Tables->TheCurves[i]->Table16[j];
  return v;
}
"""
c2, ll2 = os.path.join(tmp, "t.c"), os.path.join(tmp, "t.ll")
open(c2, "w").write(T)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c2, "-o", ll2], check=True)
rep = "READ of size 2 at 0x6020000001f4 thread T0\n    #0 0x5aadf5 in w /src/t.c:8:18\n"
loc = S.at(8, S.report_column(rep, "w", 8), S.report_size(rep))
sl2 = S.analyse(open(ll2).read(), "w", loc, False, ["Tables"])
check("the report's size picks the 2-byte element load", sl2 is not None
      and sl2["access"]["type"] == "i16", str(sl2 and sl2["access"]))
shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED")
sys.exit(1 if fails else 0)
