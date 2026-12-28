"""Test the program's functions the carved pre-state points to: the module answers
vp_program_function(key, name) with its own definition, static or external (renamed with the
variant's suffix), and null for a name it does not define; the harness wires the pointer word
with it (materialize.emit_harness), so F calls the program's code through the carved pointer."""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import probes, materialize, capture                                   # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

tmp = tempfile.mkdtemp(prefix="vp_test_progfn_")
def path(n): return os.path.join(tmp, n)
def run(*a): return subprocess.run(list(a), capture_output=True, text=True)

M = """#include <stdarg.h>
struct S { int (*f)(int); int (*g)(int); };
struct Big { long a, b, c; };
static int add1(int x) { return x + 1; }
int (*keep)(int) = add1;                         /* the file takes its address, as the program does */
int twice(int x) { return 2 * x; }
struct Big mk(int x) { struct Big b = {x, x, x}; return b; }
int sum(int n, ...) { va_list ap; va_start(ap, n); int s = va_arg(ap, int); va_end(ap); return s + n; }
struct S *self(struct S *s) { return s; }
int F(struct S *s, int v) { return s->f(v) + (s->g ? s->g(v) : 100); }
"""
open(path("m.c"), "w").write(M)
ll = run("clang-14", "-S", "-emit-llvm", "-O0", path("m.c"), "-o", "-").stdout
check("a static function's type", probes._fn_type(ll, "add1") == "i32 (i32)", probes._fn_type(ll, "add1"))
check("a struct returned through a hidden argument", probes._fn_type(ll, "mk") == "void (%struct.Big*, i32)",
      probes._fn_type(ll, "mk"))
check("a variadic function", probes._fn_type(ll, "sum") == "i32 (i32, ...)", probes._fn_type(ll, "sum"))
check("a pointer return", probes._fn_type(ll, "self") == "%struct.S* (%struct.S*)", probes._fn_type(ll, "self"))
# a function-pointer return (bfd's _bfd_dummy_target)
fpl = "define dso_local void (%struct.bfd*)* @dummy(%struct.bfd* noundef %0) #0 !dbg !9 {\n  ret void (%struct.bfd*)* null\n}\n"
check("a function-pointer return", probes._fn_type(fpl, "dummy") == "void (%struct.bfd*)* (%struct.bfd*)",
      probes._fn_type(fpl, "dummy"))

# the variant's rename (engine.rename_variant): external symbols take the suffix
for n in ("twice", "mk", "sum", "self", "F"):
    ll = probes.rename_symbol(ll, n, n + "_vul")
ll = probes.program_functions(ll, ["add1", "twice", "mk", "sum", "absent"], "vul")
open(path("m.ll"), "w").write(ll)
r = run("llvm-as-14", path("m.ll"), "-o", path("m.bc"))
check("the module with vp_program_function assembles", r.returncode == 0, r.stderr[:300])

key = materialize.program_function_key
H = """#include <stdio.h>
void *vp_program_function(unsigned key, const char *name);
struct S { int (*f)(int); int (*g)(int); };
int F_vul(struct S *s, int v);
int main(void) {
    struct S s;
    *(void **)((char *)&s + 0) = vp_program_function(0x%08xu, "add1");
    *(void **)((char *)&s + 8) = vp_program_function(0x%08xu, "twice");
    int a = F_vul(&s, 20);                       /* 21 + 40 */
    *(void **)((char *)&s + 8) = vp_program_function(0x%08xu, "absent");
    int b = F_vul(&s, 20);                       /* 21 + 100 */
    printf("%%d %%d\\n", a, b);
    return 0;
}
""" % (key("add1"), key("twice"), key("absent"))
open(path("h.c"), "w").write(H)
r = run("clang-14", "-O0", path("h.c"), path("m.bc"), "-o", path("h"))
check("the harness links against the module", r.returncode == 0, r.stderr[:300])
out = run(path("h")).stdout.strip() if r.returncode == 0 else ""
check("F calls the static and the renamed function through the wired pointers (61)", out.split()[:1] == ["61"], out)
check("a name the module does not define is null", out.split()[1:2] == ["121"], out)

text = ("VPC BEGIN 1\nVPC EXE 4194304 /out/fuzzer\nVPC REGION 0 target 4096 16 16 1 16 heap -\n"
        "VPC BYTES 0 0 a098550000000000ffffffffffffffff\nVPC CODE 0 0 5609632\nVPC END\n")
regs, _args = capture.parse_carve(text)
check("the carver's code word is a function of the region, named later on the host",
      regs[0]["functions"] == [{"off": 0, "addr": "5609632", "function": None}]
      and capture.parse_carve.exe == (4194304, "/out/fuzzer"), str(regs[0].get("functions")))

ll0 = probes.program_functions("", [], "vul")
check("without names the function is still defined, and answers null",
      "define i8* @vp_program_function" in ll0 and "switch" not in ll0, ll0)

shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
