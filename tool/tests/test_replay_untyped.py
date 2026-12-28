"""The harness-shaped replay builds when its own forwarder cannot: F's signature names a type only
the harness's headers declare (regmatch_t, matvar_t), or the
headers it includes repeat a definition the harness makes (get_bigendian from
the agent's closure.h). The untyped form drops both and reaches F_vul through a jump."""
import os, sys, shutil, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "contract_synthesis"))
sys.path.insert(0, os.path.dirname(HERE))
import contract, replaygen                                                  # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Target:
    function, ret = "regsub_expand", "void"
    decl_params = "char **a_buf, regmatch_t *a_m, unsigned a_n"
    call_args = "a_buf, a_m, a_n"
    headers = ["shim.h"]


if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("ALL TESTS PASSED")
    sys.exit(0)
tmp = tempfile.mkdtemp(prefix="vp_test_replay_untyped_")
DEFS = ["-DVP_N=2", "-DVP_SINK_OBJECT=1", "-DVP_RZ=8", "-DVP_S=2", "-DVP_IN_OWN=0"]   # as engine.sink_defines
p = lambda n: os.path.join(tmp, n)
cc = lambda src: subprocess.run(["clang-14", "-w", *DEFS, f"-I{tmp}", "-c", src, "-o", p("r.o")],
                                capture_output=True, text=True)
nm = lambda: subprocess.run(["nm", p("r.o")], capture_output=True, text=True).stdout
open(p("shim.h"), "w").write("/* the shim: no project types */\n")

open(p("replay.c"), "w").write(replaygen.generate_sink(Target()))
r = cc(p("replay.c"))
check("the typed replay fails on the project's type, in its own text",
      r.returncode != 0 and "unknown type name 'regmatch_t'" in r.stderr, r.stderr[-300:])
check("and replay.c is at fault for it", contract.stub_at_fault(r.stderr, p("replay.c")), r.stderr[-300:])
open(p("replay.c"), "w").write(replaygen.generate_sink(Target(), untyped=True))
r = cc(p("replay.c"))
check("the untyped replay compiles", r.returncode == 0, r.stderr[-300:])
check("and defines F, calling F_vul", " T regsub_expand" in nm() and " U regsub_expand_vul" in nm(), nm()[-300:])

# the headers include the agent's closure.h, which defines a callee the harness defines too
open(p("closure.h"), "w").write("unsigned long get_be(const void *p, unsigned long n) { (void)p; return n; }\n")
open(p("shim2.h"), "w").write("#include <stddef.h>\n#include \"closure.h\"\n")
class Target2(Target):
    function, ret, decl_params, call_args, headers = "hss_init", "int", "size_t a_n", "a_n", ["shim2.h"]
open(p("replay.c"), "w").write(replaygen.generate_sink(Target2()))
check("the typed replay defines the closure's callee", cc(p("replay.c")).returncode == 0 and " T get_be" in nm())
check("which the linker names in replay.c", contract.stub_at_fault(
    "/usr/bin/ld: /tmp/replay-1.o: in function `get_be':\n"
    "replay.c:(.text+0x0): multiple definition of `get_be'; /tmp/harness_inst-2.o:(.text+0x0): first defined here",
    p("replay.c")))
open(p("replay.c"), "w").write(replaygen.generate_sink(Target2(), untyped=True))
check("the untyped replay does not", cc(p("replay.c")).returncode == 0 and "get_be" not in nm(), nm()[-300:])

# the jump keeps every argument where the caller put them, registers, stack and a struct by value
open(p("fwd.c"), "w").write(
    "#include <stdio.h>\nstruct big { long a, b, c; };\n" + replaygen.untyped_forwarder("f") + "\n"
    "long f_vul(long a, long b, long c, long d, long e, long g, long h, struct big s)"
    " { return a + 2*b + 3*c + 4*d + 5*e + 6*g + 7*h + 8*s.a + 9*s.b + 10*s.c; }\n"
    "long f(long, long, long, long, long, long, long, struct big);\n"
    "int main(void) { struct big s = {8, 9, 10}; printf(\"%ld\\n\", f(1, 2, 3, 4, 5, 6, 7, s)); return 0; }\n")
r = subprocess.run(["clang-14", "-w", "-O0", "-no-pie", p("fwd.c"), "-o", p("fwd")], capture_output=True, text=True)
out = subprocess.run([p("fwd")], capture_output=True, text=True).stdout.strip() if r.returncode == 0 else r.stderr
check("the forwarder passes registers, stack and a struct by value through", out == str(
    1 + 4 + 9 + 16 + 25 + 36 + 49 + 64 + 81 + 100), out[-300:])
check("a failure elsewhere is not replay.c's", not contract.stub_at_fault(
    f"{p('harness_agent.c')}:3:1: error: expected ';'", p("replay.c")))

shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
