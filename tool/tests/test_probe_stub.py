"""The declaration probe's stand-in for F links even when F's signature names a type only the
project's headers declare (regmatch_t, matvar_t): the
agent's harness includes those headers, the stub sees only shim.h, and the probe never calls F."""
import os, sys, shutil, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "contract_synthesis"))
sys.path.insert(0, os.path.dirname(HERE))
import contract                                                             # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Target:
    function, ret = "regsub_expand", "void"
    decl_params = "char **a_buf, regmatch_t *a_m, unsigned a_n"
    params = [("char **", "a_buf"), ("regmatch_t *", "a_m"), ("unsigned", "a_n")]
    headers = ["shim.h"]


if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("ALL TESTS PASSED")
    sys.exit(0)
tmp = tempfile.mkdtemp(prefix="vp_test_probe_stub_")
p = lambda n: os.path.join(tmp, n)
open(p("shim.h"), "w").write("/* the shim: no project types */\n")
open(p("harness.c"), "w").write(
    "typedef struct { int so, eo; } regmatch_t;\n"
    "void regsub_expand(char **a_buf, regmatch_t *a_m, unsigned a_n);\n"
    "void *vp_program_function(unsigned, const char *);\n"
    "int main(void) { void (*f)(char **, regmatch_t *, unsigned) = regsub_expand; return f == 0; }\n")
t = Target()
open(p("stub.c"), "w").write(contract.stub_source(t))
r = subprocess.run(["clang-14", "-w", f"-I{tmp}", p("harness.c"), p("stub.c"), "-o", p("x")],
                   capture_output=True, text=True)
check("the typed stand-in fails on the project's type, in the stub's own text",
      r.returncode != 0 and any(p("stub.c") in ln and "unknown type name 'regmatch_t'" in ln
                                for ln in r.stderr.splitlines()), r.stderr[-300:])
open(p("stub.c"), "w").write(contract.stub_source(t, untyped=True))
r = subprocess.run(["clang-14", "-w", f"-I{tmp}", p("harness.c"), p("stub.c"), "-o", p("x")],
                   capture_output=True, text=True)
check("the untyped stand-in defines the symbol and links with the harness", r.returncode == 0, r.stderr[-300:])
check("and defines vp_program_function, weak, as the typed one does",
      "__attribute__((weak)) void *vp_program_function" in contract.stub_source(t, untyped=True))
check("a signature the headers declare keeps the typed stand-in",
      "regsub_expand(char **a_buf" in contract.stub_source(t))

check("the stub is at fault for an error in its own text", contract.stub_at_fault(
    f"{p('stub.c')}:4:40: error: unknown type name 'regmatch_t'", p("stub.c")))

# the stub's header includes the agent's closure.h, which defines a callee
open(p("closure.h"), "w").write("unsigned long get_be(const void *p, unsigned long n) { (void)p; return n; }\n")
open(p("shim2.h"), "w").write("#include <stddef.h>\n#include \"closure.h\"\n")
open(p("harness2.c"), "w").write(
    "#include \"shim2.h\"\nint hss_init(const unsigned char *a_k, size_t a_n);\n"
    "void *vp_program_function(unsigned, const char *);\n"
    "int main(void) { return (int)get_be(0, 1) + (hss_init == 0); }\n")
class Target2:
    function, ret = "hss_init", "int"
    decl_params = "const unsigned char *a_k, size_t a_n"
    params = [("const unsigned char *", "a_k"), ("size_t", "a_n")]
    headers = ["shim2.h"]
link = lambda: subprocess.run(["clang-14", "-w", f"-I{tmp}", p("harness2.c"), p("stub.c"), "-o", p("x")],
                              capture_output=True, text=True)
open(p("stub.c"), "w").write(contract.stub_source(Target2()))
r = link()
check("the typed stand-in repeats the closure's definition at link time",
      r.returncode != 0 and "multiple definition of `get_be'" in r.stderr, r.stderr[-300:])
check("and the stub is at fault for it", contract.stub_at_fault(r.stderr, p("stub.c")), r.stderr[-300:])
open(p("stub.c"), "w").write(contract.stub_source(Target2(), untyped=True))
r = link()
check("the untyped stand-in links", r.returncode == 0, r.stderr[-300:])
check("a data duplicate the linker names by the stub's object is the stub's (recentopensccoolkey)",
      contract.stub_at_fault("/usr/bin/ld: /opt/vp/work/tmp/stub-9736af.o:(.data+0x160): multiple definition of "
                             "`vp_card'; /opt/vp/work/tmp/harness_agent-89e029.o:(.data+0x160): first defined here",
                             "/opt/vp/work/synth_x_N4/round2/probe/stub.c"))
check("an undefined reference from the stub is the headers' code (recentcupsadderr)",
      contract.stub_at_fault("/usr/bin/ld: /opt/vp/work/tmp/stub-e89cc2.o: in function `vp_set_error_buffer':\n"
                             "stub.c:(.text+0x15): undefined reference to `_cupsGlobals'",
                             "/opt/vp/work/synth_x_N2/round3/probe/stub.c"))
check("an undefined reference from the harness is not",
      not contract.stub_at_fault("/usr/bin/ld: /opt/vp/work/tmp/harness_agent-1.o: in function `h':\n"
                                 "harness_agent.c:(.text+0x15): undefined reference to `g'", p("stub.c")))
check("a harness's own error is not the stub's", not contract.stub_at_fault(
    f"{p('harness2.c')}:3:1: error: expected ';'\n/usr/bin/ld: harness2.o: multiple definition of `x'",
    p("stub.c")))

shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
