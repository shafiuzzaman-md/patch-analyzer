#!/usr/bin/env python3
"""A division by zero on one input is that input's fault, not the end of the native replay.

Every replay driver catches SIGFPE as it catches SIGSEGV and SIGBUS, so an input on which F
divides by a zero it read (logical_block_size from the deciding bytes) is answered
as faulted off the object, and the inputs after it still run. The handler's siglongjmp out of an integer division trap is checked natively.

A fault outside the call (an exit handler of the program, after the last input) takes the
default action instead of jumping into the returned frame of the last run, and the driver ends
with _exit once every input is answered.
"""
import os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import replaygen                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

t = types.SimpleNamespace(headers=[], ret="int", function="f", decl_params="const char *p, size_t n",
                          replay_call="f_vul((const char *)VPBUF, VPLEN);", call_args="p, n")
for name, src in (("sink driver", replaygen.generate_sink(t)), ("plain driver", replaygen.generate(t))):
    check(f"the {name} catches SIGFPE as it catches SIGSEGV",
          "sigaction(SIGFPE, &sa, NULL);" in src and "sigaction(SIGSEGV, &sa, NULL);" in src)
    check(f"the {name} jumps back only while a call runs",
          "if (!vp_jb_live) { signal(s, SIG_DFL); return; }" in src
          and src.count("vp_jb_live = 1;") == src.count("sigsetjmp(vp_jb, 1)"))
    check(f"the {name} ends with _exit after the last answer, not the program's exit handlers",
          "nothing more is touched" in src and "_exit(0);" in src)

# a driver that answered every input and then died (the program had broken stdin's
# state, so the final fgets faulted) gave every answer: the replay reads them
import contract as K
dd = tempfile.mkdtemp(prefix="vp_ans_")
open(os.path.join(dd, "out.txt"), "w").write("0 1 -1 2 79 0 0 0 bt=4171d6\nskip\nnoise from the program\n")
check("every input answered: the replay's answers stand though the driver died after them",
      K._answered_all(dd, 2, K.RECORD) and not K._answered_all(dd, 3, K.RECORD))
shutil.rmtree(dd, ignore_errors=True)

cc = shutil.which("clang-14") or shutil.which("cc")
if cc:
    d = tempfile.mkdtemp(prefix="vp_fpe_")
    c = os.path.join(d, "t.c")
    open(c, "w").write(r'''
#include <signal.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
static sigjmp_buf jb;
static void h(int s, siginfo_t *si, void *ctx) { (void)s; (void)si; (void)ctx; siglongjmp(jb, 1); }
static int f(volatile int d) { return 100 / d; }
int main(void) {
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = h; sa.sa_flags = SA_NODEFER | SA_SIGINFO;
    sigaction(SIGFPE, &sa, NULL);
    int ds[] = {0, 5, 0, 4}, faults = 0;
    for (int i = 0; i < 4; i++) { if (sigsetjmp(jb, 1) == 0) f(ds[i]); else faults++; }
    printf("%d\n", faults);
    return 0;
}
''')
    subprocess.run([cc, "-O0", "-o", os.path.join(d, "t"), c], check=True)
    r = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True)
    check("a handled division by zero returns to the driver, input after input",
          r.returncode == 0 and r.stdout.strip() == "2", (r.returncode, r.stdout))
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  SKIPPED: no C compiler")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
