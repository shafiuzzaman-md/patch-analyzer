#!/usr/bin/env python3
"""The runtime's split of a symbolic address based on the object (VP_SPLIT_PTR) forks the
address that leaves the object off first, so that path is one fork deep, not one fork per
offset of the object (a read at offset 1024 of a 1024-byte object would otherwise sit
behind 1024 forks).

Under KLEE (the image): an index of 2 symbolic bytes reads a 64-byte object. With
--max-depth=4 the path that leaves the object is still reached and fails M, and the paths
inside it are split per offset. Skipped without klee. Ends with ALL TESTS PASSED.
"""
import glob, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
RT = os.path.join(SRC, "runtime")
KLEE = shutil.which("klee") or "/opt/klee_build/bin/klee"
KINC = "/opt/klee_src/include"
fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


DRV = r"""
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "klee/klee.h"
void vp_sink_configure(size_t, size_t); void *vp_sink_object(void); void vp_base(const void *);
void vp_bound_check_w(int, const void *, uint64_t); void vp_probe_running(int);
int vp_probe_viol(int); void vp_probe_clear_viol(void);
int main(void) {
    vp_sink_configure(64, 8);
    unsigned char *o = vp_sink_object();
    unsigned short i;
    klee_make_symbolic(&i, sizeof i, "idx");
    vp_probe_running(0);
    vp_probe_clear_viol();
    vp_base(o);
    vp_bound_check_w(0, o + i, 1);
    return 0;
}
"""

print("[the address that leaves the object forks off first]")
if not (os.path.exists(KLEE) and os.path.isdir(KINC) and shutil.which("clang-14")):
    print("  skip: klee or clang-14 not found")
else:
    d = tempfile.mkdtemp(prefix="vp_split_")
    open(os.path.join(d, "drv.c"), "w").write(DRV)
    cc = ["clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", "-DVP_SINK_OBJECT=1",
          "-DVP_SPLIT_PTR=4096", f"-I{KINC}", f"-I{RT}"]
    subprocess.run(cc + [os.path.join(RT, "vp_probes.c"), "-o", os.path.join(d, "prb.bc")], check=True)
    subprocess.run(cc + [os.path.join(d, "drv.c"), "-o", os.path.join(d, "drv.bc")], check=True)
    subprocess.run(["llvm-link-14", os.path.join(d, "drv.bc"), os.path.join(d, "prb.bc"), "-o",
                    os.path.join(d, "all.bc")], check=True)

    def run(depth):
        out = os.path.join(d, "out%d" % depth)
        args = [KLEE, f"--output-dir={out}", "--max-time=120s", "--emit-all-errors",
                "--simplify-sym-indices"] + (["--max-depth=%d" % depth] if depth else []) + [os.path.join(d, "all.bc")]
        r = subprocess.run(args, capture_output=True, text=True, timeout=300)
        if os.environ.get("VP_TEST_DEBUG"):
            print(r.stderr[-1500:])
        m = [e for e in glob.glob(os.path.join(out, "*.err")) if "assertion M" in open(e).read()]
        return len(m), len(glob.glob(os.path.join(out, "*.ktest")))

    viol, tests = run(4)
    check("with 4 forks allowed, the index past the object is reached and fails M", viol >= 1, (viol, tests))
    viol, tests = run(0)
    check("unbounded: one path per offset in the object plus the one that leaves it, which fails M",
          viol == 1 and tests >= 64 + 1, (viol, tests))
    shutil.rmtree(d, ignore_errors=True)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
