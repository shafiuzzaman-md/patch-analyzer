#!/usr/bin/env python3
"""A replayed write through an argument stays inside the carved region the argument points into
(materialize.replay_runtime, vp_rr_fits). The case is a recorded write at offset 177 of an argument
carved as 40 opaque bytes, which would land past the harness's 40-byte block. A write inside the
region is applied; a pointer into no carved region is written as recorded. Native, under ASan
(clang; skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize                                                     # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1,
                        "pointer_bytes": 8, "crash": {"line": 1, "object_size": 16},
                        "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                        "calls": {"records": {"alloc": [{"seq": 0, "line": 3, "ret": "00" * 8,
                                                          "writes": [{"arg": 0, "off": 177, "hex": "2d"},
                                                                     {"arg": 0, "off": 8, "hex": "7f"}]}]}},
                        "regions": [{"id": 0, "size": 40, "base_addr": "4096", "role": "arg", "bytes_inline": "00" * 40},
                                    {"id": 1, "size": 16, "base_addr": "8192", "role": "target", "bytes_inline": "00" * 16}]},
                       "/nonexistent")
defs, regs, names = materialize.replay_runtime(cv)
src = "\n".join(["#include <stdlib.h>", "#include <string.h>", "#include <stdio.h>"] + defs) + r"""
int main(void) {
    unsigned char *r0 = malloc(40), *r1 = malloc(16), *loose = malloc(256);
    memset(r0, 0, 40); memset(loose, 0, 256);
    vp_rr_reg[0] = r0; vp_rr_reg[1] = r1;
    vp_rr_out(0, 0, r0);                 /* a carved region: +8 applied, +177 skipped */
    vp_rr_out(0, 0, loose);              /* no carved region: both as recorded */
    printf("%d %d %d\n", r0[8], loose[8], loose[177]);
    free(r0); free(r1); free(loose);
    return 0;
}
"""
cc = shutil.which("clang-14") or shutil.which("clang")
if not cc:
    print("    (skipped: no clang)")
else:
    d = tempfile.mkdtemp(prefix="vp_rb_")
    c = os.path.join(d, "r.c")
    open(c, "w").write(src)
    r = subprocess.run([cc, "-g", "-fsanitize=address", "-w", c, "-o", c[:-2]], capture_output=True, text=True)
    check("the replay runtime builds", r.returncode == 0, r.stderr[:500])
    if r.returncode == 0:
        p = subprocess.run([c[:-2]], capture_output=True, text=True)
        check("no write past the 40-byte region (no sanitizer report)",
              p.returncode == 0 and "AddressSanitizer" not in p.stderr, p.stderr[:400])
        check("the write inside it is applied, and both go to a pointer into no region",
              p.stdout.split() == ["127", "127", "45"], p.stdout)

print()
if fails:
    print("%d CHECK(S) FAILED" % len(fails))
    for f in fails:
        print("  " + f)
    sys.exit(1)
print("ALL TESTS PASSED")
