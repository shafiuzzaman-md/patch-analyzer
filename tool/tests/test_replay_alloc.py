#!/usr/bin/env python3
"""A replayed write past the carved span of a non-target region, inside the allocation the harness holds
whole for it, is applied as the PoC run wrote it; past the allocation the path still ends (vp_replay_dropped); a
region with no allocation known is bounded at its carved size; the target's extent stays M's. The case is a
write at offset 177 of a region carved at 40 of 304 bytes. Native, under ASan (clang; skipped without it). Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize                                                     # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:300]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def carve(alloc):
    r0 = {"id": 0, "size": 40, "base_addr": "4096", "role": "arg", "bytes_inline": "00" * 40}
    if alloc:
        r0.update(alloc_size=304, alloc_kind="heap", ownership=True, truncated=True)
    return materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1,
                              "pointer_bytes": 8, "crash": {"line": 1, "object_size": 16},
                              "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                              "calls": {"records": {
                                  "alloc": [{"seq": 0, "line": 3, "ret": "00" * 8,
                                             "writes": [{"arg": 0, "off": 177, "hex": "2d"}, {"arg": 0, "off": 8, "hex": "7f"},
                                                        {"arg": 0, "off": 400, "hex": "11"}]}],
                                  "tgtw": [{"seq": 0, "line": 4, "ret": "00" * 8, "writes": [{"arg": 0, "off": 20, "hex": "aa"}]}]}},
                              "regions": [r0, {"id": 1, "size": 16, "base_addr": "8192", "role": "target",
                                               "bytes_inline": "00" * 16}]}, "/nonexistent")


defs, regs, names = materialize.replay_runtime(carve(True))
text = "\n".join(defs)
check("the replay runtime carries each region's allocation beside its carved size", "vp_rr_alloc[" in text)
check("the non-target region's allocation is 304 and the target keeps 16", "{304UL, 16UL}" in text,
      text[text.find("vp_rr_alloc"):][:80])
check("a write inside the allocation of another region fits", "q + off + n <= vp_rr_reg[r] + vp_rr_alloc[r]) return 1" in text)
defs0, _r, _n = materialize.replay_runtime(carve(False))
check("with no allocation known the carved size stands", "{40UL, 16UL}" in "\n".join(defs0))

MAIN = r"""
static int dropped;
void vp_replay_dropped(void) { dropped++; }
int main(void) {
    unsigned char *r0 = malloc(%d), *r1 = malloc(16);
    memset(r0, 0, %d); memset(r1, 0, 16);
    vp_rr_reg[0] = r0; vp_rr_reg[1] = r1;
    vp_rr_out(%d, 0, r0);     /* alloc: +8 inside the carve, +177 inside the allocation, +400 past it */
    vp_rr_out(%d, 0, r1);     /* tgtw: +20 past the 16-byte target: not applied, no drop */
    printf("%%d %%d %%d\n", r0[8], %d >= 178 ? r0[177] : 0, dropped);   /* the 40-byte block is not read at 177 */
    free(r0); free(r1);
    return 0;
}
"""
cc = shutil.which("clang-14") or shutil.which("clang")
check("clang is at hand", bool(cc))
if cc:
    for alloc, defs_, want, label in ((True, defs, ["127", "45", "1"], "allocation known: +177 applied, +400 dropped once"),
                                      (False, defs0, ["127", "0", "2"], "no allocation known: +177 and +400 both dropped")):
        names_ = materialize.replay_runtime(carve(alloc))[2]
        ia, it = names_.index("alloc"), names_.index("tgtw")
        src = "\n".join(["#include <stdlib.h>", "#include <string.h>", "#include <stdio.h>"] + defs_) + MAIN % (
            304 if alloc else 40, 304 if alloc else 40, ia, it, 304 if alloc else 40)
        d = tempfile.mkdtemp(prefix="vp_replay_alloc_")
        c = os.path.join(d, "r.c")
        open(c, "w").write(src)
        r = subprocess.run([cc, "-g", "-fsanitize=address", "-w", c, "-o", c[:-2]], capture_output=True, text=True)
        check(f"the replay runtime builds ({label})", r.returncode == 0, r.stderr[:400])
        if r.returncode == 0:
            p = subprocess.run([c[:-2]], capture_output=True, text=True)
            check(f"no write past the blocks ({label})", p.returncode == 0 and "AddressSanitizer" not in p.stderr, p.stderr[:300])
            check(label, p.stdout.split() == want, p.stdout)

print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
