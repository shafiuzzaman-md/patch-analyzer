#!/usr/bin/env python3
"""A va_list argument: its save areas and the objects its saved words point to are carved, and
a report with no allocation takes as its object the region the faulting access starts in.

The shape is F(buffer, format, argc, va_list ap). With only the tag carved (24 bytes), its
overflow_arg_area and reg_save_area words are off-criteria and the replay's first va_arg reads
through NULL (SIGSEGV). The report's object, a caller's 1-byte local, is reached only through
a pointer saved in the register save area.
  criteria: carvecrit adds, for a %struct.__va_list_tag* parameter, the overflow area (+8, 64
  bytes) and the register save area (+16, 176 bytes), and an "each" walk over their words.
  the carver (natively, sanitizer calls stubbed): the tag, the save area and the local are
  regions, the tag's words point to the areas and the saved word to the local.
  target: a stack report (no region_lo) takes the carved region holding the carve run's own
  fault address.

clang-14 for the IR and the native carver (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture, carvecrit                                              # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


MOD = r"""
#include <stdarg.h>
int f(int n, va_list ap) { char *p = va_arg(ap, char *); return p[n]; }
"""
if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("\nALL TESTS PASSED")
    sys.exit(0)

d = tempfile.mkdtemp(prefix="vp_va_")
open(f"{d}/m.c", "w").write(MOD)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", f"{d}/m.c", "-o", f"{d}/m.ll"], check=True)
ll = open(f"{d}/m.ll").read()
rules = carvecrit.vulnerability_rules(ll, "f", 3, False, [["int", "n"], ["va_list", "ap"]],
                                      ["i32", "%struct.__va_list_tag*"], {}, sl={})
va = [(tuple((h["off"], h["size"], h.get("each", 0)) for h in r["hops"]), r["object"]["size"])
      for r in rules if r["why"] == "va_list"]
check("the overflow area, the save area, and an each-walk over each",
      sorted(va) == sorted([(((8, 24, 0),), 64), (((8, 24, 0), (0, 64, 8)), 8),
                            (((16, 24, 0),), 176), (((16, 24, 0), (0, 176, 8)), 8)]), va)
check("the sized area comes before its each-walk (dedup order)",
      [r["hops"] for r in rules if r["why"] == "va_list"][2:] == [[{"off": 16, "size": 24}],
                                                                  [{"off": 16, "size": 24}, {"off": 0, "size": 176, "each": 8}]],
      rules)

# the carver, natively, on a fake tag whose save area holds a pointer to a 1-byte local
splice = capture.rules_splice([("int", "n"), ("va_list", "ap")],
                              [r for r in rules if r["why"] == "va_list"]
                              + [{"root": {"param": 1}, "hops": [], "object": {"size": 24, "enclosing": False,
                                                                               "array": None},
                                  "role": "arg", "why": "sink.origin"}])
PROBE = r"""
#include <stdarg.h>
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
static unsigned char tag[24], save[176], ovf[64], local[1];
static int in_buf(unsigned long a, unsigned char *b, unsigned long n) {
    return a >= (unsigned long)b && a < (unsigned long)b + n;
}
int __asan_address_is_poisoned(void const volatile *p) {
    unsigned long a = (unsigned long)p;
    return !(in_buf(a, tag, 24) || in_buf(a, save, 176) || in_buf(a, ovf, 64) || in_buf(a, local, 1));
}
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
void F(int n, va_list ap) { """ + splice + r""" }
int main(void) {
    *(void **)(tag + 8) = ovf; *(void **)(tag + 16) = save; *(void **)(save + 8) = local;
    if (!vp_carve_begin()) return 2;
    F(1, (struct __va_list_tag *)(void *)tag);
    vp_carve_finish();
    return 0;
}
"""
open(f"{d}/p.c", "w").write(PROBE)
b = subprocess.run(["clang-14", "-O0", "-Wno-everything", f"{d}/p.c", "-o", f"{d}/p"], capture_output=True, text=True)
run = subprocess.run([f"{d}/p"], capture_output=True, text=True, env=dict(os.environ, VPC_MODE="carve", VPC_K="1")) \
    if b.returncode == 0 else None
regions, args = capture.parse_carve(run.stderr) if run else ([], [])
sizes = sorted(r["size"] for r in regions)
check("the carver carves the tag, both areas and the 1-byte local", sizes == [1, 24, 64, 176],
      (b.stderr[-800:], sizes))
by = {r["size"]: r for r in regions}
ptr = lambda r, off: next(((p["to_region"], p["to_off"]) for p in r["pointers"] if p["off"] == off), None)
check("the tag points to both areas, the saved word to the local",
      sizes == [1, 24, 64, 176] and ptr(by[24], 8) == (by[64]["id"], 0) and ptr(by[24], 16) == (by[176]["id"], 0)
      and ptr(by[176], 8) == (by[1]["id"], 0), [(r["size"], r["pointers"]) for r in regions])

# the target of a stack report: the region the faulting access starts in, by the carve run's address
reg = lambda i, base, size: {"id": i, "role": "path", "base_addr": str(base), "size": size, "alloc_size": None,
                             "alloc_kind": "unknown", "ownership": False, "shadow_span": size, "global_name": None,
                             "_bytes_hex": "00" * size, "pointers": [], "unresolved_pointers": []}
rs = [dict(reg(0, 0x8000, 4), role="target"), reg(1, 0x7f0000001000, 24), reg(2, 0x7f0000002000, 1)]
doc = capture.build_carve_json("t", "f", "x.c", "img", "8", {"kind": "stack-buffer-overflow", "fault_addr": 0x7e0000002000},
                               [dict(r) for r in rs], [], 1, criteria=[{"role": "target"}], own_fault=0x7f0000002000)
check("a stack report: the carve run's fault address picks the 1-byte local, not the format string",
      doc["target_region"] == 2 and doc["regions"][2]["role"] == "target", doc["target_region"])
doc = capture.build_carve_json("t", "f", "x.c", "img", "8", {"kind": "stack-buffer-overflow"},
                               [dict(r) for r in rs], [], 1, criteria=[{"role": "target"}])
check("no fault address: the criteria's target region as before", doc["target_region"] == 0, doc["target_region"])

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
