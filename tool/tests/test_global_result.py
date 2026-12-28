#!/usr/bin/env python3
"""C2 reads a recorded result that points into a program global as the running variant's own
storage at the recorded offset. The draft replays get_valid_dis386 as vp_rr_mod(key, 9504, raw),
natively the module's own table entry, which is not the PoC process's raw 0x34c4060.
_ret_expect returns ("global", name, off, raw), the check driver logs the variant's storage base
(RETG) beside the result, and compare_calls accepts base + off (the raw address where the module holds no such
global). Builds the driver natively where a C compiler is present. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402
import probes                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


RAW = 0x34c4060
REC = {"seq": 0, "ret": RAW.to_bytes(8, "little").hex(), "writes": [],
       "ret_global": {"name": "dis386", "off": 9504, "size": 16000}}
PLAIN = {"seq": 0, "ret": (7).to_bytes(8, "little").hex(), "writes": []}
carve = types.SimpleNamespace(d={"calls": {"records": {"get_valid_dis386": [REC], "putop": [PLAIN]}}}, regions={})
names = ["get_valid_dis386", "putop"]

e = HC._ret_expect(carve, REC, {})
check("_ret_expect names the global and the offset", e == ("global", "dis386", 9504, RAW), e)
check("a plain value stays exact", HC._ret_expect(carve, PLAIN, {})[0] == "exact")

BASE = 0x475000
got = lambda v, retg: {"rets": [(0, 0, v), (1, 0, 7)], "regs": {}, "outs": [], "retg": retg}
r = HC.compare_calls(carve, got(BASE + 9504, {(0, 0): BASE}), names)
check("the variant's own entry is accepted", r["ok"], r)
r = HC.compare_calls(carve, got(BASE + 9500, {(0, 0): BASE}), names)
check("another address in the variant is refused, naming the global and the offset",
      not r["ok"] and "dis386 at offset 9504" in r["failures"][0], r)
r = HC.compare_calls(carve, got(RAW, {(0, 0): 0}), names)
check("no such global in the module: the PoC run's address is accepted", r["ok"], r)
r = HC.compare_calls(carve, got(BASE + 9504, {}), names)
check("no base logged and not the raw address: refused", not r["ok"], r)

d = tempfile.mkdtemp(prefix="global_result_")
dump = os.path.join(d, "dump.txt")
w = HC.wrappers_c(carve, names, dump)
check("the driver holds the global's key and offset", "0x%xUL, 9504UL" % probes.global_key("dis386") in w, w[:300])
check("and writes RETG", "RETG " in w)
w0 = HC.wrappers_c(types.SimpleNamespace(d={"calls": {"records": {"putop": [PLAIN]}}}, regions={}), ["putop"], dump)
check("no table where no result points into a global", "RETG" not in w0 and "vp_gc_g" not in w0)

open(dump, "w").write("INPUT\nRET 0 0 %x\nRETG 0 0 %x\nRET 1 0 7\n" % (BASE + 9504, BASE))
b = HC.parse_dump(dump) if hasattr(HC, "parse_dump") else None
if b is None:
    rd = [f for f in ("read_dump", "_read_dump", "load_dump", "dump_blocks") if hasattr(HC, f)]
    b = getattr(HC, rd[0])(dump) if rd else None
check("the dump reader keeps RETG", bool(b) and (b[0].get("retg") or {}).get((0, 0)) == BASE, b)

cc = shutil.which("clang-14") or shutil.which("clang") or shutil.which("gcc")
if cc:
    src = os.path.join(d, "t.c")
    open(src, "w").write(
        '#include <stdint.h>\n#include <stdio.h>\n#define VP_GC_PATH "%s"\n' % dump + HC.IO_C + "\n"
        "static unsigned char table[16000];\n"
        "void *vp_module_storage_cur(unsigned key, unsigned long n, int ro_ok) { (void)n; (void)ro_ok;\n"
        "  return key == 0x%xU ? (void *)table : 0; }\n" % probes.global_key("dis386") +
        "unsigned long long vp_gc_rr_ret_h(int c) { return c == 0 ? (unsigned long long)(uintptr_t)(table + 9504) : 7; }\n"
        "void vp_gc_rr_out_h(int c, int a, void *p) { (void)c; (void)a; (void)p; }\n"
        + w + "\nint main(void) { if (vp_gc_open(VP_GC_PATH)) { vp_gc_s(\"INPUT\\n\"); vp_gc_close(); }\n"
        "  vp_rr_ret(0); vp_rr_ret(1); return 0; }\n")
    exe = os.path.join(d, "t")
    os.remove(dump)
    c = subprocess.run([cc, "-O0", "-w", "-o", exe, src], capture_output=True, text=True)
    check("the driver with the RETG table compiles", c.returncode == 0, c.stderr[-600:])
    if c.returncode == 0:
        subprocess.run([exe], timeout=20)
        rd = [f for f in ("parse_dump", "read_dump", "_read_dump", "load_dump", "dump_blocks") if hasattr(HC, f)]
        blk = getattr(HC, rd[0])(dump)[0]
        v = dict(((c_, k), x) for c_, k, x in blk["rets"])[(0, 0)]
        base = (blk.get("retg") or {}).get((0, 0))
        check("native: RETG is the variant's storage base and the result is base + 9504",
              bool(base) and v == base + 9504, (hex(v), base))
        r = HC.compare_calls(carve, blk, names)
        check("native: compare_calls accepts the run", r["ok"], r)
else:
    print("  (no C compiler on this host: the native part is the image's)")
shutil.rmtree(d, ignore_errors=True)

print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
