#!/usr/bin/env python3
"""test_sanitizer_object_frame.py -- M's object is the one the sanitizer reports; l's frame skips the tool's shims.

1. capture.parse_report gives a global's and a stack object's address range, the nearer global where the
   sanitizer describes two, the faulting frame's object, and a heap block.
2. The carve never falls back to the criteria's guess when the report names its object (read off the source).
3. A violation inside shim.h or closure.h is its caller's access (klee_feedback.access_frame).
4. A report naming no object is out of scope (verify.py, record_run.py), read off the source.

Ends with ALL TESTS PASSED.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, os.path.join(SRC, "contract_synthesis"))
import capture, klee_feedback as kf                                        # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. the report's object]")
g31961 = """==13==ERROR: AddressSanitizer: global-buffer-overflow on address 0x000005a6309c at pc 0x824ccf
WRITE of size 4 at 0x000005a6309c thread T0
0x000005a6309c is located 4 bytes to the left of global variable 'all_prefixes' defined in 'i386-dis.c:2342:12' (0x5a630a0) of size 56
0x000005a6309c is located 56 bytes to the right of global variable 'rex_used' defined in 'i386-dis.c:145:12' (0x5a63060) of size 4
SUMMARY: AddressSanitizer: global-buffer-overflow /src/binutils-gdb/opcodes/i386-dis.c:9786:33 in print_insn
"""
r = capture.parse_report(g31961)
check("the nearer global is the object", r.get("object_name") == "all_prefixes" and r.get("object_kind") == "global", r)
check("its range", r.get("region_lo") == 0x5a630a0 and r.get("region_hi") == 0x5a630a0 + 56 and r.get("object_size") == 56, r)
check("4 bytes before it", r.get("side") == "left" and r.get("past_bytes") == 4, r)
g43365 = """ERROR: AddressSanitizer: global-buffer-overflow on address 0x000000a26d30 at pc 0x900405
READ of size 4 at 0x000000a26d30 thread T0
0x000000a26d30 is located 48 bytes to the left of global variable '<string literal>' defined in 'zstd_opt.c:52:5' (0xa26d60) of size 27
0x000000a26d30 is located 0 bytes to the right of global variable 'LL_bits' defined in 'zstd_internal.h:195:30' (0xa26ca0) of size 144
SUMMARY: AddressSanitizer: global-buffer-overflow /src/zstd/lib/compress/zstd_opt.c:274:17 in ZSTD_litLengthPrice
"""
r = capture.parse_report(g43365)
check("0 bytes past LL_bits beats 48 before the literal", r.get("object_name") == "LL_bits" and r.get("side") == "right"
      and r.get("region_lo") == 0xa26ca0 and r.get("object_size") == 144, r)
s53927 = """ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f9bf6bfb49f at pc 0x4e27c9
WRITE of size 1 at 0x7f9bf6bfb49f thread T0
Address 0x7f9bf6bfb49f is located in stack of thread T0 at offset 1183 in frame
    [32, 1056) 'buffer' (line 656)
    [1184, 1248) 'path' (line 657) <== Memory access at offset 1183 underflows this variable
    [1280, 1288) 'file' (line 658)
SUMMARY: AddressSanitizer: stack-buffer-overflow /src/opensc/src/pkcs15init/pkcs15-lib.c:679:27 in sc_pkcs15init_rmdir
"""
r = capture.parse_report(s53927)
base = 0x7f9bf6bfb49f - 1183
check("the stack object the access underflows", r.get("object_name") == "path" and r.get("object_kind") == "stack"
      and r.get("region_lo") == base + 1184 and r.get("region_hi") == base + 1248 and r.get("side") == "left"
      and r.get("past_bytes") == 1, r)
h = """ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000015 at pc 0x1
READ of size 1 at 0x602000000015 thread T0
0x602000000015 is located 0 bytes to the right of 5-byte region [0x602000000010,0x602000000015)
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/x.c:3:1 in f
"""
r = capture.parse_report(h)
check("a heap block as before", r.get("region_lo") == 0x602000000010 and r.get("object_kind") == "heap"
      and r.get("object_size") == 5, r)
check("no object, no range", "region_lo" not in capture.parse_report(
    "ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\nSUMMARY: AddressSanitizer: SEGV /src/x.c:3:1 in f\n"))

print("[2. no fallback past the report's object]")
src = open(os.path.join(SRC, "contract_synthesis", "capture.py")).read()
check("the criteria's guess only where the report names no object",
      'if target_region is None and criteria and report.get("region_lo") is None:' in src)

print("[3. an access inside a shim is its caller's]")
stack = [("shim_memcpy", "/opt/vp/work/x/shim.h", 102), ("ZSTD_decodeLiteralsBlock_vul", "/src/vul.c", 2529),
         ("vp_harness_call", "harness.c", 10)]
check("the caller's frame", kf.access_frame(stack) == ("ZSTD_decodeLiteralsBlock_vul", "/src/vul.c", 2529))
check("a stack with only a shim keeps it", kf.access_frame(stack[:1]) == stack[0])
check("a stand-in in closure.h is skipped too",
      kf.access_frame([("stand_in", "closure.h", 4), ("f_vul", "vul.c", 9)]) == ("f_vul", "vul.c", 9))

print("[4. out of scope]")
vsrc = open(os.path.join(SRC, "verify.py")).read()
check("verify ends a report with no object as OUT_OF_SCOPE", "OUT_OF_SCOPE: the report is" in vsrc)
check("record_run reads it", "OUT_OF_SCOPE" in open(os.path.join(SRC, "record_run.py")).read())

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
