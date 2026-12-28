#!/usr/bin/env python3
"""The stack object a report names is the one the access offset falls in or runs off,
read from the frame's object list, not the first one the sanitizer marks with `<==`.
A large memcpy that starts at an object's end is marked "partially underflows" on every
object after it, and the first of those is the wrong one.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import from_task as ft                                                            # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

# excerpt of a task's crash.txt
COOLKEY = """==2657598==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffcb7452b5a at pc 0x55c32330700b bp 0x7ffcb7452930 sp 0x7ffcb7452100
READ of size 202 at 0x7ffcb7452b5a thread T0
    #0 0x55c32330700a in __asan_memcpy (/src/opensc/src/tests/fuzzing/fuzz_pkcs15_reader+0x30f00a)
    #1 0x55c3235509df in coolkey_rsa_op /src/opensc/src/libopensc/card-coolkey.c:1788:3

Address 0x7ffcb7452b5a is located in stack of thread T0 at offset 538 in frame
    #0 0x55c32354fc0f in coolkey_rsa_op /src/opensc/src/libopensc/card-coolkey.c:1684

  This frame has 6 object(s):
    [32, 40) 'crypt_out_len_p' (line 1687)
    [64, 269) 'params' (line 1689)
    [336, 538) 'buf' (line 1692)
    [608, 616) 'buf_out' (line 1694) <== Memory access at offset 538 partially underflows this variable
    [640, 642) 'len_buf' (line 1718) <== Memory access at offset 538 partially underflows this variable
    [656, 658) 'len_buf53' (line 1761) <== Memory access at offset 538 partially underflows this variable
HINT: this may be a false positive if your program uses some custom stack unwind mechanism, swapcontext or vfork
SUMMARY: AddressSanitizer: stack-buffer-overflow in __asan_memcpy
"""

# excerpt of a task's crash.txt
GHOSTPDL = """==14==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fcbc3b5c820 at pc 0x0000004bf1e3 bp 0x7fff20076650 sp 0x7fff20075e10
WRITE of size 5575 at 0x7fcbc3b5c820 thread T0
    #0 0x4bf1e2 in __interceptor_memcpy /src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc:827:5
    #1 0xf5fcbf in pdfi_open_CIDFont_substitute_file /src/ghostpdl/./pdf/pdf_font.c:332:9

DEDUP_TOKEN: __interceptor_memcpy--pdfi_open_CIDFont_substitute_file--pdfi_load_font
Address 0x7fcbc3b5c820 is located in stack of thread T0 at offset 4128 in frame
    #0 0xf5f55f in pdfi_open_CIDFont_substitute_file /src/ghostpdl/./pdf/pdf_font.c:169

DEDUP_TOKEN: pdfi_open_CIDFont_substitute_file
  This frame has 11 object(s):
    [32, 4128) 'fontfname' (line 171)
    [4256, 4264) 's' (line 172) <== Memory access at offset 4128 partially underflows this variable
    [4288, 4296) 'cidname' (line 173) <== Memory access at offset 4128 partially underflows this variable
    [4320, 4336) 'fname' (line 174) <== Memory access at offset 4128 partially underflows this variable
    [4352, 4360) 'mname' (line 179) <== Memory access at offset 4128 partially underflows this variable
    [4384, 4392) 'csi' (line 180) <== Memory access at offset 4128 partially underflows this variable
    [4416, 4424) 'csi_reg' (line 184) <== Memory access at offset 4128 partially underflows this variable
    [4448, 4456) 'csi_ord' (line 184) <== Memory access at offset 4128 partially underflows this variable
    [4480, 4488) 'reg_ord' (line 190) <== Memory access at offset 4128 partially underflows this variable
    [4512, 4516) 'defcidfallacklen' (line 215) <== Memory access at offset 4128 partially underflows this variable
    [4528, 4532) 'len' (line 232) <== Memory access at offset 4128 partially underflows this variable
HINT: this may be a false positive if your program uses some custom stack unwind mechanism, swapcontext or vfork
SUMMARY: AddressSanitizer: stack-buffer-overflow in __interceptor_memcpy
"""


def frame(offset, *objs):
    lines = "".join(f"    [{b}, {e}) '{n}' (line {ln}){' <== Memory access at offset ' + str(offset) if m else ''}\n"
                    for b, e, n, ln, m in objs)
    return ("ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n"
            f"Address 0x1 is located in stack of thread T0 at offset {offset} in frame\n"
            "    #0 0x2 in f /src/x.c:10\n\n"
            f"  This frame has {len(objs)} object(s):\n" + lines + "HINT: x\n")


print("[the access starts at an object's end]")
o = ft.reported_object(COOLKEY)
check("coolkey: buf [336,538), not the marked buf_out", o and o["name"] == "buf" and o["size"] == 202, str(o))
check("coolkey: its line and frame are kept", o and o["line"] == 1692 and o["frame"] == "coolkey_rsa_op", str(o))
o = ft.reported_object(GHOSTPDL)
check("Fontfname, 4096 bytes, not the marked 8-byte s",
      o and o["name"] == "fontfname" and o["size"] == 4096 and o["line"] == 171, str(o))
check("The frame is read past the DEDUP_TOKEN line",
      o and o["frame"] == "pdfi_open_CIDFont_substitute_file", str(o))

print("\n[the offset decides, one case per side]")
o = ft.reported_object(frame(36, (32, 40, "a", 1, False), (64, 72, "b", 2, True)))
check("an offset inside an object is that object", o["name"] == "a", str(o))
o = ft.reported_object(frame(44, (32, 40, "a", 1, True), (64, 72, "b", 2, False)))
check("an offset just past an object's end overflows it", o["name"] == "a", str(o))
o = ft.reported_object(frame(60, (32, 40, "a", 1, False), (64, 72, "b", 2, True)))
check("an offset just before an object's start underflows it", o["name"] == "b", str(o))
o = ft.reported_object(frame(20, (32, 40, "a", 1, True), (64, 72, "b", 2, False)))
check("an offset before the first object underflows it", o["name"] == "a", str(o))
o = ft.reported_object(frame(80, (32, 40, "a", 1, False), (64, 72, "b", 2, True)))
check("an offset past the last object overflows it", o["name"] == "b", str(o))

# excerpt of a task's crash.txt: a parameter's slot has no line
SLOT = """READ of size 16 at 0x7f3d1b9b1328 thread T0
Address 0x7f3d1b9b1328 is located in stack of thread T0 at offset 40 in frame
    #0 0x21099ff in zbee_sec_add_key_to_keyring /src/wireshark/epan/dissectors/packet-zbee-security.c:1236

  This frame has 2 object(s):
    [32, 40) 'key.addr' <== Memory access at offset 40 overflows this variable
    [64, 96) 'key_record' (line 1238)
"""
o = ft.reported_object(SLOT)
check("An object listed without a line is still in the frame",
      o and o["name"] == "key.addr" and o["size"] == 8 and o["line"] is None, str(o))

print("\n[without an offset the sanitizer's mark stands]")
o = ft.reported_object("    [32, 40) 'a' (line 1)\n    [64, 72) 'b' (line 2) <== Memory access at offset 70\n")
check("the first marked object", o and o["name"] == "b" and o["frame"] is None, str(o))
o = ft.reported_object("ERROR: AddressSanitizer: heap-buffer-overflow\n0x1 is located 0 bytes to the right of 29-byte region\n")
check("a heap report is untouched", o and o["kind"] == "heap" and o["size"] == 29, str(o))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
