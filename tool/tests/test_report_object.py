#!/usr/bin/env python3
"""The sanitizer's stack object in the reported function's own frame is the target object
(report_object.py), and a parameter's slot ('NAME.addr') is taken from the engine by
local_rewrite.py like an array local: the header renames it ext_arg_NAME, the body copies it into
the engine's object, every use reads it there, no line moves, undo() restores the program, and a
module the targets already carry in that form is read back unchanged. A local of another frame
(an inlined callee's) and a heap object are left as they are.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import report_object as RO, local_rewrite as R                                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

CRASH_PARAM = """==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f3d1b9b1328
READ of size 16 at 0x7f3d1b9b1328 thread T0
    #0 0x4b77b4 in __interceptor_memcmp.part.76 sanitizer_common_interceptors.inc:774
    #1 0x2109c3d in add_key /src/p/sec.c:1253:21

Address 0x7f3d1b9b1328 is located in stack of thread T0 at offset 40 in frame
    #0 0x21099ff in add_key /src/p/sec.c:1236

  This frame has 2 object(s):
    [32, 40) 'key.addr' <== Memory access at offset 40 overflows this variable
    [64, 96) 'key_record' (line 1238)
"""
CRASH_OTHER = CRASH_PARAM.replace("#0 0x21099ff in add_key", "#0 0x21099ff in inlined_helper")
CRASH_HEAP = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6
READ of size 8 at 0x6 thread T0
    #0 0x1 in add_key /src/p/sec.c:10:3
0x6 is located 0 bytes to the right of 1840-byte region [0x0,0x730)
"""
spec = {"function": "add_key", "report": {"kind": "stack-buffer-overflow", "object": None},
        "environment": {"status": "UNKNOWN", "pending": True}}

new, line = RO.apply(spec, CRASH_PARAM)
base = new["environment"]["checker"]["base"]
check("a parameter's slot in F's frame: the checker's base is the local parameter",
      base == {"kind": "local", "name": "key", "from": "report", "param": True}, str(base))
check("the report's object is the 8-byte slot, named by the parameter",
      new["report"]["object"]["size"] == 8 and new["report"]["object"]["name"] == "key"
      and new["report"]["object"]["slot"] == "key.addr", str(new["report"]["object"]))
again, line2 = RO.apply(new, CRASH_PARAM)
check("applied again, it is kept", line2.startswith("REPORT_OBJECT kept"), line2)
other, line3 = RO.apply(spec, CRASH_OTHER)
check("a local of another frame is left as it is", other is spec and "left" in line3, line3)
heap, line4 = RO.apply(spec, CRASH_HEAP)
check("a heap object is left as it is", heap is spec and "heap" in line4, line4)

SRC = """int g;
void
add_key(packet_info *pinfo, const guint8 *key)
{
    int a;
    if (pinfo) {
        memcmp(other, &key, 16);
        memcpy(&rec, key, 16);   /* key */
    }
}
"""
out, rec = R.rewrite(SRC, "add_key", "key")
check("the rewrite moves no line", out.count("\n") == SRC.count("\n"))
check("the header renames the parameter ext_arg_key",
      "const guint8 *ext_arg_key)" in out, out)
check("the body copies it into the engine's object",
      "const guint8* *const ext_local_key = (const guint8* *)vp_sink_local(); *ext_local_key = ext_arg_key;" in out, out)
check("each use reads the engine's object, a comment left alone",
      "memcmp(other, &(*ext_local_key), 16);" in out and "memcpy(&rec, (*ext_local_key), 16);   /* key */" in out
      and rec["uses"] == 2, out)
check("the record names it a parameter, with its type",
      rec.get("param") and rec["declaration"] == "const guint8* key", str(rec))
back, names = R.undo(out)
check("undo() restores the program's text", back == SRC and names == ["key"], back)
same, rec2 = R.rewrite(out, "add_key", "key")
check("a module already in that form is read back unchanged, with the same declaration",
      same == out and rec2["declaration"] == rec["declaration"], str(rec2))
HAND = SRC.replace("const guint8 *key)", "const guint8 *ext_arg_key)").replace(
    "    int a;", "    int a; const guint8 **const ext_local_key = (const guint8 **)vp_sink_local(); *ext_local_key = ext_arg_key;")
_, rec3 = R.rewrite(HAND, "add_key", "key")
check("the targets' own form is read back as the same declaration",
      rec3 and rec3["declaration"] == rec["declaration"], str(rec3))
try:
    R.rewrite(SRC.replace("const guint8 *key", "int (*key)(int)"), "add_key", "key")
    check("a function-pointer parameter is refused", False)
except R.Refused as e:
    check("a function-pointer parameter is refused", True, str(e))

print(f"\n{'FAILED: ' + ', '.join(fails) if fails else 'all passed'}")
sys.exit(1 if fails else 0)
