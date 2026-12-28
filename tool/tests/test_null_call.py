#!/usr/bin/env python3
"""test_null_call.py -- a PoC run that stops off the target object is attributed, not described in general.

Where the agent drops recorded callees from replay so their own code runs, that code may call through a function
pointer word the carve recorded but could not name, which the harness leaves null (br->read_callback). The
driver's backtrace() stops at the signal frame (a call through address 0 has no unwind record), so the driver
reads the frames from the signal context when the faulting instruction is
null and reports the instruction and the fault address; the attribution names the kind of fault, the site, the callee
of the recording whose own code reached it, the null word of the carve, the harness's own write to that word that did
not run, and the callee's recorded writes. Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
VP = os.path.dirname(HERE)
sys.path[:0] = [VP, os.path.join(VP, "common"), os.path.join(VP, "contract_synthesis")]
os.environ["VP_SINK_OBJECT"] = "1"
import targetspec, engine                                     # noqa: E402
import contract as C                                          # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[the record carries the faulting instruction and the fault address]")
import stat
def fake(body):
    d = tempfile.mkdtemp(); p = os.path.join(d, "replay")
    with open(p, "wb") as fh:
        fh.write(b"#!/bin/sh\ncat > /dev/null\nprintf '" + body + b"'\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    return p, d
binary, d = fake(b"0 1 -1 31 747 0 3 0 bt=0,41b603,4011aa pc=0 fa=0\\n0 1 -1 0 0 0 0 0 bt=401136\\n0 1 -1 0 0 0 0 0 bt=401136 fa=1c\\n")
recs = list(C._replay_lines(binary, ["00", "01", "02"], os.path.join(d, "w"), full=True))
check("pc and fa are read after the frames", recs[0].pc == 0 and recs[0].addr == 0 and recs[0].frames == [0, 0x41b602, 0x4011a9], recs[0])
check("a record without them says so (-1)", recs[1].pc == -1 and recs[1].addr == -1, recs[1])
check("the fault address alone is read", recs[2].pc == -1 and recs[2].addr == 0x1c, recs[2])
check("the integers are unchanged", (recs[0].declared, recs[0].faulted, recs[0].in_obj, recs[0].off_obj) == (0, 1, 31, 747))
check("the record keeps nine fields and unpacks nine ways", len(recs[0]) == 9 and len(C.FullRec._fields) == 9 and isinstance(recs[0], C.FullRec)
      and tuple(recs[0])[:6] == (0, 1, 0, 3, -1, 0), recs[0])

print("[the attribution of a task's fault, on its carve and harness]")
tmp = tempfile.mkdtemp()
tdir = os.path.join(tmp, "flac"); os.makedirs(tdir)
VUL = ('#include "shim.h"\n#line 1 "src-vul/flac/src/libFLAC/bitreader.c"\n' + "\n" * 195
       + "\tif(!br->read_callback(target, &bytes, br->client_data))\n\t\treturn false;\n")
open(os.path.join(tdir, "vul.c"), "w").write(VUL)
carve = {"regions": [{"id": 0, "role": "arg", "size": 56, "pointers": [{"off": 0, "to_region": 2, "to_off": 0}],
                      "unresolved_pointers": [{"off": 48, "addr": "105690555220112", "reason": "off-criteria"}],
                      "functions": [{"off": 40, "addr": "5667952", "function": None, "exact": True}]},
                     {"id": 2, "role": "target", "size": 8192, "pointers": [], "unresolved_pointers": [], "functions": []}],
         "calls": {"records": {"FLAC__bitreader_read_unary_unsigned": [
             {"seq": 0, "line": 843, "ret": "01000000",
              "writes": [{"arg": 0, "off": 20, "hex": "ff07"}, {"arg": 0, "off": 24, "hex": "05"}, {"arg": 1, "off": 0, "hex": "e4ff0000"}]}],
             "FLAC__clz2_uint32": [{"seq": 0, "line": 792, "ret": "00000000", "writes": []}]}}}
json.dump(carve, open(os.path.join(tdir, "carve.json"), "w"))
HARNESS = """const char vp_rr_names[] = ",,FLAC__clz2_uint32";
static unsigned char *vp_rr_reg[3];
static void vp_rr_patch_callback(void)
{
    if (vp_rr_reg[0] && !*(void **)(vp_rr_reg[0] + 40))
        *(void **)(vp_rr_reg[0] + 40) = (void *)FLAC__bitreader_read_callback_env;
}
unsigned char *vp_rr_region(int r) { vp_rr_patch_callback(); return r >= 0 && r < 3 ? vp_rr_reg[r] : 0; }
"""
hpath = os.path.join(tdir, "harness.c"); open(hpath, "w").write(HARNESS)
target = targetspec._from_dict({"name": "flac", "function": "FLAC__bitreader_read_rice_signed_block", "ret": "int",
                                "params": [["struct FLAC__BitReader *", "a_br"], ["int *", "a_vals"]], "sink_arg": 0,
                                "dir": "flac", "headers": [], "vulnerable": "vul.c", "runtime": "object-gated",
                                "source_file": "src-vul/flac/src/libFLAC/bitreader.c"}, tmp)
frames = [0, 0x41b602, 0x4011a9, 0x401200, 0x401300]
sym = {0x41b602: ("bitreader_read_from_client_", "bitreader.c", 196),
       0x4011a9: ("FLAC__bitreader_read_unary_unsigned_vul", "bitreader.c", 710),
       0x401200: ("FLAC__bitreader_read_rice_signed_block_vul", "bitreader.c", 843),
       0x401300: ("vp_harness_call", "harness.c", 633)}
real_sym = C._symbolize
C._symbolize = lambda binary, addrs: {a: sym[a] for a in addrs if a in sym}
try:
    rec = C.FaultRec(0, 1, 0, 3, -1, 0, frames, 31, 747, pc=0, addr=0)
    info = C.off_object_fault(target, "bin", rec, hpath)
finally:
    C._symbolize = real_sym
check("a null instruction is a call through a null function pointer", info["kind"] == "null_call", info)
check("the site is the module's line under its #line name, with its text",
      info["site"] and info["site"]["line"] == 196 and info["site"]["function"] == "bitreader_read_from_client_"
      and "br->read_callback(" in info["site"]["text"], info.get("site"))
check("F's line is the call that led there", info["f_line"] == 843, info.get("f_line"))
check("the recorded callee nearest F is named, as code the harness runs",
      info["callee"] == "FLAC__bitreader_read_unary_unsigned" and info["callee_replayed"] is False
      and info["callee_defined"] is False, info)
check("its recorded writes come with their sizes",
      info["callee_writes"] == [{"arg": 0, "off": 20, "bytes": 2}, {"arg": 0, "off": 24, "bytes": 1}, {"arg": 1, "off": 0, "bytes": 4}]
      and info["callee_ret"] == "01000000", info["callee_writes"])
check("the null word is the carve's unnamed function pointer, with the site's field",
      info["word"] and info["word"]["region"] == 0 and info["word"]["off"] == 40 and info["word"]["field"] == "read_callback"
      and info["word"]["what"] == "function", info.get("word"))
check("the harness's own write to that word is found, in the function that holds it",
      info["hook"] and info["hook"]["function"] == "vp_rr_patch_callback" and info["hook"]["line"] == 6, info.get("hook"))
text = C.off_object_text(info, b"\xe1\x07\x00\x00", target.function)
for piece in ("a call through a null function pointer at bitreader.c:196 in bitreader_read_from_client_",
              "reached from FLAC__bitreader_read_rice_signed_block's line 843",
              "inside FLAC__bitreader_read_unary_unsigned's own code, which this harness runs",
              "region 0 offset 40 (read_callback), a function pointer the carve recorded at 0x567c70 but could not name",
              "writes that word in vp_rr_patch_callback (line 6)", "before FLAC__bitreader_read_rice_signed_block is called",
              "returned 01000000 and wrote 2 byte(s) at argument 0 offset 20, 1 byte(s) at argument 0 offset 24, 4 byte(s) at argument 1 offset 0",
              "a summary stub (preserves=summary; constraint=definition)"):
    check(f"the detail says: {piece[:60]}", piece in text, text)
check("the old wording is gone", "line -1" not in text and "carves short" not in text, text)

print("[a null data pointer and a fault with no context keep their own wording]")
rec2 = C.FaultRec(0, 1, 0, 3, -1, 0, [0x4011a9], 0, 0, pc=0x4011a9, addr=0x1c)
C._symbolize = lambda binary, addrs: {a: sym[a] for a in addrs if a in sym}
try:
    info2 = C.off_object_fault(target, "bin", rec2, hpath, carve=carve)
finally:
    C._symbolize = real_sym
t2 = C.off_object_text(info2, b"\x00", target.function)
check("a near-null address is a dereference through a null pointer, with the carve's unresolved word",
      info2["kind"] == "null_deref" and "read or write through a null pointer (address 0x1c)" in t2
      and info2["word"]["off"] == 48 and info2["word"]["what"] == "pointer", t2)
rec3 = C.FullRec(0, 1, 0, 3, -1, 0, [], 0, 0)
info3 = C.off_object_fault(target, None, rec3, hpath, carve=carve)
check("a driver that said nothing leaves the kind unknown (the general wording stays)", info3["kind"] == "unknown", info3)

print("[the driver: a call through a null function pointer inside F gives the frames and pc 0]")
VUL2 = """struct cb { int (*f)(int); int pad; };
int own(const unsigned char *a_in, struct cb *a_c)
{
	if (a_in[0] == 7)
		return a_c->f(a_in[1]);
	return (int)a_in[0];
}
"""
HARNESS2 = """#include "vp_harness.h"
#include <string.h>
#define VP_INPUT_LAYOUT VP_INPUT_OWN
struct cb { int (*f)(int); int pad; };
int own(const unsigned char *a_in, struct cb *a_c);
static struct cb c;
static unsigned char *o;
void vp_harness_setup(void) { o = vp_sink_object(); memset(o, 0, VP_S); memset(&c, 0, sizeof c); vp_bound_set(o, o + VP_S); }
int  vp_harness_call(void)  { return own((const unsigned char *)vp_input(), &c); }
"""
with tempfile.TemporaryDirectory() as tmp2:
    tdir2 = os.path.join(tmp2, "nullcall"); os.makedirs(tdir2)
    open(os.path.join(tdir2, "vul.c"), "w").write(VUL2)
    h2 = os.path.join(tdir2, "harness_reference.c"); open(h2, "w").write(HARNESS2)
    t2g = targetspec._from_dict({"name": "nullcall", "function": "own", "ret": "int",
                                 "params": [["const unsigned char *", "a_in"], ["struct cb *", "a_c"]],
                                 "sink_arg": 1, "dir": "nullcall", "headers": [], "vulnerable": "vul.c",
                                 "runtime": "object-gated",
                                 "environment": {"domain": {"sink_is_input": False}, "sink": {"size": 16}}}, tmp2)
    try:
        binary2, _ = C._build_replay_sink(t2g, h2, 2, os.path.join(tmp2, "work"))
        got = list(C._replay_lines_full(binary2, [bytes([7, 3]).hex(), bytes([1, 0]).hex()], os.path.join(tmp2, "r")))
        r0, r1 = got
        check("the input that calls through null faults off the object with pc 0", r0.faulted and not r0.at_obj and r0.pc == 0, r0)
        where = C._symbolize(binary2, r0.frames)
        lines = {(v[0].replace("_vul", ""), v[2]) for v in where.values()}
        check("the frames reach the call in F (own, line 5) past the signal frame", ("own", 5) in lines, sorted(lines))
        info4 = C.off_object_fault(t2g, binary2, r0, h2)
        check("the attribution names the site and its field", info4["kind"] == "null_call" and info4["site"]
              and info4["site"]["line"] == 5 and (info4.get("word") or {}).get("field") == "f", info4)
        check("the other input does not fault", not r1.faulted and r1.pc == -1, r1)
    except engine.BuildError as e:
        check("the driver builds on this host", False, e)

print("\n%s (%d failures)" % ("FAILURES: " + ", ".join(fails) if fails else "ALL TESTS PASSED", len(fails)))
sys.exit(1 if fails else 0)
