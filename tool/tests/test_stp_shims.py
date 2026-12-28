#!/usr/bin/env python3
"""test_stp_shims.py -- stpcpy, stpncpy and mempcpy have stand-ins, and a null pointer from a zero-stubbed
C library routine is attributed to that routine.

The shape is oappend, `obufp = stpcpy (obufp, s);` followed by `*obufp++ = close_char`. With stpcpy stood in
as a zero stub, obufp is NULL and the store faults at address 0. The three copies that return the end of what
they wrote are in from_task.LIBC (shim.h redirects the calls to them, top_up_shim adds them to a shim.h that
lacks them), the slice reads a call of them as the bulk access it is, and the attribution names a zero-stubbed
routine the faulting pointer is assigned from before any word of the carve. Ends with ALL TESTS PASSED."""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
VP = os.path.dirname(HERE)
sys.path[:0] = [VP, os.path.join(VP, "common"), os.path.join(VP, "contract_synthesis")]
os.environ["VP_SINK_OBJECT"] = "1"
import targetspec                                             # noqa: E402
import contract as C                                          # noqa: E402
import from_task                                              # noqa: E402
import slice as S                                             # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

CC = shutil.which("clang-14") or shutil.which("clang") or shutil.which("cc")
NAMES = ("stpcpy", "stpncpy", "mempcpy")

print("[the table has the three routines, written as shim.h writes the others]")
check("stpcpy, stpncpy and mempcpy are in from_task.LIBC", all(n in from_task.LIBC for n in NAMES),
      sorted(set(NAMES) - set(from_task.LIBC)))
check("each body defines shim_<name> as a static function",
      all(("static" in from_task.LIBC.get(n, "") and f"shim_{n}(" in from_task.LIBC.get(n, "")) for n in NAMES))
check("the older stand-ins are unchanged in number (31 before, 34 now)", len(from_task.LIBC) == 34, len(from_task.LIBC))

print("[the stand-ins return what the C library returns, and write what it writes]")
tmp = tempfile.mkdtemp()
if all(n in from_task.LIBC for n in NAMES) and CC:
    shim = ("#include <stddef.h>\n#include <string.h>\n"
            + "".join(f"#undef {n}\n#define {n} shim_{n}\n" for n in NAMES)
            + "".join(from_task.LIBC[n] + "\n" for n in NAMES))
    toy = shim + r'''
static char buf[32]; static char *obufp = buf;
static void oappend(const char *s) { obufp = stpcpy(obufp, s); }
int main(void)
{
    char d[16]; char *e; int bad = 0;
    oappend("ab"); oappend("cde"); *obufp++ = ']'; *obufp = 0;
    bad |= (obufp != buf + 6) << 0;                       /* the pointer the program keeps: the end, never null */
    bad |= (memcmp(buf, "abcde]", 7) != 0) << 1;
    memset(d, 'x', sizeof d); e = stpcpy(d, "hey");
    bad |= (e != d + 3 || d[3] != 0 || d[4] != 'x') << 2;
    memset(d, 'x', sizeof d); e = stpncpy(d, "hey", 6);    /* shorter than n: pads with zeros, returns the first */
    bad |= (e != d + 3 || d[3] != 0 || d[5] != 0 || d[6] != 'x') << 3;
    memset(d, 'x', sizeof d); e = stpncpy(d, "heyhey", 4); /* no terminator within n: returns d + n */
    bad |= (e != d + 4 || d[3] != 'h' || d[4] != 'x') << 4;
    memset(d, 'x', sizeof d); e = (char *)mempcpy(d, "ab\0cd", 5);
    bad |= (e != d + 5 || d[2] != 0 || d[4] != 'd' || d[5] != 'x') << 5;
    return bad;
}
'''
    src = os.path.join(tmp, "toy.c"); open(src, "w").write(toy)
    exe = os.path.join(tmp, "toy")
    r = subprocess.run([CC, "-O0", "-w", "-o", exe, src], capture_output=True, text=True)
    check("the toy compiles against the stand-ins", r.returncode == 0, r.stderr)
    if r.returncode == 0:
        rr = subprocess.run([exe])
        check("stpcpy, stpncpy and mempcpy return the end pointer and copy as libc does (exit 0)", rr.returncode == 0,
              f"bit mask {rr.returncode}")
        nm = subprocess.run([shutil.which("llvm-nm-14") or shutil.which("nm"), exe], capture_output=True, text=True).stdout
        check("the calls went to the stand-ins, not to libc", "shim_stpcpy" in nm and " U stpcpy" not in nm, nm[-400:])
else:
    check("the stand-ins exist and a C compiler is at hand", False, (sorted(from_task.LIBC)[:5], CC))

print("[a prototype of the program's own after shim.h does not break the stand-in (libiberty.h declares stpcpy)]")
if all(n in from_task.LIBC for n in NAMES) and CC:
    src2 = os.path.join(tmp, "own.c")
    open(src2, "w").write("#include <stddef.h>\n#include <string.h>\n#undef stpcpy\n#define stpcpy shim_stpcpy\n"
                          + from_task.LIBC["stpcpy"]
                          + "extern char *stpcpy (char *, const char *);\nint main(void){char d[4]; return stpcpy(d, \"a\") != d + 1;}\n")
    r = subprocess.run([CC, "-O0", "-o", os.path.join(tmp, "own"), src2], capture_output=True, text=True)
    check("it compiles without an error", r.returncode == 0, r.stderr)

print("[the slice reads a call of them at the reported line as the bulk access]")
lines = ["define void @f(i8* %d, i8* %s) {", "  %r = call i8* @shim_stpcpy(i8* %d, i8* %s), !dbg !7", "  ret void", "}"]
acc = S.crash_access(lines, {1: 12}, 12, True)
check("a write through stpcpy is found, on its destination", bool(acc) and acc[1] == "bulk:shim_stpcpy" and acc[2] == "%d", acc)
acc = S.crash_access(lines, {1: 12}, 12, False)
check("a read through stpcpy is found, on its source", bool(acc) and acc[1] == "bulk:shim_stpcpy" and acc[2] == "%s", acc)
lines2 = ["  %r = call i8* @shim_mempcpy(i8* %d, i8* %s, i64 %n), !dbg !7"]
acc = S.crash_access(lines2, {0: 3}, 3, True)
check("mempcpy is found with its size", bool(acc) and acc[1] == "bulk:shim_mempcpy" and acc[2] == "%d" and acc[3] == "%n", acc)
acc = S.crash_access(["  %r = call i8* @shim_memcpy(i8* %d, i8* %s, i64 %n), !dbg !7"], {0: 3}, 3, True)
check("memcpy is read as before", bool(acc) and acc[1] == "bulk:shim_memcpy" and acc[3] == "%n", acc)

print("[the attribution: a null pointer the module takes from a zero-stubbed C library routine]")
has = hasattr(C, "_zero_stub_source") and hasattr(C, "_zero_stubbed")
check("contract has the two readers", has)
tdir = os.path.join(tmp, "dis"); os.makedirs(tdir)
VUL = ('#include "shim.h"\n#line 1 "src-vul/binutils/opcodes/i386-dis.c"\n' + "\n" * 10
       + "static void\noappend (const char *s)\n{\n  obufp = stpcpy (obufp, s);\n}\n" + "\n" * 4
       + "      oappend (scratchbuf);\n      *obufp++ = close_char;\n")
open(os.path.join(tdir, "vul.c"), "w").write(VUL)
json.dump({"regions": [{"id": 0, "role": "arg", "size": 64, "pointers": [],
                        "unresolved_pointers": [{"off": 8, "addr": "94286848", "reason": "off-criteria"}], "functions": []},
                       {"id": 1, "role": "target", "size": 100, "pointers": [], "unresolved_pointers": [], "functions": []}],
           "calls": {"records": {}}}, open(os.path.join(tdir, "carve.json"), "w"))
hpath = os.path.join(tdir, "harness.c"); open(hpath, "w").write('const char vp_rr_names[] = "bfd_alloc,getenv";\n')
target = targetspec._from_dict({"name": "dis", "function": "print_insn", "ret": "int",
                                "params": [["unsigned long", "a_pc"], ["struct disassemble_info *", "a_info"]], "sink_arg": 1,
                                "dir": "dis", "headers": [], "vulnerable": "vul.c", "runtime": "object-gated",
                                "source_file": "src-vul/binutils/opcodes/i386-dis.c"}, tmp)
if has:
    z = C._zero_stub_source(target, "*obufp++ = close_char;", ["getenv", "stpcpy"])
    check("the assignment `obufp = stpcpy (...)` is found for the site's pointer",
          z and z["callee"] == "stpcpy" and z["var"] == "obufp" and "stpcpy (obufp, s)" in z["text"], z)
    check("no zero-stubbed routine, no attribution", C._zero_stub_source(target, "*obufp++ = close_char;", []) is None)
    check("a routine the pointer is not assigned from is not named",
          C._zero_stub_source(target, "*obufp++ = close_char;", ["getenv", "strstr"]) is None)
    z2 = C._zero_stub_source(target, "n = strlen (strstr (name, sep)->x);", ["strstr"])
    check("a call in the site's own line is named", z2 and z2["callee"] == "strstr" and z2["var"] is None, z2)
    # the binary's symbols: vpz__NAME is a zero stub unless the harness replays NAME
    if CC:
        zc = os.path.join(tmp, "z.c")
        open(zc, "w").write("char *vpz__stpcpy(char *d, const char *s) { return 0; }\nchar *vpz__getenv(const char *n) { return 0; }\n"
                            "int main(void) { return vpz__stpcpy(0, 0) != 0 || vpz__getenv(0) != 0; }\n")
        zb = os.path.join(tmp, "zbin")
        r = subprocess.run([CC, "-O0", "-o", zb, zc], capture_output=True, text=True)
        check("the stand-in binary builds", r.returncode == 0, r.stderr)
        zs = C._zero_stubbed(zb, open(hpath).read())
        check("the zero stubs are read off the binary, the replayed ones left out", zs == ["stpcpy"], zs)
        check("a missing binary gives none", C._zero_stubbed(os.path.join(tmp, "nope"), "") == [])

frames = [0x401100, 0x401200, 0x401300]
sym = {0x401100: ("OP_E_memory", "i386-dis.c", 21), 0x401200: ("print_insn_vul", "i386-dis.c", 9000),
       0x401300: ("vp_harness_call", "harness.c", 40)}
real_sym, real_zs = C._symbolize, getattr(C, "_zero_stubbed", None)
C._symbolize = lambda binary, addrs: {a: sym[a] for a in addrs if a in sym}
try:
    rec = C.FaultRec(0, 1, 0, 3, -1, 0, frames, 0, 0, pc=0x401100, addr=0)
    info0 = C.off_object_fault(target, "bin", rec, hpath)          # no binary: nothing is read off it
    if has:
        C._zero_stubbed = lambda binary, text: ["stpcpy"]
    info = C.off_object_fault(target, "bin", rec, hpath)
finally:
    C._symbolize = real_sym
    if real_zs:
        C._zero_stubbed = real_zs
check("the site is the faulting line, read through #line", info["kind"] == "null_deref" and info["site"]
      and info["site"]["line"] == 21 and "close_char" in info["site"]["text"], info.get("site"))
check("without a zero stub the carve's unresolved word is named, as before",
      (info0.get("word") or {}).get("region") == 0 and (info0.get("word") or {}).get("off") == 8 and not info0.get("zero_stub"), info0)
check("with stpcpy a zero stub, the call is named and no carve word is",
      (info.get("zero_stub") or {}).get("callee") == "stpcpy" and info.get("word") is None, info)
text0 = C.off_object_text(info0, b"\xff\x00", "print_insn")
text = C.off_object_text(info, b"\xff\x00", "print_insn")
check("the old text still blames the word where no stub is involved", "The null word is region 0 offset 8" in text0, text0)
check("the new text names stpcpy and its assignment", "The null comes from stpcpy" in text and "`obufp` is assigned from stpcpy" in text, text)
check("it says the entry state is not at fault", "No word of the pre-state is at fault" in text and "The null word is" not in text, text)
check("it keeps the site and the address", "i386-dis.c:21" in text and "address 0x0" in text, text)

print("\n%s (%d failures)" % ("FAILURES: " + ", ".join(fails) if fails else "ALL TESTS PASSED", len(fails)))
sys.exit(1 if fails else 0)
