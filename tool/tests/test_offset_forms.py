#!/usr/bin/env python3
"""The tool's offset bound reads the address forms KLEE prints for real tasks and says why it refuses one: a Select over
comparisons with signed division, a byte address xor'ed within its word with signed
extensions, constants printed with a width, odd-width concatenations and a base a few
bytes before the object. The C it writes is compiled and evaluated against the translator's own values. Ends with
ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import widen as WD                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def err(expr, example):
    return ("Error: memory error: out of bound pointer\nFile: f.c\nLine: 1\nStack:\n\t#0 f\nInfo:\n"
            f"\taddress: {expr}\n\texample: {example}\n")


# The path's len from sc_list_files' return, a Select on a signed division;
# the base is path.value - 1, one byte before the 64-byte object (rz + 64 + rz at the sink span)
A_EXPR = ("(Add w64 22612526960647 (Concat w64 0 (Concat w56 0 (Concat w48 0 (Concat w40 0 (Concat w32 (Select w8 "
          "(Or (And (Sle 2 N0:(UDiv w32 (Extract w32 0 (SExt w64 (Mul w32 2 (Add w32 4294967295 (SDiv w32 "
          "(ReadLSB w32 8 vp_input) 2))))) 1)) (Slt N0 1024)) (Eq 0 N0)) 171 2) (w24 21)))))))")
A_SINK, A_RZ, A_N, A_EXT = (22612526960640, 22612526960720), 8, 20, 64
A_POC = bytes.fromhex("0200000000000000100000000000000004000000")
# Leptonica's GET_DATA_BIT, a byte address xor'ed with 3, the row from the
# sampling factor read at domain bytes 8-11 (vp_input 16-19), signed extensions
B_EXPR = ("(Xor w64 3 (Add w64 22793154760712 (Add w64 (Mul w64 4 (SExt w64 (Mul w32 16 (Add w32 130 "
          "N0:(ReadLSB w32 16 vp_input))))) (SExt w64 (Add w32 150 (Add w32 N0 N0))))))")
B_SINK, B_RZ, B_N, B_EXT = (22793154760704, 22793154777104), 8, 12, 16384
B_POC = bytes.fromhex("010000000100000002000000")

print("A task's address")
why = []
ra = WD.offset_rule(err(A_EXPR, 22615395864604), A_SINK, A_EXT, A_RZ, A_N, A_POC, why)
check("the Select over the signed division is translated and the rule is refused for the PoC's own value",
      ra is None and any("PoC's own value" in w for w in why), why)
check("the refusal names the value and the limit", any("2868903957" in w and str(A_EXT + WD.GUARD_WINDOW + 1) in w for w in why), why)
print("A task's address")
why = []
rb = WD.offset_rule(err(B_EXPR, 22793154777171), B_SINK, B_EXT, B_RZ, B_N, B_POC, why)
check("the xor'ed byte address is read and the rule is refused since the example is within the guard window",
      rb is None and any("within the guard window" in w for w in why), why)
check("a larger xor is not read as a byte address",
      WD.offset_rule(err(B_EXPR.replace("Xor w64 3", "Xor w64 64"), 22793154777171), B_SINK, B_EXT, B_RZ, B_N, B_POC)
      is None)
print("a rule from the new forms")
# the shape with a Select and a signed extension in the offset: small on the PoC, far on the example
C_EXPR = ("(Add w64 22612526960648 (Select w64 (Ult N0:(ReadLSB w32 8 vp_input) 5) (ZExt w64 N0) "
          "(SExt w64 (Mul w32 4096 N0))))")
why = []
rc = WD.offset_rule(err(C_EXPR, 22612526960648 + 4096 * 7), A_SINK, A_EXT, A_RZ, A_N, A_POC, why)
check("a Select with a signed extension gives a rule", bool(rc), why)
check("it reads domain bytes 0 to 3 and its limit is the extent plus the window", rc and rc["bytes"] == [0, 1, 2, 3]
      and rc["limit"] == A_EXT + WD.GUARD_WINDOW and rc["at"] == 0, rc)
D_EXPR = "(Add w64 22612526960647 (ZExt w64 (Concat w32 (w8 0) (Concat w24 (ReadLSB w16 8 vp_input) (w8 0)))))"
rd = WD.offset_rule(err(D_EXPR, 22612526960647 + 70000), A_SINK, A_EXT, A_RZ, A_N, bytes(20))
check("a base one byte before the object with width-printed constants gives a rule, its limit grown by one",
      rd and rd["at"] == -1 and rd["limit"] == A_EXT + WD.GUARD_WINDOW + 1 and rd["bytes"] == [0, 1], rd)
print("other forms")
check("an operator the translator does not know gives no rule",
      WD.offset_rule(err("(Add w64 22612526960648 (ZExt w64 (Foo w32 (ReadLSB w32 8 vp_input))))", 22615395864604),
                     A_SINK, A_EXT, A_RZ, A_N, A_POC) is None)
check("a base further before the object than the guard gives no rule",
      WD.offset_rule(err(A_EXPR.replace("22612526960647", "22612526960630"), 22615395864604),
                     A_SINK, A_EXT, A_RZ, A_N, A_POC) is None)
c3, v3 = WD._cond_c(["Eq", "false", ["Ult", ["w32", "5"], ["ReadLSB", "w32", "8", "vp_input"]]], 8, 20, A_POC)
check("(Eq false X) is the negation of X", c3.startswith("(!(") and v3 is (not (5 < 2)), (c3, v3))

cc = shutil.which("clang-14") or shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
check("a C compiler is at hand", bool(cc))


def c_values(expr_text, rz, n, inputs):
    """The C translation of `expr_text`'s offset part, compiled, evaluated on each input; and the translator's."""
    e = WD._kexpr(expr_text)
    if isinstance(e, list) and e[0] == "Xor":
        e = e[3]
    out = []
    for poc in inputs:
        c, w, v = WD._offset_c(e[3], rz, n, poc)
        out.append((c, v))
    tmp = tempfile.mkdtemp(prefix="vp_offset_forms_")
    src = os.path.join(tmp, "t.c")
    with open(src, "w") as fh:
        fh.write("#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n"
                 "int main(int argc, char **argv) {\n    unsigned char vp_in[64] = {0};\n"
                 "    for (int i = 0; i + 1 < argc && i < 64; i++) vp_in[i] = (unsigned char)strtoul(argv[1 + i], 0, 16);\n"
                 f"    printf(\"%llu\\n\", (unsigned long long)({out[0][0]}));\n    return 0;\n}}\n")
    exe = os.path.join(tmp, "t")
    r = subprocess.run([cc, "-w", "-o", exe, src], capture_output=True, text=True)
    if r.returncode:
        return None, r.stderr[-400:], out
    got = []
    for poc in inputs:
        p = subprocess.run([exe] + [f"{b:02x}" for b in poc], capture_output=True, text=True)
        got.append(int(p.stdout.strip() or "-1"))
    return got, "", out


if cc:
    ins = [A_POC, bytes.fromhex("ffffff7f00000000100000000000000004000000"), bytes.fromhex("0a000000" + "00" * 16),
           bytes.fromhex("00000080" + "00" * 16)]
    got, errtext, ours = c_values(A_EXPR, A_RZ, A_N, ins)
    check("A task's offset compiles as C", got is not None, errtext)
    check("the C value equals the translator's on four inputs", got is not None and got == [v for _c, v in ours],
          (got, [v for _c, v in ours]))
    insb = [B_POC, bytes.fromhex("0100000001000000ff7f0000"), bytes.fromhex("0100000001000000ffffffff")]
    gotb, errb, oursb = c_values(B_EXPR, B_RZ, B_N, insb)
    check("A task's offset compiles as C", gotb is not None, errb)
    check("its C value equals the translator's on three inputs", gotb is not None and gotb == [v for _c, v in oursb],
          (gotb, [v for _c, v in oursb]))
    if rc:
        got2, err2, ours2 = c_values(C_EXPR, A_RZ, A_N, [A_POC, bytes.fromhex("07000000" + "00" * 16)])
        check("the Select rule's C compiles and agrees with the translator", got2 is not None and got2 == [v for _c, v in ours2], (got2, err2))
        check("its assume keeps the PoC and excludes the far input", got2 is not None and got2[0] < rc["limit"] <= got2[1], (got2, rc["limit"]))

print("ALL TESTS PASSED" if not fails else f"FAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
