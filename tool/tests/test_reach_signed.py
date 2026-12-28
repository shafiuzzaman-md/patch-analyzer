"""test_reach_signed.py -- a reach range with a negative end is compared as the location's signed value at its width,
so [-1, 20] admits -1..20 and nothing else (unsigned bounds would make the range empty)."""
import os, sys, subprocess, tempfile, shutil
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "differential_analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "contract_synthesis"))
import own_edit

def admitted(cond, vals):
    cc = shutil.which("clang") or shutil.which("cc") or shutil.which("gcc")
    d = tempfile.mkdtemp()
    src = os.path.join(d, "t.c")
    body = "\n".join('  { uint64_t vp_v = %dULL; printf("%%d\\n", (int)(%s)); }' % (v & (2**64 - 1), cond) for v in vals)
    open(src, "w").write("#include <stdio.h>\n#include <stdint.h>\nint main(void){\n%s\nreturn 0;}\n" % body)
    subprocess.run([cc, src, "-o", os.path.join(d, "t")], check=True)
    out = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True, check=True).stdout.split()
    return [v for v, o in zip(vals, out) if o == "1"]

def main():
    # an int argument (width 4) held at -1, its value in a 64-bit word sign-extended or not
    c4 = own_edit.range_cond(-1, 20, -1, 4)
    got = admitted(c4, [-1, 0, 7, 20, 21, -2, 0xFFFFFFFF, 0x14, 0xFFFFFFFF00000014])
    # the int's low 32 bits decide: -1 and 20 in any 64-bit spelling are in, 21 and -2 are out
    assert set(got) == {-1, 0, 7, 20, 0xFFFFFFFF, 0x14, 0xFFFFFFFF00000014}, got
    # width 8
    c8 = own_edit.range_cond(-1, 20, -1, 8)
    got = admitted(c8, [-1, 0, 20, 21, -2])
    assert got == [-1, 0, 20], got
    # an unsigned range is unchanged
    assert own_edit.range_cond(3, 9, 5, 4) == "((vp_v >= 3ULL) & (vp_v <= 9ULL)) | (vp_v == 5ULL)"
    print("OK test_reach_signed")

if __name__ == "__main__":
    main()
