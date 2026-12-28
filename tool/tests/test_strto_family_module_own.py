"""test_strto_family_module_own.py -- strtoll, strtoul and strtoull run as the module's own; a candidate-side stub is offered only
for a call out of the module, and may hold a pointer result.

A strtoll call on a local copy runs with its write of endp, not answered from the recording. The edit round
offers no stub for strncpy (shim.h's own) and accepts a pointer-typed result.
Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import from_task, own_edit                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("the shim table")
L = from_task.LIBC
check("strtoll, strtoul and strtoull are in the table", all(n in L for n in ("strtoll", "strtoul", "strtoull")))
order = sorted(L)
check("strtol's text (shim_digit) comes before theirs", all(order.index("strtol") < order.index(n)
                                                             for n in ("strtoll", "strtoul", "strtoull")))
check("each defines its own routine once", all(L[n].count(f"shim_{n}(") == 1 and "shim_digit(int c" not in L[n]
                                                for n in ("strtoll", "strtoul", "strtoull")))
check("the result types", L["strtoll"].startswith("static long long shim_strtoll(")
      and L["strtoul"].startswith("static unsigned long shim_strtoul(")
      and L["strtoull"].startswith("static unsigned long long shim_strtoull("))
cc = shutil.which("clang-14") or shutil.which("clang") or shutil.which("cc")
if cc:
    d = tempfile.mkdtemp(prefix="strto_family_module_own_")
    prog = ("#include <stdio.h>\n#include <stdlib.h>\n" + "".join(L[n] for n in ("strtol", "strtoll", "strtoul", "strtoull")) + r'''
int main(void)
{
    static const char *in[] = {"3", "-42x", "  17.5", "0x1Fz", "abc", "", "+9", "077", "123456789012", "-", "0x"};
    static const int base[] = {10, 10, 10, 0, 10, 10, 10, 0, 10, 10, 16};
    int bad = 0;
    for (unsigned i = 0; i < sizeof in / sizeof *in; i++) {
        char *e1, *e2;
        bad += shim_strtol(in[i], &e1, base[i]) != strtol(in[i], &e2, base[i]) || e1 != e2;
        bad += shim_strtoll(in[i], &e1, base[i]) != strtoll(in[i], &e2, base[i]) || e1 != e2;
        bad += shim_strtoul(in[i], &e1, base[i]) != strtoul(in[i], &e2, base[i]) || e1 != e2;
        bad += shim_strtoull(in[i], &e1, base[i]) != strtoull(in[i], &e2, base[i]) || e1 != e2;
        bad += shim_strtoll(in[i], 0, base[i]) != strtoll(in[i], 0, base[i]);
    }
    printf("%d\n", bad);
    return 0;
}
''')
    open(os.path.join(d, "t.c"), "w").write(prog)
    r = subprocess.run([cc, "-w", "-o", os.path.join(d, "t"), os.path.join(d, "t.c")], capture_output=True, text=True)
    check("the four routines compile together", r.returncode == 0, r.stderr[-400:])
    if r.returncode == 0:
        out = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True).stdout.strip()
        check("results and end pointers equal libc's on the sample", out == "0", out)
    shutil.rmtree(d)
else:
    print("  (no C compiler here: the compile check is skipped)")

print("what the module provides takes no stub")
SHIM = "#undef strncpy\n#define strncpy shim_strncpy\n#undef strndup\n#define strndup vp__own_strndup\n#define OTHER shim_x\n"
CAND = ("#define space_left(p, q) ((q) - (p))\nstatic int helper(int a)\n{\n    return a + 1;\n}\n"
        "int F(char *s)\n{\n    return helper(1) + ext_call(s);\n}\n")
mp = own_edit.module_provides(SHIM, CAND)
check("a routine shim.h redirects", "strncpy" in mp and "strndup" in mp and "OTHER" not in mp, sorted(mp))
check("a function the candidate's text defines", "helper" in mp and "F" in mp, sorted(mp))
check("a function-like macro of the candidate's text", "space_left" in mp, sorted(mp))
check("a call out of the module is not provided", "ext_call" not in mp and "strtoq" not in mp, sorted(mp))
check("no shim text, no candidate text", own_edit.module_provides("", "") == set() and own_edit.module_provides(None, None) == set())

print("the stub form")
W = tempfile.mkdtemp(prefix="strto_family_module_own_")
STUB = "char *ext_call(char *s)\n{\n    vp_hv_begin(VP_G2_K_ext_call);\n    %s\n    vp_hv_out(1, s, 4, 0, 0);\n    return r;\n}\n"
for form, ok in (("char *r = (char *)vp_hv_word(0);", True), ("char* r = (char *)vp_hv_word(0);", True),
                 ("char * r = (char*)vp_hv_word(0);", True), ("void **r = (void **)vp_hv_word(0);", True),
                 ("long r = (long)vp_hv_word(0);", True), ("unsigned long long r = vp_hv_word(0);", True),
                 ("char *r = s;", False), ("char *r = (char *)s;", False), ("char *other = (char *)vp_hv_word(0);", False)):
    p = own_edit.stub_problems("ext_call", STUB % form, {}, ["ext_call"], W)
    check(f"`{form}` is {'admitted' if ok else 'refused'}", (not p) == ok, p)
check("a stub for a name not offered is refused",
      bool(own_edit.stub_problems("strncpy", STUB.replace("ext_call", "strncpy") % "char *r = (char *)vp_hv_word(0);", {}, [], W)))
shutil.rmtree(W)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
