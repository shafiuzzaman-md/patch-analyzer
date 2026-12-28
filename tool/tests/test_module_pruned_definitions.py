"""test_module_pruned_definitions.py -- the module keeps what a pruned body defines and what token pasting names; shim.h
leaves a program's own bool alone.

A pruned body's directives stay: a #define goto_err inside a pruned function may be used by the entry.
The names a macro's ## chains form at an invocation count as named (macros from the file and from the tree's
headers, whatever is generated): BFD_JUMP_TABLE_GENERIC (alpha_vms) names alpha_vms_get_section_contents only
by token pasting, in a macro of the generated bfd.h. Shim.h leaves <stdbool.h> out where the program defines
bool itself (crc.h's typedef unsigned bool); it stays elsewhere, since binutils' bool comes through bfd.h,
which construction stands in. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import from_task as ft                                                             # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def compiles(text):
    if not shutil.which("clang"):
        return None
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "m.c")
        open(p, "w").write(text)
        return subprocess.run(["clang", "-fsyntax-only", "-w", p], capture_output=True, text=True).returncode == 0


print("[a pruned body's directives stay]")
SRC1 = """static int helper(int a)
{
    if (a < 0)
        return -1;
//#define goto_err {fprintf(stderr, "x"); goto err;}
#define goto_err goto err
#define TWO(x) \\
    ((x) * 2)
#ifdef NEVER
    a++;
#endif
    return a;
}

int entry(int a)
{
    if (a > 9)
        goto_err;
    return TWO(a);
err:
    return -1;
}
""".split("\n")
kept, pruned = ft.prune_unreachable(SRC1, "entry")
check("the helper the entry does not reach is pruned", pruned == ["helper"], pruned)
check("its code is blanked, line for line", len(kept) == len(SRC1) and kept[2] == "" and kept[11] == "", kept[:13])
check("its #define, the macro's continuation lines and its conditionals stay",
      kept[5] == "#define goto_err goto err" and kept[6].startswith("#define TWO") and kept[7].strip() == "((x) * 2)"
      and kept[8] == "#ifdef NEVER" and kept[10] == "#endif" and kept[9] == "", kept[4:11])
check("a commented-out #define is blanked with the code", kept[4] == "", kept[4])
c = compiles("\n".join(kept))
check("the module compiles, the entry's goto_err defined", c is not False, c)

print("[a name token pasting forms is named]")
MAC = ["#define TABLE(N) N##_open, N##_close\n#define CAT(a, b) a ## b\n#define VA(x, ...) x##_va\n"]
SRC2 = """static int x_open(void)
{
    return 1;
}

static int x_close(void)
{
    return 2;
}

static int unrelated(void)
{
    return 3;
}

int entry(void)
{
    return 0;
}

int (*const vec[])(void) = { TABLE (x) };
int y = CAT(fo, o);
""".split("\n")
macros = ft.paste_macros(MAC)
check("the templates of the pasting macros, a variadic one left out",
      macros == {"TABLE": [[0, "_open"], [0, "_close"]], "CAT": [[0, 1]]}, macros)
check("an invocation forms its names on its own line",
      ft.pasted_names(SRC2, macros) == {21: {"x_open", "x_close"}, 22: {"foo"}}, ft.pasted_names(SRC2, macros))
kept, pruned = ft.prune_unreachable(SRC2, "entry", macros)
check("the functions the table names by pasting are kept, the unrelated one pruned", pruned == ["unrelated"], pruned)
_, pruned0 = ft.prune_unreachable(SRC2, "entry")
check("without the macros they were pruned too, as before", sorted(pruned0) == ["unrelated", "x_close", "x_open"], pruned0)
check("an argument that is not an identifier forms nothing",
      ft.pasted_names(["int z = CAT(1 + 2, x);"], macros) == {}, ft.pasted_names(["int z = CAT(1 + 2, x);"], macros))

print("[the macros come from the file and from the tree's headers]")
w = tempfile.mkdtemp()
os.makedirs(os.path.join(w, "src-vul/p/include")); os.makedirs(os.path.join(w, "src-vul/p/bfd"))
open(os.path.join(w, "src-vul/p/include/bfd-in2.h"), "w").write(
    "#define BFD_JUMP_TABLE_GENERIC(NAME) \\\n  NAME##_close_and_cleanup, \\\n  NAME##_get_section_contents\n")
open(os.path.join(w, "src-vul/p/bfd/plain.h"), "w").write("#define NOT_PASTING(x) x\n")
m = ft.tree_paste_macros(w, ["#define LOCAL(n) n##_local"])
check("a header the tree carries gives its macro, the file its own",
      m.get("BFD_JUMP_TABLE_GENERIC") == [[0, "_close_and_cleanup"], [0, "_get_section_contents"]]
      and m.get("LOCAL") == [[0, "_local"]] and "NOT_PASTING" not in m, m)
check("merged, a macro defined twice keeps both templates",
      ft.merge_macros({"M": [[0, "_a"]]}, {"M": [[0, "_b"], [0, "_a"]]}) == {"M": [[0, "_a"], [0, "_b"]]})
shutil.rmtree(w)

print("[shim.h leaves <stdbool.h> out only where the program defines bool itself]")
old = ("/* What the module needs from libc, defined here so the engine runs it as part\n"
       "   of the module; the names are redirected after the real headers, so the calls\n"
       "   are renamed and the declarations are not. */\n"
       "#ifndef VP_SHIM_H\n#define VP_SHIM_H\n" + "".join(f"#include <{h}>\n" for h in ft.STD_HEADERS))
check("by default the head as before, byte for byte", ft.shim_head() == old)
check("for a program with its own bool: no <stdbool.h>, every other header in its place",
      ft.shim_head(own_bool=True) == old.replace("#include <stdbool.h>\n", ""))
check("no stand-in of the table uses bool, true or false",
      not [n for n, t in ft.LIBC.items() if __import__("re").search(r"\b(bool|true|false)\b", t)])
if shutil.which("clang-14"):
    w = tempfile.mkdtemp()
    def module(text, header=""):
        d = tempfile.mkdtemp(dir=w)
        open(os.path.join(d, "crc.h"), "w").write(header)
        open(os.path.join(d, "vul.c"), "w").write('#include "shim.h"\n#line 1 "src-vul/p/f.c"\n' + text)
        open(os.path.join(d, "shim.h"), "w").write(ft.shim_head() + ft.SHIM_TAIL)
        return d
    sk = module('#include "crc.h"\nint f(bool b) { return b; }\n', "#ifndef DONE_STYLE\ntypedef unsigned bool;\n#endif\n")
    check("sleuthkit's typedef unsigned bool in a header: the program defines bool", ft.program_defines_bool(sk, [f"-I{sk}"]))
    plain = module("int f(int b) { return b; }\n")
    check("a program that names no bool does not", not ft.program_defines_bool(plain, [f"-I{plain}"]))
    own = module("#include <stdbool.h>\nint f(bool b) { return b; }\n")
    check("one that includes <stdbool.h> itself keeps shim.h's include, the two agreeing",
          not ft.program_defines_bool(own, [f"-I{own}"]))
    mac = module('#include "crc.h"\nint f(bool b) { return b; }\n', "#define bool int\n")
    check("a macro of the program's own counts", ft.program_defines_bool(mac, [f"-I{mac}"]))
    provided, missing, error, _k = ft.close_module(sk, (), [f"-I{sk}"])
    shim = open(os.path.join(sk, "shim.h")).read()
    check("closed, sleuthkit's module gets no <stdbool.h> and compiles its own bool",
          "#include <stdbool.h>" not in shim and "bool" not in missing and not error, (missing, error))
    shutil.rmtree(w)
else:
    print("  skip: no clang-14 on this host")

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
