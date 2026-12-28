#!/usr/bin/env python3
"""A module that is a header is built from its includer (header_module.py): a toy
header that needs its includer's types and macros compiles with the prefix, and its lines stay the header's; of
two includers the linked one is chosen, the crash frame's unit first, and neither evidence ends with
MODULE_HEADER_INCLUDER_AMBIGUOUS (the boundary closure raises it); a conditional open at the #include keeps only
its branch; a header that compiles alone is left as it is. Needs clang-14 (host or image).
Ends with ALL TESTS PASSED."""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import header_module as H                                                 # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14")
    sys.exit(0)
tmp = tempfile.mkdtemp(prefix="vp_test_header_module_", dir=os.environ.get("TMPDIR"))
tree = os.path.join(tmp, "tree")


def put(rel, text):
    p = os.path.join(tree, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(text)


put("src-vul/proj/lib/types.h", "#ifndef TYPES_H\n#define TYPES_H\ntypedef struct thing { int n; } thing;\n#endif\n")
BODY = ("/* body.h: compiles only inside its includer */\n"       # 1
        "static int helper(thing *t) { return t->n * MODE; }\n"    # 2
        "\n"                                                        # 3
        "int F(thing *t)\n"                                         # 4
        "{\n"                                                       # 5
        "  int at = __LINE__;\n"                                    # 6
        "  return helper(t) + at;\n"                                # 7
        "}\n")
put("src-vul/proj/lib/body.h", BODY)
put("src-vul/proj/lib/unit_a.c", '#include "types.h"\n#define MODE 2\n#include "body.h"\nint a_only(void) { return 1; }\n')
put("src-vul/proj/lib/mid.c", '#include "types.h"\n#ifdef OTHER\n#define MODE 9\n#else\n#define MODE 3\n#include "body.h"\n#endif\n')
put("src-vul/proj/lib/unit_b.c", '#define B_SIDE 1\n#include "mid.c"\nint b_only(void) { return 2; }\n')


def target_dir(name, rel, body):
    td = os.path.join(tmp, name)
    os.makedirs(td)
    open(os.path.join(td, "shim.h"), "w").write("/* shim */\n")
    mod = f'/* toy, kept in place */\n#include "shim.h"\n#line 1 "{rel}"\n{body}'
    for f in ("vul.c", "noop.c", "cand_x.c"):
        open(os.path.join(td, f), "w").write(mod)
    open(os.path.join(td, "harness_note.c"), "w").write("/* not a module */\n")
    return td


rel = "src-vul/proj/lib/body.h"
td = target_dir("t1", rel, BODY)
flags = [f"-I{td}", f"-I{os.path.join(tree, 'src-vul/proj/lib')}"]
rc, err = H.compile_errors(flags, os.path.join(td, "vul.c"))
check("the toy header does not compile alone (no thing, no MODE)", rc != 0 and "thing" in err, err[-400:])
check("header_rel reads the module's header", H.header_rel(td) == rel, H.header_rel(td))
units = H.chains(tree, rel, ["src-vul/proj/lib"], scope="src-vul")
check("every unit that reaches the header is found with its shortest chain (a .c another .c includes is one too, "
      "as binutils' coff-i386.c)",
      sorted(units) == ["src-vul/proj/lib/mid.c", "src-vul/proj/lib/unit_a.c", "src-vul/proj/lib/unit_b.c"]
      and [f for f, _l in units["src-vul/proj/lib/unit_b.c"]] == ["src-vul/proj/lib/unit_b.c", "src-vul/proj/lib/mid.c", rel],
      units)

# choosing: the crash frame's unit first, then the one linked unit, else the named cause
u, how = H.choose(units, "src-vul/proj/lib/unit_b.c", {"unit_a"})
check("the crash frame's compile unit decides first", (u, how) == ("src-vul/proj/lib/unit_b.c", "debug_info"), (u, how))
u, how = H.choose(units, None, {"unit_b", "other"})
check("two includers, only one linked: the linked one", (u, how) == ("src-vul/proj/lib/unit_b.c", "link_set"), (u, how))
try:
    H.choose(units, None, None); amb = None
except H.Ambiguous as e:
    amb = str(e)
check("no evidence: Ambiguous, not a pick", amb and "no evidence" in amb, amb)
try:
    H.choose(units, None, {"unit_a", "unit_b"}); amb2 = None
except H.Ambiguous as e:
    amb2 = str(e)
check("both linked: Ambiguous", amb2 and "2 linked" in amb2, amb2)
lk = """0x00badeb1: DW_TAG_compile_unit
              DW_AT_producer	("clang version 15.0.0")
              DW_AT_name	("pe-i386.c")
              DW_AT_comp_dir	("/src/binutils-gdb/bfd")
"""
cu = H.cu_of(lk)
check("the compile unit read from llvm-dwarfdump --lookup, mapped onto the tree",
      cu == ("pe-i386.c", "/src/binutils-gdb/bfd") and H.src_to_tree(*cu) == "src-vul/binutils-gdb/bfd/pe-i386.c",
      cu)
fz, pc = H.fuzzer_and_pc("    #2 0x1628c21 in fill_comdat_hash /src/b/bfd/./coffcode.h:963:8\n"
                         "    #10 0x4e2368 in LLVMFuzzerTestOneInput /src/b/binutils/fuzz_dwarf.c:35:11\n", "fill_comdat_hash")
check("the fuzzer and F's pc from the ASan report", (fz, pc) == ("fuzz_dwarf", "0x1628c21"), (fz, pc))

# applying: the prefix, the module files, the record, the cflags
before = {f: open(os.path.join(td, f)).read() for f in ("vul.c", "noop.c", "cand_x.c", "harness_note.c")}
rec = H.apply(td, tree, units["src-vul/proj/lib/unit_b.c"], "link_set", {"link_set": "toy"})
pre = open(os.path.join(td, H.PREFIX)).read()
check("the conditional open at the #include keeps its branch only (MODE 3, not 9)",
      "#define MODE 3" in pre and "#define MODE 9" not in pre and "#ifdef OTHER" not in pre and "#else" not in pre, pre)
check("each chain file under its own #line", '#line 1 "src-vul/proj/lib/unit_b.c"' in pre
      and '#line 1 "src-vul/proj/lib/mid.c"' in pre, pre)
after = {f: open(os.path.join(td, f)).read() for f in before}
check("every module file includes the prefix first, before shim.h; the rest byte for byte",
      all(after[f] == before[f].replace('#include "shim.h"', H.INCLUDE_LINE + '\n#include "shim.h"', 1)
          for f in ("vul.c", "noop.c", "cand_x.c")) and after["harness_note.c"] == before["harness_note.c"])
rec2 = H.apply(td, tree, units["src-vul/proj/lib/unit_b.c"], "link_set", {"link_set": "toy"})
check("applying again changes nothing", open(os.path.join(td, "vul.c")).read() == after["vul.c"])
check("includer.json records the includer, the chain, how and the include dirs",
      rec["includer"] == "src-vul/proj/lib/unit_b.c" and rec["how"] == "link_set"
      and rec["include_dirs"] == ["src-vul/proj/lib"] and json.load(open(os.path.join(td, H.RECORD)))["status"] == "chosen",
      rec)
rc, err = H.compile_errors(flags, os.path.join(td, "vul.c"))
check("the module now compiles", rc == 0, err[-600:])
pp = subprocess.run(["clang-14", "-E", *flags, os.path.join(td, "vul.c")], capture_output=True, text=True).stdout
check("its lines stay the header's (__LINE__ in F is 6; the line markers name body.h)",
      "int at = 6;" in pp and f'"{rel}"' in pp, pp[-500:])

# the named cause
td3 = target_dir("t3", rel, BODY)
H.record_ambiguous(td3, rel, "2 includer(s) and no evidence picks one", {})
why = H.refusal(td3)
check("an unresolved includer gives MODULE_HEADER_INCLUDER_AMBIGUOUS", why and why.startswith(H.CAUSE), why)
import boundary, targetspec                                                     # noqa: E402
t3 = targetspec.Target(name="t3", function="F", ret="int", params=[("thing *", "t")], sink_arg=0, directory=td3,
                       headers=[], vulnerable="vul.c")
try:
    boundary.closure_text(t3); bwhy = None
except RuntimeError as e:
    bwhy = str(e)
check("the boundary closure raises it as its cause", bwhy and bwhy.startswith(H.CAUSE), bwhy)
import signals                                                                  # noqa: E402
check("the cause is a named engine signal", H.CAUSE in signals.ENGINE)

# a header that compiles alone is left as it is
SELF = "typedef struct { int v; } cls;\nint F(cls *c) { return c->v; }\n"
put("src-vul/proj/lib/selfcontained.h", SELF)
td4 = target_dir("t4", "src-vul/proj/lib/selfcontained.h", SELF)
rc4, _e = H.compile_errors([f"-I{td4}"], os.path.join(td4, "vul.c"))
check("a self-contained header compiles alone, so main leaves it (no includer.json, no prefix)",
      rc4 == 0 and not os.path.exists(os.path.join(td4, H.RECORD)) and not os.path.exists(os.path.join(td4, H.PREFIX)))

# targetspec carries the chain's directories
tt = targetspec.Target(name="t1", function="F", ret="int", params=[("thing *", "t")], sink_arg=0, directory=td,
                       headers=[], vulnerable="vul.c", source=tree, include_dirs=())
check("targetspec.cflags adds the chain's directories from includer.json",
      f"-I{os.path.join(tree, 'src-vul/proj/lib')}" in tt.cflags, tt.cflags)
check("generated headers: the chain's directory decides between several, else the only one",
      H.pick_generated(["/src/proj/lib/config.h", "/src/proj/other/config.h"], {"src-vul/proj/lib"}) == "/src/proj/lib/config.h"
      and H.pick_generated(["/src/proj/x/bfd.h"], {"src-vul/proj/lib"}) == "/src/proj/x/bfd.h"
      and H.pick_generated(["/src/a/c.h", "/src/b/c.h"], {"src-vul/proj/lib"}) is None)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
