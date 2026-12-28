#!/usr/bin/env python3
"""from_task reads a C definition as C code is written: the return type may sit on
the line above the name, the name may start at column 0, and C++ is refused as C++
rather than mangled into something that does not compile.
"""
import os, subprocess, sys, tempfile, shutil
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

def refused(fn, *args):
    try:
        fn(*args); return None
    except SystemExit as e:
        return str(e)

print("[definitions as C is written]")
src = """#include <stddef.h>
/* the GNU style: the type on its own line, the name at column 0 */
static void
ofpbuf_insert(struct ofpbuf *b, size_t offset, const void *data, size_t n)
{
    if (n) b->size += n;
}

MagickExport const char *
GetName(const char *s, size_t n)
{
    return s + n;
}
""".split("\n")
s, e, header = ft.enclosing_function(src, 6)
check("the header reaches back to the type line", header.startswith("static void"), repr(header[:40]))
check("and parses to the right return type", ft.parse_signature(header)[:2] == ("void", "ofpbuf_insert"), str(ft.parse_signature(header)[:2]))
check("a name at column 0 is found by name", ft.function_by_name(src, "ofpbuf_insert")[0] == 3, str(ft.function_by_name(src, "ofpbuf_insert")))
s2, e2, h2 = ft.function_by_name(src, "GetName")
check("a project export macro before the type stays in the header", ft.parse_signature(h2)[:2] == ("MagickExport const char *", "GetName"), str(ft.parse_signature(h2)[:2]))
check("a definition with no return type is refused, not read as int",
      "no return type" in (refused(ft.parse_signature, "foo(int *p, size_t n)") or ""))

print("\n[C++ is refused as C++]")
for h in ("int LibRaw_buffer_datastream::scanf_one(const char *fmt, void *val)",
          'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)',
          "static bool LoadTGA(QDataStream &s, const TgaHeader &tga, QImage &img)"):
    check(f"{h[:50]!r}", "C++" in (refused(ft.parse_signature, h) or ""))

print("\n[the module must compile, not merely name nothing undeclared]")
tmp = tempfile.mkdtemp(prefix="vp_ftu_")
try:
    with open(os.path.join(tmp, "vul.c"), "w") as fh:
        fh.write('#include "shim.h"\nint f(const char *p, unsigned n) { return p[n] +; }\n')
    provided, missing, error, _kinds = ft.close_module(tmp)
    check("a syntax error is a compile error the closing reports", error is not None and "error:" in error, str((provided, missing, error)))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n[definitions, prototypes and comments told apart]")
src = """/*
 * foo(bar) is documented in prose here, at column 0,
 * and nothing(here) is a definition.
 */
_Static_assert(sizeof(int) == 4, "int");
int f(int a,
      int b);

int f(int a, int b)
{
    return a + b;
}
BGD_DECLARE(void) gdImageX(gdImagePtr im, int /* the width */ w, unsigned char key[16], char buf[])
{
    (void)im; (void)w; (void)key; (void)buf;
}
""".split("\n")
check("a prototype spanning lines is not the definition", ft.function_by_name(src, "f")[0] == 9, str(ft.function_by_name(src, "f")))
check("prose in a block comment and _Static_assert are not the definition", ft.enclosing_function(src, 11)[0] == 9, str(ft.enclosing_function(src, 11)))
sig = ft.parse_signature(ft.function_by_name(src, "gdImageX")[2])
check("an export macro around the return type is read through", sig[:2] == ("void", "gdImageX"), str(sig))
check("a comment inside the parameter list is dropped and an array parameter is a pointer",
      sig[2] == [("gdImagePtr", "im"), ("int", "w"), ("unsigned char *", "key"), ("char *", "buf")], str(sig[2]))

print("\n[hunks that change no code are not the patch]")
diff = ft.parse_diff("""--- a/version.h
+++ b/version.h
@@ -1,2 +1,2 @@
 #define MagickLibVersion 0x262
-#define MagickLibVersionText "1.3.40"
+#define MagickLibVersionText "1.3.41"
--- a/render.c
+++ b/render.c
@@ -1,3 +1,4 @@
 /*
+ * Copyright 2026 Someone.
  * Comment only.
  */
@@ -10,3 +11,4 @@
 int f(int a)
 {
+    if (a < 0) return 0;
     return a;
 }
""")
check("a version stamp header changes no code", not ft.code_hunks(diff["version.h"]))
check("a comment-only hunk is dropped and the code hunk kept", len(ft.code_hunks(diff["render.c"])) == 1 and ft.code_hunks(diff["render.c"])[0][0] == 10, str(diff["render.c"]))
check("a removed dereference is code, not a comment", not ft.noise_hunk((1, [("-", "*p = 0;"), ("+", "*p = 1;")])))
lines = ["/* f: adds. */", "int f(int a)", "{", "    return a;", "}"]
mixed = (1, [(" ", "/* f: adds. */"), ("+", " * Documented. */"), (" ", "int f(int a)"), (" ", "{"), ("-", "    return a;"), ("+", "    return a + 1;"), (" ", "}")])
check("a comment added above the definition, in a hunk that also changes code, touches only the code", ft.changed_lines(lines, [mixed]) == {4}, str(ft.changed_lines(lines, [mixed])))
src2 = "GLOBAL(void)\njpeg_x(int a, char *b)\n{\n    (void)a; (void)b;\n}\n".split("\n")
h2 = ft.function_by_name(src2, "jpeg_x")[2]
check("a macro around the type on its own line, the name on the next, is one header",
      ft.parse_signature(h2)[:2] == ("void", "jpeg_x") and ft.export_macro(h2) == "GLOBAL", str((h2, ft.export_macro(h2))))

print("\n[what the entry cannot reach is blanked, line for line]")
src = """#include <stdio.h>
static int
helper(int x)
{
    return x + 1;
}
static void
unrelated(FILE *f)
{
    fprintf(f, "x");
}
int
entry(const char *s)
{
    return helper(s[0]);
}
int (*table)(int) = helper;
/* unrelated(f) is described here, and "unrelated" is a string elsewhere. */
""".split("\n")
kept, pruned = ft.prune_unreachable(src, "entry")
check("a GNU-style file is read: the helper the entry calls stays, the unrelated function goes",
      pruned == ["unrelated"] and "fprintf" not in "\n".join(kept) and "return x + 1;" in "\n".join(kept), str((pruned, kept)))
check("blanking keeps every line number", len(kept) == len(src) and kept.index("entry(const char *s)") == src.index("entry(const char *s)"))
kept2, pruned2 = ft.prune_unreachable(src, "unrelated")
check("a function named in a file-scope table is kept, as its address may be taken", "helper" not in pruned2 and pruned2 == ["entry"], str(pruned2))

print("\n[a file-scope macro call is no definition, and a #define in a body does not end it]")
# a macro call at file scope before #defines, then a function whose
# #define has a '}' and calls at column 0 on its continuation lines
src = """#define LOG(...) printf (__VA_ARGS__)
static int
unused (int x)
{
  return x;
}
DIAG_IGNORE (-Wredundant-decls)
#define DECL(t) extern int t (void);
#include "objects.inc"
DIAG_RESTORE

static int
section (int num)
{
#define PREP(t)                \\
  if (!num)                    \\
    {                          \\
      num = t ();              \\
}                              \\
LOG ("ctrl %d", num);          \\
if (num < 0)                   \\
  return -1;
  PREP (count)
  return num;
}
int
entry (int n)
{
  return section (n);
}
""".split("\n")
defs = ft.definitions(src)
check("the macro call is no definition, and the function after it is read whole",
      defs == [("unused", 2, 6), ("section", 12, 25), ("entry", 26, 30)], str(defs))
check("a line after the #define is in that function, under its own header",
      ft.enclosing_function(src, 23) == ft.function_by_name(src, "section") == (12, 25, "static int\nsection (int num)"),
      str((ft.enclosing_function(src, 23), ft.function_by_name(src, "section"))))
kept, pruned = ft.prune_unreachable(src, "entry")
blanked = [i for i, (a, b) in enumerate(zip(src, kept), 1) if a != b]
check("only the unreachable function is blanked, whole, and no part of a body is left at file scope",
      pruned == ["unused"] and blanked == list(range(2, 7)), str((pruned, blanked)))
# a file-scope #define with such a '}', after a one-line definition, changes no reading after it
src = """static inline int one (int v) { return v + 1; }
#define BLOCK(x) \\
{ \\
  (x); \\
}\\
  /* end */
int
kr (num, s)
int num;
char *s;\t/* the string (or NULL) */
{
  return one (num) + (s != 0);
}
""".split("\n")
check("a definition after a file-scope #define is read as before, K&R parameters and all",
      ft.function_by_name(src, "kr") == (7, 13, "int\nkr (num, s)") and ("kr", 7, 13) in ft.definitions(src),
      str((ft.function_by_name(src, "kr"), ft.definitions(src))))

print("\n[a header the tree lacks is stood in, by the tool's own where it knows the library]")
tmp = tempfile.mkdtemp(prefix="vp_ftu_")
try:
    os.makedirs(os.path.join(tmp, "tree", "inc")); os.makedirs(os.path.join(tmp, "t"))
    with open(os.path.join(tmp, "tree", "inc", "own.h"), "w") as fh:
        fh.write("typedef int own_t;\n")
    with open(os.path.join(tmp, "t", "shim.h"), "w") as fh:
        fh.write("")
    with open(os.path.join(tmp, "t", "vul.c"), "w") as fh:
        fh.write('#include "shim.h"\n#include <glib.h>\n#include "own.h"\n#include "nowhere/cfg.h"\nguint8 f(own_t x) { return (guint8)x; }\n')
    dirs, stood = ft.resolve_includes(os.path.join(tmp, "t"), os.path.join(tmp, "tree"), ".")
    check("the tree's header directory is found and the others stood in", dirs == [".", "inc"] and sorted(stood) == ["glib.h", "nowhere/cfg.h"], str((dirs, stood)))
    check("the GLib stand-in is the tool's, the unknown header an empty one",
          "typedef uint8_t guint8" in open(os.path.join(tmp, "t", "stubs", "glib.h")).read()
          and "stood in by from_task" in open(os.path.join(tmp, "t", "stubs", "nowhere", "cfg.h")).read())
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n[the module's whole need is discovered, and only its need]")
tmp = tempfile.mkdtemp(prefix="vp_ftu_")
try:
    calls = "".join(f"    n += f{i:02d}(n);\n" for i in range(1, 26))
    with open(os.path.join(tmp, "vul.c"), "w") as fh:
        fh.write('#include "shim.h"\nint g(const char *s, size_t n)\n{\n    FOO *const cm = bar(s);\n    bool ok = true;\n'
                 + calls + '    return cm ? (int)strlen(s) + n : 0;\n}\n')
    provided, missing, error, _kinds = ft.close_module(tmp)
    check("all twenty-five callees are reported, beyond a compiler's first page", all(f"f{i:02d}" in missing for i in range(1, 26)), str(missing))
    check("the unknown type and its producer are reported, the variable it declares is not",
          "FOO" in missing and "bar" in missing and "cm" not in missing, str(missing))
    check("a standard type needs no stand-in and libc is stood in whole", "bool" not in missing and "true" not in missing and "strlen" in provided and "strlen" not in missing, str((provided, missing)))
    with open(os.path.join(tmp, "vul.c"), "w") as fh:
        fh.write('#include "shim.h"\nint h(int *item _U_, int n)\n{\n    return n + qux();\n}\n')
    provided, missing, error, _kinds = ft.close_module(tmp)
    check("a syntax error beside missing names is reported, not hidden", error is not None and "error" in error and "qux" in missing, str((missing, error)))
    with open(os.path.join(tmp, "vul.c"), "w") as fh:
        fh.write('#include "shim.h"\nGLOBAL(int)\nk(int n)\n{\n    return n;\n}\n')
    provided, missing, error, _kinds = ft.close_module(tmp, ["#define GLOBAL(t) t"])
    check("an export macro around the type is defined as the identity", not missing and error is None, str((missing, error)))
    # the agent's closure.h includes shim.h, which includes it
    with open(os.path.join(tmp, "closure.h"), "w") as fh:
        fh.write('#include "shim.h"\nstatic int vp_twice(int n) { return 2 * atoi("1") * n; }\n')
    with open(os.path.join(tmp, "vul.c"), "w") as fh:
        fh.write('#include "shim.h"\nint k(int n) { return vp_twice(n); }\n')
    r = subprocess.run(["clang-14", "-fsyntax-only", f"-I{tmp}", os.path.join(tmp, "vul.c")],
                       capture_output=True, text=True)
    check("a closure that includes shim.h back compiles (no shim_ routine redefined)",
          r.returncode == 0, r.stderr[-300:])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n[the crashing input faults where the report says it does]")
tmp = tempfile.mkdtemp(prefix="vp_ftu_")
try:
    with open(os.path.join(tmp, "shim.h"), "w") as fh:
        fh.write("")
    # line 103 reads past the object when no byte is zero; line 105 reads before it when the first is
    module = ('#include "shim.h"\n#line 100 "x.c"\nint f(const char *s)\n{\n    int n = 0;\n'
              '    while (s[n])\n        n++;\n    return s[n - 1];\n}\n')
    params = [("const char *", "s")]
    found, elsewhere = ft.find_poc(tmp, "int", "f", params, 0, None, module, "x.c", at_line=105, lengths=(2,))
    check("the read before the object is found when the report puts it there",
          found.get(2, "").startswith("00"), str((found, elsewhere)))
    found, elsewhere = ft.find_poc(tmp, "int", "f", params, 0, None, module, "x.c", at_line=103, lengths=(2,))
    check("the read past the object is found when the report puts it there",
          2 in found and "00" not in (found[2][:2], found[2][2:]), str((found, elsewhere)))
    found, elsewhere = ft.find_poc(tmp, "int", "f", params, 0, None, module, "x.c", at_line=104, lengths=(2,))
    check("a line with no read gets no input, and where the faults were is reported",
          2 not in found and elsewhere.get(2, ("", 0))[1] == 103, str((found, elsewhere)))
    found, elsewhere = ft.find_poc(tmp, "int", "f", params, 0, None, module, "x.c", at_line=None, lengths=(2,))
    check("with no line to match, the first fault is taken", 2 in found, str((found, elsewhere)))
    # every input reads past here, terminated or not; a C string's input is a terminated one
    module = '#include "shim.h"\n#line 100 "x.c"\nint g(const char *s)\n{\n    return s[2];\n}\n'
    found, _ = ft.find_poc(tmp, "int", "g", params, 0, None, module, "x.c", at_line=102, lengths=(2,), string=True)
    check("for a C string the crashing input is a terminated string", "00" in (found.get(2, "")[:2], found.get(2, "")[2:]), str(found))
    found, _ = ft.find_poc(tmp, "int", "g", params, 0, None, module, "x.c", at_line=102, lengths=(2,))
    check("for a buffer it is whichever faults first", 2 in found and "00" not in (found[2][:2], found[2][2:]), str(found))
    check("a char pointer with no length is a C string, a buffer with a length is not",
          ft.is_string([("const char *", "s")], 0, None) and ft.is_string([("char *", "s")], 0, None)
          and not ft.is_string([("const char *", "s"), ("size_t", "n")], 0, 1) and not ft.is_string([("unsigned char *", "p")], 0, None))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n[the function's type as the engine's units name it: typedefs unfolded, tags declared]")
sys.path.insert(0, L.COMMON if hasattr(L, "COMMON") else os.path.join(os.path.dirname(HERE), "common"))
import targetspec, replaygen, contract as contract_mod                             # noqa: E402
tmp = tempfile.mkdtemp(prefix="vp_ftu_")
try:
    tdir, inc = os.path.join(tmp, "t"), os.path.join(tmp, "tree", "inc")
    os.makedirs(tdir); os.makedirs(inc)
    with open(os.path.join(inc, "types.h"), "w") as fh:
        fh.write("typedef int gboolean; typedef int gint; typedef unsigned char guint8;\n"
                 "struct tvbuff { int len; }; typedef struct tvbuff tvbuff_t;\n"
                 "typedef struct { int a; } anon_t; typedef enum { KA, KB } kind_t; enum named { NX };\n"
                 "typedef void (*cb_t)(int, anon_t *);\n")
    cflags = [f"-I{tdir}", f"-I{inc}"]

    def module(defn):
        with open(os.path.join(tdir, "vul.c"), "w") as fh:
            fh.write('#include "shim.h"\n#include "types.h"\n#line 1 "m.c"\n' + defn + "\n")
        ft.close_module(tdir, [], cflags)

    module("gboolean f(tvbuff_t *tvb, gint n, guint8 *s) { return s[n] && tvb->len; }")
    sig = ft.canonical_signature(tdir, cflags, "f", [("tvbuff_t *", "tvb"), ("gint", "n"), ("guint8 *", "s")], "m.c", 1, 1)
    check("glib's typedefs unfold to what shim.h can name", sig and sig["ret"] == "int"
          and sig["params"] == [("struct tvbuff *", "tvb"), ("int", "n"), ("unsigned char *", "s")], str(sig))
    check("the tag is declared, and the type being the module's own, so is the function",
          sig and sig["tags"] == ["struct tvbuff;"] and sig["verbatim"], str(sig))
    check("both land in shim.h before the closure, the module compiling with them",
          ft.declare_types(tdir, sig["tags"], "int f(struct tvbuff *, int, unsigned char *);", cflags) == "all")
    shim = open(os.path.join(tdir, "shim.h")).read()
    check("in that order", shim.index("struct tvbuff;") < shim.index("int f(struct tvbuff *") < shim.index('#include "closure.h"'))
    r = subprocess.run(["clang-14", "-fsyntax-only", "-w", *cflags, os.path.join(tdir, "vul.c")], capture_output=True, text=True)
    check("and the module still compiles with them", r.returncode == 0, r.stderr[-300:])
    check("a declaration the module cannot take is left out, the function before the tags",
          ft.declare_types(tdir, sig["tags"], "long f(void);", cflags) == "tags" and "long f(void)" not in open(os.path.join(tdir, "shim.h")).read())
    t = targetspec._from_dict({"name": "t", "function": "f", "ret": sig["ret"], "params": [[a, "a_" + b] for a, b in sig["params"]],
                               "sink_arg": 2, "dir": "t", "headers": ["shim.h"], "runtime": "object-gated"}, tmp)
    for name, text, defs in (("the probe's stand-in", contract_mod.stub_source(t), []),
                             ("the replay's forwarder", replaygen.generate_sink(t), ["-DVP_SINK_OBJECT=1", "-DVP_N=2", "-DVP_RZ=8"])):
        src = os.path.join(tmp, "unit.c")
        with open(src, "w") as fh:
            fh.write(text)
        r = subprocess.run(["clang-14", "-fsyntax-only", "-w", *defs, f"-I{L.RUNTIME}", f"-I{L.klee_include()}", f"-I{L.CONTRACT_SYNTHESIS}",
                            f"-I{tdir}", src], capture_output=True, text=True)
        check(f"{name} compiles with shim.h alone, no header of the tree", r.returncode == 0, r.stderr[-300:])

    module("anon_t *g(anon_t *a, kind_t k, enum named e, cb_t cb) { return a; }")
    sig = ft.canonical_signature(tdir, cflags, "g", [("anon_t *", "a"), ("kind_t", "k"), ("enum named", "e"), ("cb_t", "cb")], "m.c", 1, 1)
    check("an unnamed aggregate behind a pointer gets a private tag, an enum is its integer",
          sig and sig["ret"] == "struct vp__anon_t *" and sig["params"] == [("struct vp__anon_t *", "a"), ("int", "k"), ("int", "e"),
                                                                            ("void (*)(int, struct vp__anon_t *)", "cb")], str(sig))
    check("and the type is then not the module's own", sig and not sig["verbatim"] and "struct vp__anon_t;" in sig["tags"], str(sig))
    check("a pointer to a function is declared around its name", targetspec.declare(sig["params"][3][0], "a_cb") == "void (*a_cb)(int, struct vp__anon_t *)")

    module("#include <stdarg.h>\nint va(int n, va_list ap, va_list *pp) { return n; }")
    sig = ft.canonical_signature(tdir, cflags, "va", [("int", "n"), ("va_list", "ap"), ("va_list *", "pp")], "m.c", 2, 2)
    check("a va_list is the builtin, no tag of the tree's", sig and sig["params"][1:] == [("__builtin_va_list", "ap"), ("__builtin_va_list *", "pp")]
          and sig["tags"] == [] and sig["verbatim"], str(sig))
    check("and the module takes its declaration", ft.declare_types(tdir, [], "int va(int, __builtin_va_list, __builtin_va_list *);", cflags) == "all")

    module("int h(anon_t v) { return v.a; }")
    check("an unnamed aggregate by value is refused, its layout not being nameable",
          "by value" in (refused(ft.canonical_signature, tdir, cflags, "h", [("anon_t", "v")], "m.c", 1, 1) or ""))
    module("int k(unk_t *u) { return 0; }")
    check("a type the tree lacks keeps the written name, the closure's to supply",
          ft.canonical_signature(tdir, cflags, "k", [("unk_t *", "u")], "m.c", 1, 1) is None)

    lines = ["static int f(int a);", "static int g(int a) { return a; }", "static int q = 0;", "int f(int a)", "{", "    return g(a) + q;", "}"]
    check("a static prototype of the function is found, a definition or a variable is not", ft.prototypes(lines, "f") == [0] and ft.prototypes(lines, "g") == [])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n[the reported object, and whether an N-byte domain can stand for it]")
STACK = ("==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f03fa024820\nWRITE of size 1 at 0x7f03fa024820 thread T0\n"
         "    #0 0x5 in get_next_item /src/x/packet-xcsl.c:122:14\n"
         "Address 0x7f03fa024820 is located in stack of thread T0 at offset 4128 in frame\n    #0 0x4 in dissect_xcsl_tcp /src/x/packet-xcsl.c:135\n"
         "  This frame has 2 object(s):\n    [32, 4128) 'str.i' (line 139) <== Memory access at offset 4128 overflows this variable\n    [4256, 4257) 'result.i' (line 140)\n")
HEAP = "READ of size 4 at 0x625000002100 thread T0\n0x625000002100 is located 0 bytes to the right of 4096-byte region [0x625000001100,0x625000002100)\n"
GLOBAL = "READ of size 1 at 0x1 thread T0\n0x1 is located 0 bytes to the right of global variable 'tab' defined in 'a.c:12:5' (0x0) of size 64\n"
o = ft.reported_object(STACK)
check("a stack object is read off the frame, size, name and function",
      o == {"kind": "stack", "size": 4096, "name": "str", "line": 139,
            "frame": "dissect_xcsl_tcp", "at": None}, str(o))
check("a heap region is its size",
      ft.reported_object(HEAP) == {"kind": "heap", "size": 4096, "name": None, "line": None,
                                   "frame": None, "at": {"bytes": 0, "side": "right"}})
check("a global its name and size", ft.reported_object(GLOBAL)["kind"] == "global" and ft.reported_object(GLOBAL)["size"] == 64)
GLOBAL2 = ("READ of size 1 at 0x5cbb21 thread T0\n0x5cbb21 is located 31 bytes to the left of global variable "
           "'<string literal>' defined in 'b.c:272:9' (0x5cbb40) of size 69\n0x5cbb21 is located 0 bytes to the right "
           "of global variable '<string literal>' defined in 'b.c:71:17' (0x5cbb20) of size 1\n")
o = ft.reported_object(GLOBAL2)
check("of two neighbouring globals the nearer is the object", o["size"] == 1 and o["frame"] == "b.c:71:17"
      and o["at"] == {"bytes": 0, "side": "right"}, str(o))
_LEFT = "READ of size 1 at 0x616000000c7f thread T0\n0x616000000c7f is located 1 bytes to the left of 601-byte region [0x616000000c80,0x616000000ed9)\n"
check("and where the access landed is kept, since that is what the crash needs",
      ft.reported_object(_LEFT)["at"] == {"bytes": 1, "side": "left"}, str(ft.reported_object(_LEFT)))
check("a report that does not say leaves it unsaid", ft.access_at("nothing of the sort") is None)
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import synthesize                       # noqa: E402
_DEFAULT = object()


def _sized(env, obj=_DEFAULT):
    """A target carrying the report's object and whatever the engine derived for it.
    Passing None means the report named no object, which is not the same as omitting it."""
    return targetspec._from_dict({"name": "s", "function": "f", "ret": "int", "params": [], "sink_arg": 0,
                                  "dir": "s", "environment": env,
                                  "report": {"object": ft.reported_object(STACK) if obj is _DEFAULT else obj}}, "/tmp")
check("a 4096-byte stack object is sized from the report even with no derivation, and the "
      "input is then its first bytes",
      synthesize.object_fits(_sized({}), 2) is None and _sized({}).sink_bytes(2) == 4096,
      str(_sized({}).sink_bytes(2)))
check("an object the report leaves unsized is still refused, since nothing fixes its size",
      "whose size the report does not give" in
      (synthesize.object_fits(_sized({}, {"kind": "stack", "name": "q", "size": None}), 2) or ""))
check("but where the engine derived the environment it sizes the object from the report, "
      "so the input having its own length is not a refusal",
      synthesize.object_fits(_sized({"status": "READY", "domain": {"n": 13, "sink_is_input": False},
                                     "sink": {"size": 4096}}), 13) is None)
check("and a derivation whose object is the input is not one either",
      synthesize.object_fits(_sized({"status": "READY", "domain": {"n": 4096, "sink_is_input": True},
                                     "sink": {"size": 4096}}), 4096) is None)
check("it can for the object of its own size, and for a heap object of any size",
      synthesize.object_fits(_sized({}), 4096) is None
      and synthesize.object_fits(_sized({}, ft.reported_object(HEAP)), 2) is None
      and synthesize.object_fits(_sized({}, None), 2) is None)

print("\n[a pointer written as a typedef is still a pointer]")
_td = _tf.mkdtemp(prefix="vp_td_") if False else tempfile.mkdtemp(prefix="vp_td_")
try:
    open(os.path.join(_td, "shim.h"), "w").write("")
    open(os.path.join(_td, "vul.c"), "w").write(
        "struct _reader; typedef struct _reader *readerPtr;\n"
        "typedef int count_t; typedef struct { int a; } agg_t; typedef agg_t *aggp_t;\n"
        "int f(readerPtr r, count_t n) { (void)r; return n; }\n")
    _fl = ["-I" + _td]
    check("a pointer typedef unfolds to a pointer",
          ft.canonical_type(_td, _fl, "readerPtr") == "struct _reader *")
    check("so does one whose target is an aggregate",
          ft.canonical_type(_td, _fl, "aggp_t") == "agg_t *")
    check("a scalar typedef unfolds to its integer, and is still not a pointer",
          ft.canonical_type(_td, _fl, "count_t") == "int")
    check("an aggregate stays an aggregate", ft.canonical_type(_td, _fl, "agg_t") == "agg_t")
    check("a written pointer is returned untouched, without asking",
          ft.canonical_type(_td, _fl, "char *") == "char *")
    _p = [(ft.canonical_type(_td, _fl, t), n) for t, n in (("readerPtr", "r"), ("count_t", "n"))]
    check("and the bound is declared on it, where before there was no pointer to find",
          ft.pick_sink(_p)[0] == 0 and ft.pick_sink([("readerPtr", "r"), ("count_t", "n")])[0] == -1)
finally:
    shutil.rmtree(_td, ignore_errors=True)

print("\n[the object's size and the domain are different questions]")
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import oracle as _O
_REP = {"kind": "heap-buffer-overflow", "access": "READ of size 1",
        "object": {"kind": "heap", "size": 130, "name": None, "line": None, "frame": None}}


def _sl(**over):
    base = {"sink": {"origin": {"kind": "param", "index": 0, "name": "base"}, "index_params": [],
                     "index_constants": [], "index_loop": False},
            "access": {"line": 92, "kind": "load", "write": False},
            "input": {"calls": [], "loads_through": []}, "length": [], "guards": [],
            "params": ["%0", "%1", "%2"], "param_names": ["base", "limit", "index"]}
    base["sink"].update(over.pop("sink", {}))
    base.update(over)
    return base


_d = _O.domain(_REP, _sl(sink={"index_params": ["%2"]}))
check("where an argument drives the index, the domain is that argument, not the object",
      _d["status"] == _O.READY and _d["n"] == 4 and not _d["sink_is_input"], str(_d.get("n")))
check("and the reason says the object's own bytes do not decide where it reads",
      "do not decide where it reads" in _d["reason"] and "index" in _d["reason"])
# walking the object's own bytes means the slice saw values loaded through it; without
# that the loop is walked by something else and the object's content decides nothing
_THRU = {"calls": [], "loads_through": [{"kind": "param", "index": 0, "name": "base"}]}
_w = _O.domain(_REP, _sl(sink={"index_loop": True}, input=_THRU))
check("where the access walks the object's own bytes, the object is still the input",
      _w["status"] == _O.READY and _w["n"] == 130 and _w["sink_is_input"], str(_w.get("n")))
# a loop whose trip count is a length argument, nothing read out of
# the object, so the input is not the object's bytes.
_inert = _sl(sink={"index_loop": True}, length=[{"kind": "param", "index": 1, "name": "len"}])
_l = _O.domain(_REP, _inert, types=["const void *", "unsigned long", "unsigned int"])
check("a loop no byte of the object drives takes the length argument instead",
      _l["status"] == _O.READY and _l["n"] == 8 and not _l["sink_is_input"], str(_l.get("n")))
check("and the reason says the object's bytes decide nothing",
      "nothing is read out of that object" in _l["reason"], _l["reason"][:90])
check("the object keeps the size the report gave it",
      _l.get("object_bytes") == 130, str(_l.get("object_bytes")))
check("a report whose class could not be read is refused, not taken for a spatial overflow",
      _O.sink({"kind": "", "access": "READ of size 1", "object": {"kind": "heap", "size": 8}},
              _sl())["status"] == _O.UNKNOWN)
check("and the checker holds the reported object at its reported size either way",
      _O.checker(_REP, _sl(sink={"index_params": ["%2"]}))["size"] == 130
      and _O.checker(_REP, _sl(sink={"index_loop": True}))["size"] == 130)

print("\n[a pointer argument decides nothing by its value]")
# strlen(s) and then s[n - 1]: the index mentions the pointer the object comes from, but
# what it reads is decided by the object's own bytes, which the slice saw loaded through it.
_STR = _sl(sink={"index_params": ["%0"], "index_constants": [1]},
           input={"calls": ["strlen"], "loads_through": [{"kind": "param", "index": 0, "name": "base"}]})
_p = _O.domain(_REP, _STR, types=["const char *", "unsigned long", "int"])
check("a pointer driver sends the domain back to the object it addresses",
      _p["status"] == _O.READY and _p["n"] == 130 and _p["sink_is_input"], str(_p.get("n")))
check("and the reason says the bytes the object holds decide it",
      "the bytes the object holds" in _p["reason"], _p["reason"][:90])
check("the same holds with no types, on what the slice alone saw",
      _O.domain(_REP, _STR)["n"] == 130 and _O.domain(_REP, _STR)["sink_is_input"])
_q = _O.domain(_REP, _sl(sink={"index_params": ["%1"]}), types=["char *", "unsigned long", "int"])
check("a scalar argument still drives the index, and is still the domain",
      _q["status"] == _O.READY and not _q["sink_is_input"], str(_q.get("n")))

print("\n[the domain is as wide as the arguments are, not four bytes each]")
_two = _sl(sink={"index_params": ["%1", "%2"]})
check("two unsigned shorts are four bytes, not eight",
      _O.domain(_REP, _two, types=["char *", "unsigned short", "unsigned short"])["n"] == 4)
check("two unsigned longs are sixteen, not eight",
      _O.domain(_REP, _two, types=["char *", "unsigned long", "unsigned long"])["n"] == 16)
check("an unsigned int is four, and the width is recorded as read",
      _O.domain(_REP, _sl(sink={"index_params": ["%2"]}), types=["char *", "long", "unsigned int"])["n"] == 4
      and _O.domain(_REP, _sl(sink={"index_params": ["%2"]}), types=["char *", "long", "unsigned int"])["width_read"])
_u = _O.domain(_REP, _sl(sink={"index_params": ["%2"]}), types=["char *", "long", "my_index_t"])
check("a type it cannot size still gives a number, and says the number was assumed",
      _u["n"] == _O.ASSUMED_WIDTH and not _u["width_read"], str(_u.get("n")))

print("\n[the replay's configuration survives the bug it is replaying]")
# A write past the object can land anywhere, the engine's own state included, so the run
# after it must not inherit a cleared configuration.
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import replaygen as _rg                # noqa: E402
_src = _rg.generate_sink(targetspec.load_targets()[os.environ["VP_TARGET"]])
_run = _src[_src.index("static int vp_run(int mode)"):]
_run = _run[:_run.index("\n}")]
check("the replay configures the engine inside every run, not once at startup",
      "vp_sink_configure(VP_S, VP_RZ)" in _run, _run[:200])
check("and it does so after the reset that clears the run before",
      _run.index("vp_sink_reset()") < _run.index("vp_sink_configure(VP_S, VP_RZ)"))

print("\n[the five ways a run stopped with a traceback instead of an outcome]")
check("an ascending candidate is bytes at any length, not just under 256",
      len(ft.candidates(1024)[4]) == 1024 and max(ft.candidates(1024)[4]) < 256)
sys.path.insert(0, os.path.dirname(HERE))
from agent import claude_cli as _cc                                               # noqa: E402
_cmd = _cc.claude_argv("x" * 200000)
check("a prompt too large for argv is not in argv", max(len(a) for a in _cmd) < 1000,
      str(max(len(a) for a in _cmd)))
check("and the command still names the CLI and its flags",
      _cmd[0] == "claude" and "-p" in _cmd)
import signals as _SIG                                                            # noqa: E402
check("a signal the agent cannot read is known to be one",
      not _SIG.agent_visible("ACCESS_NOT_CHECKABLE") and _SIG.agent_visible("BUILD_FAILED"))
check("and the loop ends on it rather than handing it to the proposer",
      "not SIG.agent_visible(signal)" in open(L.script("synthesize.py")).read())
check("a declaration probe that dies is raised as a build error the round can report",
      "the harness's setup did not complete" in open(L.script("contract.py")).read())

print("\n[a run says which program it was about]")
sys.path.insert(0, os.path.dirname(HERE)); import record_run as _rr              # noqa: E402
_t = targetspec._from_dict({"name": "p", "function": "f", "ret": "int", "params": [], "sink_arg": 0,
                            "dir": "p", "source_file": "src-vul/fluent-bit/src/flb_utils.c"}, "/tmp")
check("a target carries the file it came from", _t.source_file.endswith("flb_utils.c"), _t.source_file)
check("and the run names the project from it",
      _rr.vulnerability_facts(_t)["project"] == "fluent-bit",
      str(_rr.vulnerability_facts(_t)["project"]))
check("a target with no file names no project",
      _rr.vulnerability_facts(targetspec._from_dict(
          {"name": "q", "function": "f", "ret": "int", "params": [], "sink_arg": 0, "dir": "q"},
          "/tmp"))["project"] == "")

print("\n[a domain narrowed to one input says nothing]")
_C = {"coverage": {"blocks": 1, "reached": 1, "fraction": 1.0},
      "observation": {"bytes": [8], "source": "undo log write set"},
      "violation": {"present": True, "paths": 1, "witness": [0, 0]},
      "poc": {"bytes": [0, 0], "in_domain": True, "faulted": True, "declared": True,
              "checks_in_function": 1, "excluded_by_assume": False},
      "bound_validation": {"replayed": 256, "fires_on": 256, "declared_span": 1,
                           "object_bytes": 1, "missed": 0, "spurious": 0,
                           "first_missed": [], "first_spurious": []},
      "harness_unsound": False, "admitted": True, "function": "f",
      "domain": {"space": 256, "inputs": 256, "paths": 1, "queries": 9,
                 "exploration_completed": True, "reasons": [], "excluded": 0}}


def _with(inputs):
    return dict(_C, domain=dict(_C["domain"], inputs=inputs, excluded=_C["domain"]["space"] - inputs))


check("a harness that admits the whole domain stands", synthesize.diagnose_contract(_with(256))[0] is None)
check("one that admits two of it stands too", synthesize.diagnose_contract(_with(2))[0] is None)
_n = synthesize.diagnose_contract(_with(1))
check("one that admits a single input is refused as a narrow domain",
      _n[0] == "NARROW_DOMAIN", str(_n))
check("and the reason says why one input is not a domain",
      "returns a constant" in _n[1], _n[1])
_low = dict(_C, coverage={"blocks": 91, "reached": 15, "fraction": 0.165})
check("low block coverage is reported, not refused",
      synthesize.diagnose_contract(_low)[0] is None, str(synthesize.diagnose_contract(_low)))

print("\n[the run takes the derived length, not a fixed default]")
import contract as contract_mod                                                    # noqa: E402
os.environ.pop("VP_N", None)
import vp_layout as _L                                                             # noqa: E402
_L.DEFAULT_N = None
def _t(env):
    return targetspec._from_dict({"name": "envx", "function": "f", "ret": "int", "params": [],
                                  "sink_arg": 0, "dir": "envx", "environment": env}, "/tmp")
check("a target with no derivation offers no length", contract_mod.derived_input_bytes(_t({})) is None)
check("one whose derivation is UNKNOWN offers none either",
      contract_mod.derived_input_bytes(_t({"status": "UNKNOWN", "domain": {"n": 13}})) is None)
ready = _t({"status": "READY", "domain": {"n": 130, "sink_is_input": True}})
check("a READY one offers the length the report and the program fixed",
      contract_mod.derived_input_bytes(ready) == 130)
check("and the run uses it when none was asked for", contract_mod.resolve_input_bytes(ready) == 130)
check("a length on the command line still wins", contract_mod.resolve_input_bytes(ready, 2) == 2)

print("\n[the bound goes on the argument the module's access reads, not the one the signature suggests]")
_P = [("struct sc_profile *", "profile"), ("struct sc_pkcs15_card *", "p15card"),
      ("const struct sc_path *", "file_path"), ("int", "n")]
def _env(status, base):
    return {"checker": {"status": status, "base": base}}
check("a READY reading names the argument",
      ft.sink_argument(_env("READY", {"kind": "param", "index": 2}), _P) == 2)
check("one that is not READY names nothing",
      ft.sink_argument(_env("UNKNOWN", {"kind": "param", "index": 2}), _P) is None)
check("an object that is not an argument names nothing",
      ft.sink_argument(_env("READY", {"kind": "local", "name": "buf"}), _P) is None)
check("an index past the signature is refused",
      ft.sink_argument(_env("READY", {"kind": "param", "index": 9}), _P) is None)
check("an argument that is not a pointer is refused",
      ft.sink_argument(_env("READY", {"kind": "param", "index": 3}), _P) is None)
check("no derivation at all names nothing", ft.sink_argument({}, _P) is None)

print("\n[an object the call does not carry in is refused before any round is spent]")
import synthesize as _syn                                                          # noqa: E402
def _tgt(base):
    return targetspec._from_dict({"name": "reach", "function": "f", "ret": "int",
                                  "params": [["char *", "p"]], "sink_arg": 0, "dir": "reach",
                                  "environment": {"checker": {"status": "READY", "base": base}}},
                                 "/tmp")
_w = _syn.object_reachable(_tgt({"kind": "local", "name": "buf", "ssa": "%5"}))
check("a local of the function under test is out of reach", bool(_w), str(_w))
check("and the refusal names it", _w and "buf" in _w and "local" in _w, str(_w))
check("a parameter is not",
      _syn.object_reachable(_tgt({"kind": "param", "index": 0, "name": "p"})) is None)
check("nor a field of one", _syn.object_reachable(_tgt({"kind": "field"})) is None)
check("nor what a callee returns",
      _syn.object_reachable(_tgt({"kind": "call", "callee": "alloc"})) is None)
check("and a target with no reading is left alone",
      _syn.object_reachable(targetspec._from_dict(
          {"name": "reach2", "function": "f", "ret": "int", "params": [], "sink_arg": 0,
           "dir": "reach2"}, "/tmp")) is None)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
