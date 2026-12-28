"""The prompt shows the agent how the program calls the function under test, so the
state its harness builds can keep the preconditions that real callers establish."""
import os, re, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common"),
                os.path.join(HERE, "..", "contract_synthesis")]
import synthesize

fails = 0
def check(what, ok):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what)
    fails += not ok

def tree(files):
    root = tempfile.mkdtemp()
    for rel, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
        with open(os.path.join(root, rel), "wb") as fh:
            fh.write(text.encode("latin-1") if isinstance(text, str) else text)
    return root

class T:
    def __init__(self, root, function, report=None, source_file="", sink_arg=None):
        self.root, self.function, self.report = root, function, report or {}
        self.source_file, self.sink_arg = source_file, sink_arg
    def source_tree(self): return self.root

def block_of(t):
    """callers_block, or what it raised, so a scan that would end the loop fails a check."""
    try:
        return synthesize.callers_block(t)
    except Exception as e:
        return f"raised {type(e).__name__}: {e}"

def said(block):
    """The block's prose before its excerpts, line breaks undone, so a check does not depend on where it wraps."""
    return " ".join(block.split("leaving the value free.")[0].split())

def body(block):
    """What follows the block's rule up to its closing newline: its excerpts and the calls it names."""
    return block.split("leaving the value free.\n", 1)[-1].removesuffix("\n")

def sites(block):
    """The calls the block names, as file:line, from its excerpt heads and its Not shown lines."""
    out = []
    for l in block.split("\n"):
        m = re.fullmatch(r"  (?:Not shown: )?([^\s:;]+:\d+(?:, \d+)*(?:; [^\s:;]+:\d+(?:, \d+)*)*)"
                         r"(?:, in an excerpt above| and \d+ more)?\.?", l)
        for part in m.group(1).split("; ") if m else []:
            rel, lns = part.split(":")
            out += [f"{rel}:{n}" for n in lns.split(", ")]
    return out

print("[a static function: its own file's calls; the definition, prototype and a macro are not calls]")
root = tree({"src/irc.c": "#include <glib.h>\n"                       # 1
                          "static char *unescape_tag(char *s);\n"     # 2  prototype
                          "#define UNESC(x) unescape_tag(x)\n"        # 3  macro
                          "static char *unescape_tag(char *s)\n"      # 4  definition
                          "{\n    while (*s) s++;\n    return s;\n}\n"  # 5-8
                          "void parse(const char *tag)\n{\n"          # 9-10
                          "    char **kv = g_strsplit(tag, \"=\", 2);\n"  # 11
                          "    char *v = unescape_tag(kv[1]);\n"      # 12 call
                          "}\n"
                          "int other(char *p)\n{\n"
                          "    return unescape_tag(p) != 0;\n"        # 16 call
                          "}\n",
             "src/fe.c": "static int unescape_tag(int c) { return c; }\nint g(void) { return unescape_tag(1); }\n",
             "src/fe2.c": "int h(void) { return unescape_tag(2); }\n"})
t = T(root, "unescape_tag", {"file": "src/irc.c", "lines": [4, 8]})
block = block_of(t)
check("the two calls are named, and only they", sites(block) == ["src/irc.c:12", "src/irc.c:16"])
check("they share one excerpt, with the lines around them", "src/irc.c:12, 16\n```c" in block and "g_strsplit" in block)
check("it is read as static, so another file's call of that name is not to it",
      "unescape_tag is static, so only src/irc.c can call it" in said(block) and "src/fe" not in block)
check("the calls are counted as the calls found by name", "calls it by name at the 2 places below" in said(block))
check("the macro that calls it is named as a macro", "inside the macro UNESC at src/irc.c:3" in said(block))
check("and the block asks for the callers' preconditions", "NUL-terminated" in block and "klee_assume" in block)
check("a target with no program tree adds nothing to the prompt", block_of(T(None, "f")) == "")

print("[calls close together share one excerpt; every call is shown or named]")
text = ["static int\nhelper(char *p)\n{\n    return p[0];\n}\n"]           # GNU style, lines 1-5
text += ["\n"] * 4 + ["int a(char *p) { return helper(p) + helper(p + 1); }\n"]   # 10
text += ["\n"] * 9 + ["int b(char *p) { return helper(p); }\n"]            # 20
for ln in (200, 400, 600):
    text += ["\n"] * (ln - 1 - sum(x.count("\n") for x in text)) + [f"int c{ln}(char *p) {{ return helper(p); }}\n"]
root = tree({"lib/h.c": "".join(text)})
block = block_of(T(root, "helper", {"file": "lib/h.c"}))   # no lines: the definition is read off the text
check("a definition with its type on the line above is not a call",
      sites(block) == ["lib/h.c:10", "lib/h.c:20", "lib/h.c:200", "lib/h.c:400", "lib/h.c:600"])
check("and is read as static", "helper is static" in said(block))
check("calls whose lines overlap are one excerpt", block.count("```c") == 3 and "lib/h.c:10, 20\n" in block)
check("a call past the excerpts is named, not dropped", "Not shown: lib/h.c:600." in block)

print("[many callers: the order is fixed and the truncation bounded and counted]")
files = {"lib/f.c": "int f(char *p)\n{\n    return *p;\n}\nint own(void) { return f(\"x\"); }\n"}
for i in range(40):
    files[f"zz/u{i:02d}.c"] = f"int z{i}(char *p) {{ return f(p); }}\n"
    files[f"aa/u{i:02d}.c"] = f"int a{i}(char *p) {{ return f(p); }}\n"
files["lib/g.c"] = "int g(char *p) { return f(p); }\n"
root = tree(files)
t = T(root, "f", {"file": "lib/f.c", "lines": [1, 4]}, source_file="lib/f.c")
block = block_of(t)
named = sites(block)
check("its own file first, then its directory, then by path",
      named[:3] == ["lib/f.c:5", "lib/g.c:1", "aa/u00.c:1"] and named[3:] == sorted(named[3:]))
check("the same tree gives the same block", block == block_of(t))
check("at most CALLER_SITES excerpts", block.count("```c") == synthesize.CALLER_SITES)
more = re.search(r" and (\d+) more\.", block)
check("the rest are named, then counted, so every call is accounted for",
      more and len(named) + int(more.group(1)) == 82)
check("the excerpts and the calls named stay within CALLER_BUDGET", len(body(block)) <= synthesize.CALLER_BUDGET)
scan = getattr(synthesize, "CALLER_SCAN", None)
synthesize.CALLER_SCAN = 10
try:
    check("a scan cut short says so", "more places than were read" in said(block_of(t)))
finally:
    synthesize.CALLER_SCAN = scan

print("[a caller followed one frame up and many calls to name: the budget is a hard bound]")
deep, over = "a_rather_long_directory_name/" * 4, []
for width in range(20, 120, 3):                  # excerpt sizes that leave each level more or less room
    pad = f"/* {'x' * width} */\n" * 15
    files = {"src/fp.c": "int\nfmt_fp(char *buf, int size)\n{\n    return buf[size];\n}\n"
                         "int w(char *b, int n)\n{\n    return fmt_fp(b, n);\n}\n"}
    for i in range(30):
        files[f"w/c{i:02d}.c"] = pad + f"int c{i}(void) {{ char b[8]; return w(b, 8); }}\n" + pad
        files[f"{deep}direct_{i:02d}.c"] = pad + f"int d{i}(char *p) {{ return fmt_fp(p, 4); }}\n" + pad
    root = tree(files)
    block = block_of(T(root, "fmt_fp", {"file": "src/fp.c", "lines": [1, 5]}, source_file="src/fp.c", sink_arg=0))
    if not 0 < len(body(block)) <= synthesize.CALLER_BUDGET:
        over.append(width)
    if width == 80:
        check("the wrapper's callers are followed", "w passes its own b and n on to fmt_fp" in " ".join(block.split()))
        check("each level names the calls it does not show", body(block).count("Not shown:") == 2)
check("whatever the excerpts' size, the excerpts, the sentences and the calls named stay within CALLER_BUDGET",
      not over)
files = {"src/fp.c": "int\nfmt_fp(char *buf, int size)\n{\n    return buf[size];\n}\n"}
for i in range(6):
    files[f"src/d{i}.c"] = pad + f"int d{i}(char *p) {{ return fmt_fp(p, 4); }}\n" + pad
t = T(tree(files), "fmt_fp", {"file": "src/fp.c", "lines": [1, 5]}, source_file="src/fp.c")
budget, pieces, over = synthesize.CALLER_BUDGET, [], []
try:
    synthesize.CALLER_BUDGET = 10 ** 6
    pieces = re.split(r"(?m)^(?=  src/d\d\.c:)", body(block_of(t)))[1:]
    for room in range(40):                       # the budget just past where two excerpts end
        synthesize.CALLER_BUDGET = len(pieces[0]) + len(pieces[1]) + room
        if len(body(block_of(t))) > synthesize.CALLER_BUDGET:
            over.append(room)
finally:
    synthesize.CALLER_BUDGET = budget
check("and so it does where the excerpts end just short of the budget", len(pieces) >= 3 and not over)

print("[no caller in the tree]")
root = tree({"src/m.c": "static int handler(char *p)\n{\n    return *p;\n}\n"
                        "static int (*table[])(char *) = { handler };\n"})
block = block_of(T(root, "handler", {"file": "src/m.c", "lines": [1, 4]}))
check("a static function nothing calls by name is said to have no call found, with no excerpt",
      "no call of it by name was found there" in said(block) and "```c" not in block)
check("and may be reached through a macro or a pointer, not that it is",
      "may be reached through a macro or a pointer to it" in said(block))

print("[declarations at file scope are not calls, an export macro is quoted]")
root = tree({"lib/x.c": "int\nx_to_ascii (const unsigned *in, unsigned long n, char *out)\n{\n"
                        "    if (out)\n        *out = 0;\n    return 0;\n}\n",
             "lib/x.h": "#ifdef __cplusplus\nextern \"C\"\n{\n#endif\n"
                        "  extern _X_API int\n    x_to_ascii (const unsigned *in, unsigned long n, char *out);\n"
                        "#ifdef __cplusplus\n}\n#endif\n"})
block = block_of(T(root, "x_to_ascii", {"file": "lib/x.c", "lines": [1, 7]}))
check("a prototype split over two lines inside extern \"C\" is a declaration, not a call",
      sites(block) == [] and "lib/x.h:6 declares it as `extern _X_API int x_to_ascii (" in said(block))
check("no call is said outright", "No call of x_to_ascii by name was found" in said(block))
check("with the declaration, so an export macro can be read off it",
      "export macro" in said(block) and "null pointer it checks" in said(block))
root = tree({"include/ft.h": "FT_EXPORT( FT_Error )\n  FT_Init_FreeType( FT_Library  *alibrary );\n",
             "src/init.c": "FT_EXPORT_DEF( FT_Error )\nFT_Init_FreeType( FT_Library  *alibrary )\n{\n    return 0;\n}\n",
             "src/use.c": "int use(void)\n{\n    FT_Library lib;\n    return FT_Init_FreeType( &lib );\n}\n"})
block = block_of(T(root, "FT_Init_FreeType", {"file": "src/init.c", "lines": [1, 5]}))
check("a type macro on the line above a name at file scope makes a declaration",
      sites(block) == ["src/use.c:4"] and "`FT_EXPORT( FT_Error ) FT_Init_FreeType( FT_Library *alibrary );`" in said(block))
root = tree({"src/impl.c": "int helper(char *p)\n{\n    return p[1];\n}\nint again(char *p) { return helper(p + 1); }\n",
             "src/use.c": "int helper(char *p)\n    __attribute__((nonnull));\nint use(char *p) { return helper(p); }\n",
             "src/other.c": "int other(void) { return 0; }\n"})
block = block_of(T(root, "helper", {"file": "src/impl.c", "lines": [1, 4]}, source_file="src/impl.c"))
check("a prototype whose attribute ends the next line is not a definition, so that file's calls stay",
      sites(block) == ["src/impl.c:5", "src/use.c:3"])
block = block_of(T(root, "helper", {}, source_file="src/other.c"))
check("where the own file does not name the function, no call is left out as another definition's",
      sites(block) == ["src/impl.c:5", "src/use.c:3"])

print("[comments, literals and members are not calls; bytes that are not UTF-8 do not hide one]")
root = tree({"src/p.c": "int p(char *s)\n{\n    return *s;\n}\n"
                        "/* p(x) is documented here */\n"
                        "void q(struct o *o) { puts(\"p(x)\"); o->p(0); o2.p(0); }\n"
                        "int r(char *s) { return p(s); } /* J\xfcrgen */\n"
                        "int t(char *s) { o->p(0); return p(s); }\n"})
t = T(root, "p", {"file": "src/p.c", "lines": [1, 4]})
os.environ["LC_ALL"] = "C"                       # a byte that is not UTF-8 then reaches the decoder as it is
try:
    block = block_of(t)
finally:
    del os.environ["LC_ALL"]
check("the call on a line with a Latin-1 byte is found, and the call after a member's",
      sites(block) == ["src/p.c:7", "src/p.c:8"])

print("[a caller that passes its own parameter on is followed one frame up]")
root = tree({"src/fp.c": "int\nfmt_fp(double f, char *buf, int size, int prec)\n{\n    return buf[size + prec];\n}\n",
             "src/sp.c": "static int\nfmt_float(char *buf, int size, int prec)\n{\n"
                         "    double f = 1.5;\n    return fmt_fp(f, buf, size, prec);\n}\n"
                         + "\n" * 40 +
                         "int sprint(char *out, int prec, double f)\n{\n    int need = prec + 20;\n"
                         "    grow(out, need);\n    return fmt_float(out, need, prec);\n}\n"})
t = T(root, "fmt_fp", {"file": "src/fp.c", "lines": [1, 5]}, sink_arg=1)
block = block_of(t)
check("the wrapper's own parameters are named",
      "fmt_float passes its own buf, size and prec on to fmt_fp" in " ".join(block.split()))
check("and its call, where the size is set, is shown", "src/sp.c:51" in block and "need = prec + 20" in block)
check("without a sink argument nothing is followed", "passes its own" not in block_of(T(root, "fmt_fp", t.report)))
root = tree({"src/fp.c": "int\nfmt_fp(char *buf, int size)\n{\n    return buf[size];\n}\n"
                         "static int w(int size)\n{\n    char b[8];\n    return fmt_fp(b, size);\n}\n"
                         "int v(void) { return w(8); }\n"})
block = block_of(T(root, "fmt_fp", {"file": "src/fp.c", "lines": [1, 5]}, sink_arg=0))
check("a call whose object is a local is not followed", "passes its own" not in block)
root = tree({"src/fp.c": "int\nfmt_fp(char *buf, int size)\n{\n    return buf[size];\n}\n"
                         "static int w(char *b, int size)\n{\n    return fmt_fp(b, size);\n}\n"
                         "int v(void) { char b[8]; return w(b, 8); }\n"})
block = block_of(T(root, "fmt_fp", {"file": "src/fp.c", "lines": [1, 5]}, sink_arg=0))
check("a call already inside an excerpt is pointed at, not repeated",
      "src/fp.c:10, in an excerpt above" in block and block.count("```c") == 1)

print("[a static function defined in a header is called from the files that include it]")
root = tree({"src/core/dwa_classifier.h":
                 "#include <stdint.h>\ntypedef struct { int x; } Classifier;\n"       # 1-2
                 "static int\nClassifier_read (Classifier* out, const uint8_t** ptr, size_t* size)\n"   # 3-4
                 "{\n    if (*size <= 3) return -1;\n    out->x = **ptr;\n    return 0;\n}\n",       # 5-9
             "src/core/dwa_compressor.h":
                 "#include \"dwa_classifier.h\"\n"                                     # 1
                 "static int\nDwa_readRules (Classifier *rules, const uint8_t **p, size_t *n, int count)\n{\n"  # 2-4
                 "    int rv = 0;\n    for (int i = 0; i < count; ++i)\n    {\n"        # 5-7
                 "        rv = Classifier_read (rules + i, p, n);\n"                   # 8
                 "        if (rv) return rv;\n    }\n"                                 # 9-10
                 "    for (int i = 0; i < count; ++i)\n    {\n"                        # 11-12
                 "        Classifier_read (\n            rules + i, p, n);\n    }\n    return rv;\n}\n",  # 13-17
             "src/core/dwa.c": "#include \"dwa_compressor.h\"\nint undo(void) { return 0; }\n",
             "src/other/rules.c": "static int Classifier_read(int *c) { return *c; }\n"
                                  "int other(int *c) { return Classifier_read(c); }\n"})
t = T(root, "Classifier_read", {"file": "src/core/dwa_classifier.h", "lines": [3, 9]},
      source_file="src/core/dwa_classifier.h", sink_arg=1)
block = block_of(t)
check("its calls in another header are found, a call split over lines among them",
      sites(block) == ["src/core/dwa_compressor.h:8", "src/core/dwa_compressor.h:13"])
check("each file that includes the header can call it, and no pointer is claimed",
      "static in src/core/dwa_classifier.h, so each file that includes that file can call it" in said(block)
      and "pointer" not in said(block))
check("a file that defines its own function of that name is not a caller", "src/other/rules.c" not in block)
root = tree({"libass/ass_utils.h": "#include <stddef.h>\n"
                                   "static inline unsigned fnv_32a_buf(const void *buf, size_t len, unsigned hval)\n"
                                   "{\n    const unsigned char *bp = buf;\n    while (len--) hval ^= *bp++;\n    return hval;\n}\n",
             "libass/ass_cache.c": "#include \"ass_utils.h\"\nstruct key { char name[8]; };\n"
                                   "unsigned outline_hash(struct key *k)\n{\n"
                                   "    return fnv_32a_buf(k->name, sizeof(k->name), 0x811c9dc5);\n}\n",
             "libass/ass_font.c": "#include \"ass_utils.h\"\nunsigned font_key(const char *desc, size_t n)\n{\n"
                                 "    return fnv_32a_buf(desc, n, 0x811c9dc5);\n}\n"})
block = block_of(T(root, "fnv_32a_buf", {"file": "libass/ass_utils.h", "lines": [2, 7]}, sink_arg=0))
check("a static inline helper in a header keeps its calls in the .c files",
      sites(block) == ["libass/ass_cache.c:5", "libass/ass_font.c:4"] and "pointer" not in said(block))
root = tree({"src/impl.c": "static int helper(char *p)\n{\n    return p[1];\n}\n",
             "src/unity.c": "#include \"impl.c\"\nint use(char *p) { return helper(p); }\n"})
block = block_of(T(root, "helper", {"file": "src/impl.c", "lines": [1, 4]}, source_file="src/impl.c"))
check("so is a static function in a .c file another file includes",
      sites(block) == ["src/unity.c:2"]
      and "static in src/impl.c, so each file that includes that file can call it" in said(block))
root = tree({"include/internal/ftobjs.h": "static inline int ft_glyph_len(const char *p)\n{\n    return p[3];\n}\n",
             "include/ftheader.h": "#define FT_INTERNAL_OBJECTS_H <internal/ftobjs.h>\n",
             "src/base/ftobjs.c": "#include <ftheader.h>\n#include FT_INTERNAL_OBJECTS_H\n"
                                  "int load(const char *p) { return ft_glyph_len(p); }\n"})
block = block_of(T(root, "ft_glyph_len", {"file": "include/internal/ftobjs.h", "lines": [1, 4]}))
check("and a static function in a header that is included through a macro",
      sites(block) == ["src/base/ftobjs.c:3"] and "pointer" not in said(block))

print("[a static function called only through a macro of its own file]")
root = tree({"src/rd.c": "#include <stddef.h>\n"                                      # 1
                         "static int read_u8(const unsigned char **p, size_t *n)\n"   # 2
                         "{\n    if (!*n) return -1;\n    (*n)--;\n    return *(*p)++;\n}\n"   # 3-7
                         "#define READ_U8(v) do { if ((v = read_u8(&p, &n)) < 0) return -1; } while (0)\n"  # 8
                         "int parse(const unsigned char *p, size_t n)\n{\n    int a, b;\n"
                         "    READ_U8(a);\n    READ_U8(b);\n    return a + b;\n}\n"})
block = block_of(T(root, "read_u8", {"file": "src/rd.c", "lines": [2, 7]}))
check("the macro is named where it calls it", "called inside the macro READ_U8 at src/rd.c:8" in said(block))
check("and no pointer is claimed, only offered", "reaches it through a pointer" not in said(block)
      and "may also be reached through a pointer to it" in said(block))
root = tree({"src/m.c": "#define read_u16(p) read_u16_le(p)\nint read_u16(const unsigned char *p)\n{\n    return p[1];\n}\n"})
block = block_of(T(root, "read_u16", {"file": "src/m.c", "lines": [2, 5]}))
check("a macro of the function's own name is not taken for a caller", "inside the macro" not in said(block))

print("[a call after a statement macro is a call, and braces left open by #if branches are recovered]")
root = tree({"src/q.c": "#include <sys/queue.h>\n"                                     # 1
                        "struct e { char buf[8]; TAILQ_ENTRY(e) link; };\n"            # 2
                        "TAILQ_HEAD(q, e);\n"                                          # 3
                        "static int f(char *p)\n{\n    return p[8];\n}\n"              # 4-7
                        "void g(struct q *h)\n{\n    struct e *x;\n"                   # 8-10
                        "    TAILQ_FOREACH(x, h, link)\n"                              # 11
                        "        f(x->buf);\n"                                         # 12
                        "    TAILQ_FOREACH(x, h, link) f(x->buf + 1);\n}\n"})          # 13
block = block_of(T(root, "f", {"file": "src/q.c", "lines": [4, 7]}))
check("both calls after TAILQ_FOREACH are found and counted",
      sites(block) == ["src/q.c:12", "src/q.c:13"] and "at the 2 places below" in said(block))
root = tree({"src/s.c": "static int\nother(char *p)\n{\n#ifdef A\n    if (p) {\n#else\n    if (!p) {\n#endif\n"
                        "        return 1;\n    }\n    return 0;\n}\n"                 # 1-12
                        "static int\nscan(char *p)\n{\n    return p[4];\n}\n"          # 13-17
                        "int use(char *p)\n{\n    return scan(p);\n}\n"})              # 18-21
block = block_of(T(root, "scan", {"file": "src/s.c"}))
check("a definition after a function whose #if branches each open a brace is not a call",
      sites(block) == ["src/s.c:20"] and "scan is static" in said(block))

print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
