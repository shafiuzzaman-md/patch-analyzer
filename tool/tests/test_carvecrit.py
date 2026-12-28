#!/usr/bin/env python3
"""carvecrit: the typed access path -> follow-rule mapping, over synthetic IR.

access_chain is checked directly on hand-written SSA (a direct param, a field deref, a
deeper chain), and vulnerability_rules end to end on small C compiled with clang-14 -g so
the slice has real debug info:

  a direct-param array sink  -> a zero-hop target rule + an array rule (stride from the type)
  a field-origin sink        -> a deref hop to the pointee object
  allocator_block_array-shaped ctx chain -> the array and index rules rooted at the parameter

Also the patchdeps `needs` name -> rule mapping and rule_covered. Standalone; needs
clang-14 and opt-14. Ends with ALL TESTS PASSED.
"""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize as M                                         # noqa: E402
import carvecrit as cc                                          # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


_CLANG = shutil.which("clang-14") or shutil.which("clang")
_OPT = shutil.which("opt-14") or shutil.which("opt")


def compile_ll(c):
    d = tempfile.mkdtemp(prefix="vp_cc_")
    src = os.path.join(d, "t.c"); ll = os.path.join(d, "t.ll")
    with open(src, "w") as fh:
        fh.write(c)
    r = subprocess.run([_CLANG, "-S", "-emit-llvm", "-g", "-O0", "-Wno-everything", src, "-o", ll],
                       capture_output=True, text=True)
    if r.returncode:
        print(r.stderr[:800]); return None
    return open(ll).read()


def line_of(c, needle):
    for i, ln in enumerate(c.split("\n"), 1):
        if needle in ln:
            return i
    return None


# --------------------------------------------------------------------------- #
# access_chain, directly on hand-written SSA (no opt needed).
# --------------------------------------------------------------------------- #
lay = M.Layout(M.parse_structs("%struct.ctx = type { i64, i64, %struct.tab* }\n"
                               "%struct.tab = type { i32, i32, %struct.el* }\n"
                               "%struct.el = type { i64, i64 }\n"))

# a direct parameter: zero hops, the trailing offset only
d1 = M.defs_of(["  %2 = getelementptr inbounds %struct.ctx, %struct.ctx* %0, i32 0, i32 1"])
root, hops, toff, ct, dyn, dt = cc.access_chain(d1, lay, "%2", ["%0"], ["%struct.ctx"])
check(root == {"param": 0} and hops == [] and toff == 8,
      "access_chain: a direct param gep is a zero-hop rule, trailing offset 8")

# a field deref: one hop into the pointee
d2 = M.defs_of(["  %2 = getelementptr inbounds %struct.ctx, %struct.ctx* %0, i32 0, i32 2",
                "  %3 = load %struct.tab*, %struct.tab** %2, align 8"])
root, hops, toff, ct, dyn, dt = cc.access_chain(d2, lay, "%3", ["%0"], ["%struct.ctx"])
check(root == {"param": 0} and len(hops) == 1 and hops[0]["off"] == 16,
      "access_chain: a field load gives one deref hop at the field offset (16)")
check(hops[0]["size"] == 24 and ct == "%struct.tab",
      "access_chain: the hop object is sized to hold the word (sizeof ctx = 24), pointee is tab")

# a two-level chain: ctx->tab->el
d3 = M.defs_of(["  %5 = getelementptr inbounds %struct.ctx, %struct.ctx* %0, i32 0, i32 2",
                "  %6 = load %struct.tab*, %struct.tab** %5, align 8",
                "  %7 = getelementptr inbounds %struct.tab, %struct.tab* %6, i32 0, i32 2",
                "  %8 = load %struct.el*, %struct.el** %7, align 8"])
root, hops, toff, ct, dyn, dt = cc.access_chain(d3, lay, "%8", ["%0"], ["%struct.ctx"])
check(root == {"param": 0} and [(h["off"], h["size"]) for h in hops] == [(16, 24), (8, 16)],
      "access_chain: ctx->tab->el gives two hops [(16,24),(8,16)]")

# a void * field cast to a struct pointer: the object behind the
# hop is the struct it is read as, so a rule sizes it to hold the field read, not void's 8
lay4 = M.Layout(M.parse_structs("%struct.card = type { i64, i8* }\n"
                                "%struct.priv = type { [6 x i64], i32 }\n"))
d4 = M.defs_of(["  %2 = getelementptr inbounds %struct.card, %struct.card* %0, i32 0, i32 1",
                "  %3 = load i8*, i8** %2, align 8",
                "  %4 = bitcast i8* %3 to %struct.priv*",
                "  %5 = getelementptr inbounds %struct.priv, %struct.priv* %4, i32 0, i32 1"])
root, hops, toff, ct, dyn, dt = cc.access_chain(d4, lay4, "%5", ["%0"], ["%struct.card"])
check(hops == [{"off": 8, "size": 16}] and toff == 48 and ct == "%struct.priv",
      "access_chain: a void * field read as struct priv: the terminal type is struct priv (%r)" % ct)

# a loop cursor over a field's buffer: the
# chain goes through the phi to where the cursor starts, with a moving index
d5 = M.defs_of(["  %2 = getelementptr inbounds %struct.card, %struct.card* %0, i32 0, i32 1",
                "  %3 = load i8*, i8** %2, align 8",
                "  %6 = phi i8* [ %3, %1 ], [ %7, %5 ]",
                "  %7 = getelementptr inbounds i8, i8* %6, i64 1"])
root, hops, toff, ct, dyn, dt = cc.access_chain(d5, lay4, "%6", ["%0"], ["%struct.card"])
check(root == {"param": 0} and hops == [{"off": 8, "size": 16}] and "%6" in dyn,
      "access_chain: a loop cursor resolves to the buffer it starts in, at a moving index")

# a cursor restarted from several places through a web of phis (after -O0 mem2reg:
# cip = phi [cip0], [cip1 + 1], [saved + 1]; cip0 = phi [pgd->bits.data], [cip + 1]; the
# saved ip read from F's own stack): the starts that resolve agree on the buffer
d6 = M.defs_of(["  %2 = getelementptr inbounds %struct.card, %struct.card* %0, i32 0, i32 1",
                "  %3 = load i8*, i8** %2, align 8",
                "  %s = alloca i8*, align 8",
                "  %9 = load i8*, i8** %s, align 8",
                "  %6 = phi i8* [ %3, %1 ], [ %7, %5 ]",
                "  %10 = phi i8* [ %6, %4 ], [ %11, %12 ], [ %9, %13 ]",
                "  %7 = getelementptr inbounds i8, i8* %10, i64 1",
                "  %11 = getelementptr inbounds i8, i8* %10, i64 2"])
root, hops, toff, ct, dyn, dt = cc.path_chain(d6, lay4, "%10", ["%0"], ["%struct.card"])
check(root == {"param": 0} and hops == [{"off": 8, "size": 16}] and "%10" in dyn,
      "path_chain: a cursor restarted through a web of phis resolves to the buffer it starts in")
try:
    cc.access_chain(d6, lay4, "%10", ["%0"], ["%struct.card"])
    single = True
except ValueError:
    single = False
check(not single, "access_chain (the target rules): a cursor with several starts is still not resolved")
check(cc._cursor_starts(d6, lay4, "%3", {"%0"}) == [],
      "_cursor_starts: a value that is no phi is no cursor")


# --------------------------------------------------------------------------- #
# vulnerability_rules end to end on compiled IR.
# --------------------------------------------------------------------------- #
def rules_for(c, needle, sink_name, obj_size, params, sink_arg=0):
    ll = compile_ll(c)
    if ll is None:
        return None
    fn = re.search(r"define[^@]*@([\w.$]+)\(", ll).group(1)
    line = line_of(c, needle)
    report = {"object_size": obj_size}
    return cc.vulnerability_rules(ll, fn, line, False, params, [t for t, _ in params], report,
                                 sink_arg=sink_arg)


def by(rules, why=None, role=None):
    return [r for r in rules if (why is None or r["why"] == why) and (role is None or r["role"] == role)]


if _CLANG and _OPT:
    # (a) a direct-param array sink: a[i]
    C_A = ("int sink(int *a, int i)\n"
           "{\n"
           "    return a[i];\n"            # line 3: the faulting read
           "}\n")
    r = rules_for(C_A, "return a[i]", "a", 40, [["int *", "a"], ["int", "i"]])
    check(r is not None, "A compiled and produced rules")
    if r:
        tgt = by(r, role="target")
        z = [x for x in tgt if x["root"] == {"param": 0} and not x["hops"]]
        check(any(x["object"]["enclosing"] for x in z),
              "A the sink param a is a zero-hop enclosing target rule")
        arr = [x for x in r if x["object"].get("array")]
        check(any(x["object"]["array"]["stride"] == 4 for x in arr),
              "A the array access gives a terminal with array.stride 4 (sizeof int)")
        check(all("param" in x["root"] for x in r), "A every rule is rooted at a parameter")

    # (b) a field-origin sink: the overread is p[i] where p = s->buf, on its own line so
    # the report points at the element access, not the field-pointer load
    C_B = ("struct S { char *buf; int n; };\n"
           "char get(struct S *s, int i)\n"
           "{\n"
           "    char *p = s->buf;\n"
           "    return p[i];\n"             # line 5: the read through the field pointer
           "}\n")
    r = rules_for(C_B, "return p[i]", "s", 32, [["struct S *", "s"], ["int", "i"]])
    check(r is not None, "B compiled and produced rules")
    if r:
        deref = [x for x in r if x["hops"]]
        check(any(x["root"] == {"param": 0} for x in deref),
              "B the field-origin sink gives a deref-hop rule rooted at param 0")
        arr = [x for x in r if x["object"].get("array")]
        check(any(x["object"]["array"]["stride"] == 1 for x in arr),
              "B the char array access gives stride 1")

    # (c) allocator_block_array-shaped: ctx->tab->arr[ctx->idx].cache, each deref on its own line so the
    # report points at the element access (the array base is two derefs from the parameter)
    C_C = ("struct el { long a; long cache; };\n"
           "struct tab { int n; int m; struct el *arr; };\n"
           "struct ctx { long x; long idx; struct tab *tab; };\n"
           "long deref(struct ctx *ctx, int obj, char *object)\n"
           "{\n"
           "    struct tab *t = ctx->tab;\n"
           "    struct el *arr = t->arr;\n"
           "    long i = ctx->idx;\n"
           "    return arr[i].cache;\n"             # line 9: the element read
           "}\n")
    r = rules_for(C_C, "return arr[i].cache", "ctx", 65584,
                  [["struct ctx *", "ctx"], ["int", "obj"], ["char *", "object"]])
    check(r is not None, "C compiled and produced rules")
    if r:
        # the sink ctx is the enclosing target
        tgt0 = [x for x in r if x["root"] == {"param": 0} and not x["hops"] and x["object"]["enclosing"]]
        check(tgt0 and tgt0[0]["object"]["size"] == 65584,
              "C the ctx argument is a zero-hop enclosing target at 65584")
        # the array base is reached through ctx->tab (a deref hop), rooted at the parameter
        arr = [x for x in r if x["object"].get("array")]
        check(arr and arr[0]["root"] == {"param": 0} and arr[0]["hops"],
              "C the array base is rooted at ctx via a deref hop (ctx->tab->arr)")
        check(arr and arr[0]["object"]["array"]["stride"] == 16,
              "C the array stride is sizeof(struct el) = 16")
        check(all("param" in x["root"] for x in r),
              "C every rule resolves to a parameter root (one carve seed)")
        # object as a separate pointer arg is carved at its IR pointee size, not enclosing
        objr = [x for x in r if x["root"] == {"param": 2} and not x["hops"]]
        check(objr and not objr[0]["object"]["enclosing"] and objr[0]["role"] == "arg",
              "C the `object` pointer arg is a sized arg rule, not the target")

    # (d) a format string F steps through (fmt++) is carved whole, so its
    # terminator past the pointee size is in the carve; a pointer F only dereferences is not
    C_D = ("char *scan(const char *buf, const char *fmt, int *out)\n"
           "{\n"
           "    const char *bp = buf;\n"
           "    char c;\n"
           "    while ((c = *fmt++) != 0)\n"
           "        if (c == 'G') { do bp++; while (*bp >= '0' && *bp <= '9'); }\n"
           "    *out = 1;\n"
           "    return (char *)bp;\n"
           "}\n")
    r = rules_for(C_D, "while (*bp >=", "buf", 31,
                  [["const char *", "buf"], ["const char *", "fmt"], ["int *", "out"]])
    check(r is not None, "D compiled and produced rules")
    if r:
        f = [x for x in r if x["root"] == {"param": 1} and not x["hops"]]
        check(f and f[0]["object"]["enclosing"], "D the scanned fmt argument is carved whole")
        o = [x for x in r if x["root"] == {"param": 2} and not x["hops"]]
        check(o and not o[0]["object"]["enclosing"], "D the dereferenced out argument keeps its pointee size")
    # (e) strcmp(e->data, "lit") faults on e->data, not on the literal, so
    # the field's object is a target rule one hop from e
    C_E = ("int strcmp(const char *, const char *);\n"
           "struct ent { long a; long b; char *data; };\n"
           "int ident(void *ed, const struct ent *e)\n"
           "{\n"
           "    return !strcmp(e->data, \"Apple iOS\");\n"
           "}\n")
    ll = compile_ll(C_E)
    import slice as S
    r = ll and cc.vulnerability_rules(ll, "ident", S.at(line_of(C_E, "strcmp(e->data"), 13), False,
                                      [["void *", "ed"], ["const struct ent *", "e"]],
                                      ["void *", "const struct ent *"], {"object_size": 2}, sink_arg=1)
    check(r is not None, "E compiled and produced rules")
    if r:
        h = [x for x in r if x["root"] == {"param": 1} and x["hops"]]
        check(h and h[0]["hops"][0]["off"] == 16 and h[0]["object"]["enclosing"],
              "E the compared field e->data is a whole target one hop from e (offset 16)")
    lines = ["  store i8* %1, i8** %fmt.addr, align 8",
             "  %3 = load i8*, i8** %fmt.addr, align 8",
             "  %incdec.ptr = getelementptr inbounds i8, i8* %3, i32 1"]
    check(cc._advanced(lines, "%1"), "the -O0 slot form: fmt++ through its local slot is a step")
    check(not cc._advanced(["  %2 = getelementptr inbounds %struct.S, %struct.S* %0, i32 0, i32 2"], "%0"),
          "a field gep (first index 0) is not a step")
    # (G) a compare over an entry a loop cursor walks (entry =
    # &d->table[pos]; ... entry++; if wrapped entry = d->table; memcmp(entry->name, name, len)):
    # the cursor, reset to its array, resolves to the table; entry->name is followed in every
    # element; and the compare's other operand is a target too, as the IR cannot tell which
    # operand ran off its object
    C_G = ("#include <string.h>\n"
           "struct ent { unsigned h; const char *name; };\n"
           "struct dict { long n; struct ent *table; unsigned long size; };\n"
           "struct ent *find(const struct dict *d, const char *name, int len, unsigned hv) {\n"
           "    unsigned mask = d->size - 1, pos = hv & mask;\n"
           "    struct ent *e = &d->table[pos];\n"
           "    while (e->h != 0) {\n"
           "        if (e->h == hv && memcmp(e->name, name, len) == 0)\n"
           "            return e;\n"
           "        pos++; e++;\n"
           "        if ((pos & mask) == 0) e = d->table;\n"
           "    }\n"
           "    return 0;\n"
           "}\n")
    ll = compile_ll(C_G)
    r = ll and cc.vulnerability_rules(ll, "find", S.at(line_of(C_G, "memcmp(e->name"), C_G.split("\n")[line_of(C_G, "memcmp(e->name") - 1].index("memcmp") + 1), False,
                                      [["const struct dict *", "d"], ["const char *", "name"],
                                       ["int", "len"], ["unsigned", "hv"]],
                                      ["const struct dict *", "const char *", "int", "unsigned"],
                                      {"object_size": 1048, "heap": True}, sink_arg=0)
    check(bool(r), "G compiled and produced rules")
    if r:
        op = by(r, "operand", "target")
        check(len(op) == 1 and op[0]["root"] == {"param": 0} and op[0]["object"]["enclosing"]
              and [h["off"] for h in op[0]["hops"]] == [8, 8] and op[0]["hops"][1].get("each") == 16,
              "G e->name of the cursor over d->table is a target, followed in every 16-byte entry (%r)" % op)
        r2 = cc.vulnerability_rules(ll, "find", S.at(line_of(C_G, "memcmp(e->name"), C_G.split("\n")[line_of(C_G, "memcmp(e->name") - 1].index("memcmp") + 1), False,
                                    [["const struct dict *", "d"], ["const char *", "name"],
                                     ["int", "len"], ["unsigned", "hv"]],
                                    ["const struct dict *", "const char *", "int", "unsigned"],
                                    {"object_size": 1048, "heap": False}, sink_arg=0)
        check(not by(r2, "operand"), "G no second target where the report names no heap block")
    # a cursor stepped in a nested phi and reset to its array start resolves to that array
    d6 = M.defs_of(["  %2 = getelementptr inbounds %struct.card, %struct.card* %0, i32 0, i32 1",
                    "  %3 = load i8*, i8** %2, align 8",
                    "  %4 = getelementptr inbounds i8, i8* %3, i64 %9",
                    "  %6 = phi i8* [ %4, %1 ], [ %8, %5 ]",
                    "  %7 = getelementptr inbounds i8, i8* %6, i64 1",
                    "  %11 = load i8*, i8** %2, align 8",
                    "  %8 = phi i8* [ %11, %10 ], [ %7, %5 ]"])
    root, hops, toff, ct, dyn, dt = cc.access_chain(d6, lay4, "%6", ["%0"], ["%struct.card"])
    check(root == {"param": 0} and hops == [{"off": 8, "size": 16}] and "%6" in dyn,
          "access_chain: a cursor reset to its array through a nested phi resolves to the array")
    check(cc._cursor_start(d6, lay4, "%6", {"%0"}) is None and len(cc._cursor_starts(d6, lay4, "%6", {"%0"})) == 2,
          "_cursor_start keeps its one-start answer; _cursor_starts names both starts")
else:
    print("    (skipped compiled-IR cases: clang-14/opt-14 not both present)")


if _CLANG and _OPT:
    # (f) an object F dereferences on every path to the access is carved (p->card, then
    # card->ctx read at entry); one dereferenced only on a side branch is not
    C_D = ("struct ctx { int v; };\n"
           "struct card { long pad; struct ctx *ctx; };\n"
           "struct aux { long a; };\n"
           "struct p15 { struct card *card; struct aux *aux; };\n"
           "void note(void *);\n"
           "int sink(char *buf, struct p15 *p, int n)\n"
           "{\n"
           "    struct ctx *c = p->card->ctx;\n"
           "    note(c);\n"
           "    if (n > 7)\n"
           "        note((void *)p->aux->a);\n"
           "    return buf[n];\n"
           "}\n")
    rd = rules_for(C_D, "return buf[n]", "buf", 16,
                   [["char *", "buf"], ["struct p15 *", "p"], ["int", "n"]], sink_arg=0)
    dom = by(rd or [], why="dominates")
    check(any(r["root"] == {"param": 1} and [h["off"] for h in r["hops"]] == [0] for r in dom),
          "(f) p->card, dereferenced at entry, is carved (dominates): %s" % dom)
    check(not any(r["root"] == {"param": 1} and [h["off"] for h in r["hops"]] == [8] for r in dom),
          "(f) p->aux, dereferenced only on a side branch, is not")

if _CLANG and _OPT:
    # (g) a byte pointer F scans (strlen, strncmp at an offset) is carved whole
    C_F = ("unsigned long strlen(const char *);\nint strncmp(const char *, const char *, unsigned long);\n"
           "int h2b(const char *hex, unsigned char *bin, int n)\n"
           "{\n"
           "    int s = 0;\n"
           "    for (unsigned long i = 0; i < strlen(hex); i += 2) {\n"
           "        if (strncmp(hex + i, \"00\", 2) == 0) bin[s++] = 0; else break;\n"
           "    }\n"
           "    return s;\n"
           "}\n")
    rf = rules_for(C_F, "bin[s++] = 0", "bin", None,
                   [["const char *", "hex"], ["unsigned char *", "bin"], ["int", "n"]], sink_arg=1)
    hx = [x for x in by(rf or [], why="sink.origin") if x["root"] == {"param": 0} and not x["hops"]]
    check(hx and hx[0]["object"]["enclosing"] and hx[0]["role"] == "arg",
          "(g) the scanned string argument is carved whole: %s" % hx)

if _CLANG and _OPT:
    # (h) a sink parameter that points to the pointer F works through (char **p): with a
    # heap object in the report, the object it holds is carved as a target too
    C_E = ("char *strchr(const char *, int);\n"
           "void fix(char **p)\n"
           "{\n"
           "    char *n = strchr(*p, 60);\n"
           "    n[1] = 0;\n"
           "}\n")
    ll = compile_ll(C_E)
    re_ = cc.vulnerability_rules(ll, "fix", line_of(C_E, "n[1] = 0"), True, [["char **", "p"]],
                                 ["char **"], {"object_size": 128, "heap": True}, sink_arg=0)
    check(any(r["why"] == "sink.deref" and r["role"] == "target" and [h["off"] for h in r["hops"]] == [0]
              and r["object"]["enclosing"] for r in re_), "(h) *p is a target: %s" % re_)
    re_ = cc.vulnerability_rules(ll, "fix", line_of(C_E, "n[1] = 0"), True, [["char **", "p"]],
                                 ["char **"], {"object_size": 128}, sink_arg=0)
    check(not by(re_, why="sink.deref"), "(h) not where the report names no heap region")

# --------------------------------------------------------------------------- #
# patchdeps `needs` name -> rule, and rule_covered.
# --------------------------------------------------------------------------- #
lay2 = M.Layout(M.parse_structs("%struct.S = type { i32, i8*, i32 }\n"))
r = cc._needs_rule("param 0.1", ["%0"], lay2, ["%struct.S*"], {}, None)
check(r is not None and r["root"] == {"param": 0} and r["hops"] and r["hops"][0]["off"] == 8,
      "needs `param 0.1` (the i8* field at offset 8) is a deref hop")
r = cc._needs_rule("param 0.0", ["%0"], lay2, ["%struct.S*"], {}, None)
check(r is not None and r["root"] == {"param": 0} and not r["hops"],
      "needs `param 0.0` (a scalar field) is a zero-hop rule on the base object")
r = cc._needs_rule("param 2", ["%0", "%1", "%2"], lay2, ["i8*", "i32", "%struct.S*"], {}, None)
check(r is not None and r["root"] == {"param": 2} and not r["hops"],
      "needs `param 2` (a whole pointer arg) is a zero-hop rule")

# a length origin that is a non-pointer param is recorded by value, not carved: no rule, so
# rules_splice never casts an integer value to an address.
_pt = cc._pointee_types(["%struct.S*", "i64"])
check(cc._origin_rule({"kind": "param", "index": 1}, ["%0", "%1"], lay2, _pt, "path", "length") is None,
      "a non-pointer param (an integer length) yields no carve rule")
check(cc._origin_rule({"kind": "param", "index": 0}, ["%0", "%1"], lay2, _pt, "path", "length") is not None,
      "a pointer param length still yields a carve rule")

# rule_covered: a patch.reads rule of a field of an already-carved object is covered
crit = [{"root": {"param": 0}, "hops": [], "object": {"size": 65584, "enclosing": True, "array": None},
         "role": "target", "why": "sink.origin"}]
field_rule = {"root": {"param": 0}, "hops": [], "object": {"size": 8, "enclosing": False, "array": None},
              "role": "path", "why": "patch.reads"}
check(cc.rule_covered(field_rule, crit),
      "rule_covered: a field of the carved sink object is already covered")
missing = {"root": {"param": 1}, "hops": [], "object": {"size": 8, "enclosing": False, "array": None},
           "role": "path", "why": "patch.reads"}
check(not cc.rule_covered(missing, crit),
      "rule_covered: an object the carve does not hold is not covered")

if _CLANG and _OPT:
    # (i) a copy loop whose source hangs off a field and is read at the loop's index: the
    # source is carved whole, as the copy can read any byte of its allocation
    C_E = ("struct S { char *data; unsigned long size; };\n"
           "void cat(char *d, struct S *s)\n"
           "{\n"
           "    unsigned long i = 0;\n"
           "    while (i < s->size && s->data[i] != 0) {\n"
           "        d[i] = s->data[i];\n"      # line 6: the faulting write
           "        i++;\n"
           "    }\n"
           "}\n")
    ll = compile_ll(C_E)
    if ll is not None:
        pe = [["char *", "d"], ["struct S *", "s"]]
        r = cc.vulnerability_rules(ll, "cat", line_of(C_E, "d[i] = s->data[i]"), True, pe,
                                   [t for t, _ in pe], {"object_size": 16}, sink_arg=0)
        src = [x for x in by(r, why="loads_through") if x["root"] == {"param": 1} and x["hops"]]
        check(any(x["object"]["enclosing"] for x in src),
              "I the copy's source, read at a dynamic index behind s->data, is carved whole")

if _CLANG and _OPT:
    # (j) the object reached through module accessors (leptonica's pixGetData, pixGetColormap):
    # the data block behind the field is the target, and the field a guard tests is carved
    C_F = ("struct P { int w; void *cmap; unsigned char *data; };\n"
           "static unsigned char *get_data(struct P *p) { return p->data; }\n"
           "static void *get_cmap(struct P *p) { return p->cmap; }\n"
           "int count(struct P *p, int n)\n"
           "{\n"
           "    unsigned char *line;\n"
           "    int i, c = 0;\n"
           "    line = get_data(p);\n"
           "    for (i = 0; i < n; i++)\n"
           "        if (get_cmap(p))\n"
           "            c += line[i];\n"      # line 12: the faulting read
           "    return c;\n"
           "}\n")
    r = rules_for(C_F, "c += line[i]", "p", 64, [["struct P *", "p"], ["int", "n"]])
    if r is not None:
        tgt = [x for x in by(r, role="target") if x["hops"] == [{"off": 16, "size": 24}]]
        check(any(x["object"]["enclosing"] for x in tgt),
              "J the block behind p->data, read through get_data, is the enclosing target")
        check(any(x["hops"] == [{"off": 8, "size": 24}] for x in by(r, why="guard")),
              "J the field get_cmap returns, which a guard tests, is carved")

    # (K) the pointer a string search returns into a field's buffer, kept in a local and moved
    # past the match (fluent-bit's p = strstr(r->end, "\r\n"); p += 2; p[val - 2]): the access's
    # object is the buffer behind the sink argument's field, and the sink argument itself is not
    # the target (the report names a neighbouring allocation)
    C_K = ("#include <string.h>\n"
           "struct R { int n; char *data; char *end; };\n"
           "int k(struct R *r, long val) {\n"
           "    char *p;\n"
           "    p = strstr(r->end, \"\\r\\n\");\n"
           "    if (!p) return 0;\n"
           "    p += 2;\n"
           "    return p[val - 2];\n"
           "}\n")
    r = rules_for(C_K, "return p[val - 2]", "r", 27, [["struct R *", "r"], ["long", "val"]])
    if r is not None:
        tgt = by(r, role="target")
        check(len(tgt) == 1 and tgt[0]["hops"] == [{"off": 16, "size": 24}] and tgt[0]["object"]["enclosing"],
              "K the buffer behind r->end, through strstr and p += 2, is the one enclosing target (%r)" % tgt)
        check(any(x["why"] == "sink.origin" and x["role"] == "arg" and not x["hops"] for x in r),
              "K the sink argument's own object is carved as an argument, not the target")

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
