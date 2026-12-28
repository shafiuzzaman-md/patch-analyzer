#!/usr/bin/env python3
"""Backward carving: an object F reads below where its pointer lands (as in
memcmp(s->cur[-1].val.name, ..): the stack cursor s->cur points at element 1, and the name word
F follows sits in element 0, 8 bytes below it).

  * carvecrit keeps a negative terminal read offset as object.lo, and dedup keeps the lowest.
  * capture.left_margins takes one lower edge per object (root + hop offsets) over all rules.
  * the carver, driven by rules_splice's own statements with the loads_through rule FIRST (the
    order in which the element would be carved forward from the cursor, 16 bytes), carves the
    element with the bytes below it, so the chain s -> cur -> [-8] -> name resolves.

Host only; needs clang. Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture                                                   # noqa: E402
import carvecrit                                                 # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


# 1. the rules as carvecrit builds them for s->cur[-1].type / s->cur[-1].val.name
lt = carvecrit._rule({"param": 0}, [{"off": 8, "size": 24}], 16, False, None, "path",
                     "loads_through", -16)
check(lt["object"].get("lo") == -16, "a terminal read 16 bytes below the object is object.lo -16")
same = carvecrit._rule({"param": 0}, [{"off": 8, "size": 24}], 16, False, None, "path", "dominates")
d = carvecrit.dedup([same, lt])
check(len(d) == 1 and d[0]["object"].get("lo") == -16, "dedup keeps the merged rules' lowest lo")
tgt = carvecrit._rule({"param": 0}, [{"off": 8, "size": 24}, {"off": -8, "size": 16}], 9, True,
                      None, "target", "index")
arg = carvecrit._rule({"param": 0}, [], 24, False, None, "arg", "sink.origin")
rules = [lt, tgt, arg]
m = capture.left_margins(rules)
check(m.get((("param", 0), (8,))) == -16,
      "one lower edge for the element object, over the -8 hop and the -16 read: %r" % m)
check(m.get((("param", 0), ())) is None, "the argument object read at +8 gets no margin")

# 1b. the criteria from IR: s->cur[-1] handed to a call and its name word followed
MOD = """struct o { int type; int pad; char *name; };
struct S { long a; struct o *cur; long b; };
extern int has(struct o *x, int t);
extern int cmp(const char *a, const char *b, unsigned long n);
int f(struct S *s) {
  if (has(&s->cur[-1], 3))
    return cmp(s->cur[-1].name, "FontName", 9);
  return 0;
}
"""
_CL = shutil.which("clang-14")
if _CL:
    import slice as S
    dm = tempfile.mkdtemp(prefix="vp_lom_")
    with open(os.path.join(dm, "m.c"), "w") as fh:
        fh.write(MOD)
    subprocess.run([_CL, "-S", "-emit-llvm", "-g", "-O0", os.path.join(dm, "m.c"), "-o",
                    os.path.join(dm, "m.ll")], check=True)
    ll = open(os.path.join(dm, "m.ll")).read()
    p_, _l, t_ = S._function(S.ssa_form(ll), "f")
    got = carvecrit.vulnerability_rules(ll, "f", 7, False, [["struct S *", "s"]], t_,
                                        {"object_size": 9, "heap": True})
    el = [r for r in got if r["hops"] == [{"off": 8, "size": 24}]]
    check(any(int(r["object"].get("lo") or 0) == -16 for r in el),
          "a pointer 16 bytes below the cursor handed to a call carves the object down to -16: %r"
          % [(r["why"], r["object"]) for r in el])
    check(capture.left_margins(got).get((("param", 0), (8,))) == -16,
          "and every rule on that object carves it from there")

# 2. the carver, driven by the splice (loads_through first), against a synthetic heap
_CLANG = shutil.which("clang-14") or shutil.which("clang")
if not _CLANG:
    print("    (skipped the probe: no clang)")
else:
    splice = capture.rules_splice([("struct S *", "s")], rules)
    check("vpc_rule_lo(" in splice and "{8, 24UL, 0, 0}" in splice and "{-8, 16UL, 0, -16}" in splice,
          "the splice carries the margin on the hop and the terminal")
    src = r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
static unsigned char elems[64];      /* the stack: 4 elements of 16 bytes, one allocation */
static unsigned char sbuf[24];       /* struct S { long a; void *cur; long b; } */
static unsigned char name[9];        /* the string element 0's name word points to */
static int in_b(unsigned long a, unsigned char *b, unsigned long n){ return a >= (unsigned long)b && a < (unsigned long)b + n; }
int __asan_address_is_poisoned(void const volatile *p){ unsigned long a=(unsigned long)p;
    return in_b(a, elems, 64) || in_b(a, sbuf, 24) || in_b(a, name, 9) ? 0 : 1; }
int __sanitizer_get_ownership(const void *p){ return p==(void*)elems || p==(void*)sbuf || p==(void*)name; }
unsigned long __sanitizer_get_allocated_size(const void *p){
    return p==(void*)elems ? 64 : p==(void*)sbuf ? 24 : p==(void*)name ? 9 : 0; }
struct S { long a; void *cur; long b; };
static void f(struct S *s) { if (!vp_carve_begin()) return; SPLICE vp_carve_finish(); }
int main(void){
    *(void **)(elems + 8) = name;    /* element 0's val.name */
    *(void **)(sbuf + 8) = elems + 16; /* s->cur at element 1 */
    f((struct S *)sbuf);
    return 0;
}
""".replace("SPLICE", splice)
    dd = tempfile.mkdtemp(prefix="vp_lo_")
    with open(os.path.join(dd, "p.c"), "w") as fh:
        fh.write(src)
    r = subprocess.run([_CLANG, "-O0", "-g", "-Wno-everything", os.path.join(dd, "p.c"), "-o",
                        os.path.join(dd, "p")], capture_output=True, text=True)
    check(r.returncode == 0, "the probe compiles" + ("" if r.returncode == 0 else ": " + r.stderr[:400]))
    if r.returncode == 0:
        out = subprocess.run([os.path.join(dd, "p")], capture_output=True, text=True,
                             env=dict(os.environ, VPC_MODE="carve", VPC_K="1")).stderr
        regions, args = capture.parse_carve(out)

        class C:
            def __init__(self):
                self.regions = {x["id"]: x for x in regions}

            def arg(self, k):
                return next((a for a in args if a["index"] == k), None)

            def pointer_at(self, rid, off):
                return next((p for p in self.regions[rid].get("pointers") or []
                             if int(p["off"]) == off), None)

            def unresolved_at(self, rid, off):
                return None
        c = C()
        el = [x for x in regions if x["role"] == "path"]
        check(len(el) == 1 and el[0]["size"] == 32,
              "the element is carved once, with the 16 bytes below the cursor (32): %r"
              % [(x["role"], x["size"]) for x in regions])
        try:
            rr, oo = carvecrit.resolve_chain({"param": 0}, tgt["hops"], 0, c)
            nm = next((x for x in regions if x["id"] == rr), {})
            check(nm.get("size") == 9 and oo == 0, "s -> cur -> [-8] resolves to the 9-byte name")
        except RuntimeError as e:
            check(False, "s -> cur -> [-8] resolves to the 9-byte name: " + str(e))

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
