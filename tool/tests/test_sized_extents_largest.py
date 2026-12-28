#!/usr/bin/env python3
"""Every rule that reaches an object asks the largest size any rule asks of it (capture.sized_extents), so
the first rule to reach it carves what all of them read. An object carved at the 360 bytes the rule of its
word at 352 asks would leave its words at 400 and 408 outside the region.
Host only; needs clang. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import capture                                                   # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:1200]}")


def rule(hops, size, enclosing, role="path", why="loads_through", array=None):
    return {"root": {"param": 0}, "hops": [{"off": o, "size": s} for o, s in hops],
            "object": {"size": size, "enclosing": enclosing, "array": array}, "role": role, "why": why}


# the rules on abfd->tdata (the word at 272): the nullcheck of its word at 352 sorts first
RULES = [rule([], 304, True, "target", "sink.origin"),
         rule([(272, 304)], 472, False),
         rule([(272, 304), (352, 360)], 8, True, why="nullcheck"),
         rule([(272, 304), (400, 408)], 144, True, why="nullcheck"),
         rule([(272, 304), (408, 472)], 8, True, why="nullcheck"),
         rule([(272, 280)], 8, True, why="callee.reads")]
TD = (("param", 0), (272,))
m = capture.sized_extents(RULES)
check("the object behind the word at 272 is asked 472 bytes, the largest any rule asks", m.get(TD) == 472, m)
check("the argument object is asked 304, by the hops through it (the whole-allocation rule asks no size)",
      m.get((("param", 0), ())) == 304, m)
check("an object only whole-allocation rules reach is asked no size", (("param", 0), (272, 352)) not in m, m)
e = dict(rule([(8, 16)], 24, False), hops=[{"off": 8, "size": 16, "each": 8}])
check("an each hop asks no size of its array",
      capture.sized_extents([e]) == {(("param", 0), (8,)): 24}, capture.sized_extents([e]))
a = rule([(8, 16)], 4, False, array={"stride": 4, "count": 10})
check("an array terminal asks its stride times its count", capture.sized_extents([a]).get((("param", 0), (8,))) == 40)
check("no rule, no size", capture.sized_extents(None) == {} and capture.sized_extents([]) == {})

P = [("struct A *", "a")]
splice = capture.rules_splice(P, RULES)
check("each rule's hop into the object carries 472", "{272, 304UL, 0, 0}, {352, 472UL, 0, 0}" in splice
      and "{272, 304UL, 0, 0}, {400, 472UL, 0, 0}" in splice and "{408, 472UL, 0, 0}" in splice, splice)
check("the terminal rule asks 472 as it did", ", 472UL, 0UL, 0, \"path\")" in splice, splice)
check("a whole-allocation terminal stays whole", ", 8UL, 0UL, 1, \"path\")" in splice, splice)
one = capture.rules_splice(P, [rule([(8, 24)], 16, False)])
check("a rule alone asks its own sizes", "{8, 24UL, 0, 0}" in one and ", 16UL, 0UL, 0, \"path\")" in one, one)

_CLANG = shutil.which("clang-14") or shutil.which("clang")
if not _CLANG:
    print("    (skipped the probe: no clang)")
else:
    def carve(sp):
        """The regions the carver takes on a synthetic heap: abfd (an allocation of 304 bytes) and its tdata, 512
        bytes inside an arena chunk the allocator does not own, with words at 352, 400 and 408."""
        src = r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
static unsigned char abfd[304], arena[1024], x[8], y[144], z[8];
static int in_b(unsigned long a, unsigned char *b, unsigned long n){ return a >= (unsigned long)b && a < (unsigned long)b + n; }
int __asan_address_is_poisoned(void const volatile *p){ unsigned long a=(unsigned long)p;
    return in_b(a, abfd, 304) || in_b(a, arena, 1024) || in_b(a, x, 8) || in_b(a, y, 144) || in_b(a, z, 8) ? 0 : 1; }
int __sanitizer_get_ownership(const void *p){ return p==(void*)abfd || p==(void*)x || p==(void*)y || p==(void*)z; }
unsigned long __sanitizer_get_allocated_size(const void *p){
    return p==(void*)abfd ? 304 : p==(void*)y ? 144 : p==(void*)x || p==(void*)z ? 8 : 0; }
struct A { char b[304]; };
static void f(struct A *a) { if (!vp_carve_begin()) return; SPLICE vp_carve_finish(); }
int main(void){
    unsigned char *td = arena + 64;
    *(void **)(abfd + 272) = td;
    *(void **)(td + 352) = x; *(void **)(td + 400) = y; *(void **)(td + 408) = z;
    f((struct A *)abfd);
    return 0;
}
""".replace("SPLICE", sp)
        dd = tempfile.mkdtemp(prefix="vp_sized_extents_largest_")
        with open(os.path.join(dd, "p.c"), "w") as fh:
            fh.write(src.replace("%%", "%"))
        r = subprocess.run([_CLANG, "-O0", "-g", "-Wno-everything", os.path.join(dd, "p.c"), "-o",
                            os.path.join(dd, "p")], capture_output=True, text=True)
        if r.returncode:
            shutil.rmtree(dd, ignore_errors=True)
            return None, r.stderr[:600]
        out = subprocess.run([os.path.join(dd, "p")], capture_output=True, text=True,
                             env=dict(os.environ, VPC_MODE="carve", VPC_K="1")).stderr
        shutil.rmtree(dd, ignore_errors=True)
        regions, args = capture.parse_carve(out)
        a0 = next((q for q in args if q["index"] == 0), {})
        ab = next((q for q in regions if q["id"] == a0.get("to_region")), {})
        w = next((q for q in ab.get("pointers") or [] if int(q["off"]) == 272), None)
        td = next((q for q in regions if w and q["id"] == w["to_region"]), {})
        return (td, regions), out

    keep = capture.sized_extents
    capture.sized_extents = lambda rules: {}
    old, shown = carve(capture.rules_splice(P, RULES))
    capture.sized_extents = keep
    check("the probe compiles", old is not None, shown)
    if old is not None:
        td, regions = old
        check("the finding: the first rule's 360 bytes are all the object gets, its words at 400 and 408 are not in it",
              td.get("size") == 360 and sorted(int(q["off"]) for q in td.get("pointers") or []) == [352],
              (td.get("size"), td.get("pointers"), shown[-600:]))
    new, shown = carve(splice)
    check("the probe compiles with the rules' common size", new is not None, shown)
    if new is not None:
        td, regions = new
        check("the object is carved once at 472 bytes", td.get("size") == 472
              and sum(1 for q in regions if q["size"] in (360, 408, 472)) == 1,
              [(q["id"], q["role"], q["size"]) for q in regions])
        check("its words at 352, 400 and 408 point to the three objects, whole",
              sorted(int(q["off"]) for q in td.get("pointers") or []) == [352, 400, 408]
              and sorted(q["size"] for q in regions if q["id"] in {p["to_region"] for p in td.get("pointers") or []})
              == [8, 8, 144], (td.get("pointers"), [(q["id"], q["size"]) for q in regions]))
        check("the arena chunk around it is not carved", all(q["size"] < 1024 for q in regions),
              [(q["id"], q["size"]) for q in regions])

if fails:
    print("FAILURES: " + "; ".join(fails)); sys.exit(1)
print("ALL TESTS PASSED")
