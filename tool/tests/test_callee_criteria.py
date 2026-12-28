#!/usr/bin/env python3
"""carvecrit Step 9: the capture criteria across functions. An object F reaches only through a
module callee (a getter reading buf->data) is carved, where F's own lines never dereference it.

  For example, F calls a getter that calls another, whose
  memcpy(data, buffer->data + buffer->pos, len) reads buffer->data. Criteria from F's body
  alone would leave buffer->data an off-criteria null frontier, and the harness's run of the
  callee would fault before the report's access.

Checks: the composed rule (param 0, hop at data's offset, the whole allocation); a callee called
only after the access adds nothing; recursion ends; and the carver (natively, sanitizer calls
stubbed) carves data's object and links buf to it instead of leaving it UNRES off-criteria.
clang-14 (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture, carvecrit                                              # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


MOD = r"""
#include <string.h>
struct inner { long x; };
struct buf { int secure; unsigned used, pos; struct inner *late; char *data; };
unsigned get_data(struct buf *b, void *out, unsigned len) {
    if (b->pos + len > b->used) return 0;
    memcpy(out, b->data + b->pos, len);
    b->pos += len;
    return len;
}
int get_u8(struct buf *b, unsigned char *o) { return get_data(b, o, 1); }
int rec(struct buf *b, int n) { return n > 0 ? rec(b, n - 1) : get_u8(b, 0); }
long after_only(struct buf *b) { return b->late->x; }
int f(struct buf *b, const char *fmt, int n) {
    unsigned char c = 0;
    int i, r = 0;
    for (i = 0; i < n; i++)
        r += get_u8(b, &c) + rec(b, 2);
    r += fmt[n + c];
    if (r > 100)
        return (int)after_only(b);
    return r;
}
"""
if not shutil.which("clang-14"):
    print("  skip: no clang-14")
    print("\nALL TESTS PASSED")
    sys.exit(0)

d = tempfile.mkdtemp(prefix="vp_callee_")
open(f"{d}/m.c", "w").write(MOD)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-Wno-everything", f"{d}/m.c", "-o", f"{d}/m.ll"],
               check=True)
ll = open(f"{d}/m.ll").read()
line = next(i for i, l in enumerate(MOD.split("\n"), 1) if "fmt[n + c]" in l)
params = [["struct buf *", "b"], ["const char *", "fmt"], ["int", "n"]]
rules = carvecrit.vulnerability_rules(ll, "f", line, False, params, ["%struct.buf*", "i8*", "i32"],
                                      {"object_size": 8, "heap": True}, sink_arg=1)
cr = [r for r in rules if r["why"] == "callee.reads"]
data = [r for r in cr if r["root"] == {"param": 0} and [h["off"] for h in r["hops"]] == [24]]
check("the callee's read of b->data (offset 24) is a rule on param 0, the whole allocation",
      len(data) == 1 and data[0]["object"]["enclosing"] and data[0]["hops"][0]["size"] >= 32, rules)
check("a callee called only after the access (b->late, offset 16) adds no rule",
      not any(r["hops"] and r["hops"][0]["off"] == 16 for r in cr), cr)
check("recursion ends (rec calls itself) with the same rule", len(cr) == 1, cr)
# with no faulting access located, every call of F counts
rules2 = carvecrit.vulnerability_rules(ll, "f", line, False, params, ["%struct.buf*", "i8*", "i32"],
                                       {"object_size": 8, "heap": True}, sl={}, sink_arg=1)
check("no slice: every call of F, after_only's b->late too",
      sorted(r["hops"][0]["off"] for r in rules2 if r["why"] == "callee.reads") == [16, 24], rules2)

# Step 9 comes after Steps 3-8: in the criteria list and in the splice (budget priority)
whys = [r["why"] for r in rules]
check("the callees' rules follow every rule of Steps 3-8 in the criteria",
      "callee.reads" in whys and whys.index("callee.reads") == len(whys) - len(cr), whys)
c9 = {"root": {"param": 0}, "hops": [{"off": 24, "size": 32}], "role": "path", "why": "callee.reads",
      "object": {"size": 8, "enclosing": True, "array": None}}
plain = dict(c9, why="index", hops=[{"off": 16, "size": 32}], object=dict(c9["object"], enclosing=False))
sp = capture.rules_splice(params, [c9, plain])
check("the splice emits the callees' rules last, after a plain path rule",
      sp.find("{16, 32UL") < sp.find("{24, 32UL") and sp.find("vph1, 1, 8UL, 0UL, 1") > sp.find("vph0, 1, 8UL, 0UL, 0"),
      sp)

base = [r for r in rules if r["why"] != "callee.reads"]
if not hasattr(carvecrit, "own_criteria"):
    check("Step 9 counts its caps and gives own_criteria", False, "no Step 9")
else:
    # the caps are never silent: what they leave out is counted by reason
    saved = carvecrit.CALLEE_TOTAL
    carvecrit.CALLEE_TOTAL = 0
    carvecrit.vulnerability_rules(ll, "f", line, False, params, ["%struct.buf*", "i8*", "i32"],
                                  {"object_size": 8, "heap": True}, sink_arg=1)
    check("a rule the total cap drops is counted (DROPPED total 1)", carvecrit.DROPPED == {"total": 1},
          carvecrit.DROPPED)
    carvecrit.CALLEE_TOTAL = saved
    saved = carvecrit.CALLEE_DEPTH
    carvecrit.CALLEE_DEPTH = 1
    r1 = carvecrit.vulnerability_rules(ll, "f", line, False, params, ["%struct.buf*", "i8*", "i32"],
                                       {"object_size": 8, "heap": True}, sink_arg=1)
    check("a module callee below the depth cap is counted, not followed",
          carvecrit.DROPPED.get("depth", 0) >= 1 and not any(r["why"] == "callee.reads" for r in r1),
          carvecrit.DROPPED)
    carvecrit.CALLEE_DEPTH = saved

    # a candidate's own carve: the vulnerable criteria first and unchanged, then its module's own Step 9
    own = carvecrit.own_criteria(base, ll, "f")
    check("own_criteria keeps the vulnerable criteria first and adds the module's callee reads",
          own[:len(base)] == base and sorted(r["hops"][0]["off"] for r in own[len(base):]) == [16, 24], own)


# the carver, natively, on a fake buf whose data word points to a 16-byte array
def carve(rs, env=None):
    splice = capture.rules_splice(params, rs)
    probe = r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
struct inner { long x; };
struct buf { int secure; unsigned used, pos; struct inner *late; char *data; };
static char POOL[256];       /* the three objects apart, poison between them */
#define B (*(struct buf *)(void *)POOL)
#define D (POOL + 64)
#define FMT (POOL + 128)
static int in_buf(unsigned long a, void *b, unsigned long n) {
    return a >= (unsigned long)b && a < (unsigned long)b + n;
}
int __asan_address_is_poisoned(void const volatile *p) {
    unsigned long a = (unsigned long)p;
    return !(in_buf(a, &B, sizeof(struct buf)) || in_buf(a, D, 16) || in_buf(a, FMT, 8));
}
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
void F(struct buf *b, const char *fmt, int n) { """ + splice + r""" }
int main(void) {
    B.used = 16; B.data = D;
    if (!vp_carve_begin()) return 2;
    F(&B, FMT, 1);
    vp_carve_finish();
    return 0;
}
"""
    open(f"{d}/p.c", "w").write(probe)
    b = subprocess.run(["clang-14", "-O0", "-Wno-everything", f"{d}/p.c", "-o", f"{d}/p"], capture_output=True,
                       text=True)
    run = subprocess.run([f"{d}/p"], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1", **(env or {}))) \
        if b.returncode == 0 else None
    regs, args = capture.parse_carve(run.stderr) if run else ([], [])
    carve.args = args
    return regs, b.stderr[-800:]


regions, err = carve(rules)
sizes = sorted(r["size"] for r in regions)
check("the carver carves buf, fmt and data's object", 16 in sizes and len(regions) == 3, (err, sizes))
bufr = next((r for r in regions if r["size"] == 32), None)
dr = next((r for r in regions if r["size"] == 16), None)
check("buf's data word points to data's object, not an off-criteria frontier",
      bufr is not None and dr is not None
      and any(p["off"] == 24 and p["to_region"] == dr["id"] for p in bufr["pointers"])
      and not any(u["off"] == 24 for u in bufr.get("unresolved_pointers") or []),
      [(r["size"], r["pointers"], r.get("unresolved_pointers")) for r in regions])

# the budget reached: the regions Steps 3-8 carve are unchanged, the callee's object is left out
# and counted (budget_dropped)
# (ids, roles, sizes, bases relative to the first region's: the runs differ in ASLR alone)
sig = lambda rs: [(r["id"], r["role"], r["size"], int(r["base_addr"]) - int(rs[0]["base_addr"]),
                   r.get("pointers"), [(u["off"], u["reason"]) for u in r.get("unresolved_pointers") or []])
                  for r in rs]
before, _e = carve(base)
capped, _e = carve(rules, {"VPC_MAX_REGIONS": str(len(before))})
check("at the region budget the pre-existing regions are unchanged", sig(capped) == sig(before),
      (sig(before), sig(capped)))
doc = {"regions": capped, "criteria": rules, "args": carve.args,
       "budget": {"max_regions": len(before), "max_region_bytes": 65584, "max_total_bytes": 1 << 20,
                  "total_bytes_carved": sum(r["size"] for r in capped)}}
if hasattr(carvecrit, "budget_dropped"):
    check("budget_dropped counts the callee's rule the budget left out", carvecrit.budget_dropped(doc) == 1,
          carvecrit.budget_dropped(doc))
    doc_full = dict(doc, regions=regions, budget=dict(doc["budget"], max_regions=256))
    check("no budget reached: nothing counted", carvecrit.budget_dropped(doc_full) == 0)
else:
    check("budget_dropped counts the callee's rules the budget left out", False, "no budget_dropped")

# Step 10: F's own derefs on every path, also after the access (past the faulting
# line F calls session->hostkey->init(...), a word the carve would otherwise leave null)
MOD2 = r"""
struct method { const char *name; long len; int (*init)(void *); };
struct sess { char pad[16]; struct method *hk; char *buf; };
int g_init(void *s) { (void)s; return 7; }
int h(struct sess *s, const char *fmt, int n) {
    int r = fmt[n];
    if (r > 3)
        r += s->hk->init(s);
    return r;
}
"""
open(f"{d}/m2.c", "w").write(MOD2)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-Wno-everything", f"{d}/m2.c", "-o", f"{d}/m2.ll"],
               check=True)
ll2 = open(f"{d}/m2.ll").read()
line2 = next(i for i, l in enumerate(MOD2.split("\n"), 1) if "fmt[n]" in l)
params2 = [["struct sess *", "s"], ["const char *", "fmt"], ["int", "n"]]
rules10 = carvecrit.vulnerability_rules(ll2, "h", line2, False, params2, ["%struct.sess*", "i8*", "i32"],
                                        {"object_size": 8, "heap": True}, sink_arg=1)
own10 = [r for r in rules10 if r["why"] == "own.reads"]
check("Step 10: s->hk (offset 16), read after the access, is a rule on param 0 (own.reads)",
      any(r["root"] == {"param": 0} and [h["off"] for h in r["hops"]] == [16] for r in own10), rules10)
w10 = [r["why"] for r in rules10]
check("Step 10's rules come last in the criteria",
      bool(own10) and w10[-len(own10):] == ["own.reads"] * len(own10), w10)
sp10 = capture.rules_splice(params2, [dict(own10[0]) if own10 else {}, dict(c9)] if own10 else [c9])
check("the splice emits own.reads after callee.reads",
      bool(own10) and sp10.find("{24, 32UL") < sp10.find("{16, ") if own10 else False, sp10)
if own10:
    PROBE10 = r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
struct method { const char *name; long len; int (*init)(void *); };
struct sess { char pad[16]; struct method *hk; char *buf; };
int g_init(void *s) { (void)s; return 7; }
static char POOL[256];
#define S (*(struct sess *)(void *)POOL)
#define MT (*(struct method *)(void *)(POOL + 64))
#define FMT (POOL + 128)
static int in_buf(unsigned long a, void *b, unsigned long n) {
    return a >= (unsigned long)b && a < (unsigned long)b + n;
}
int __asan_address_is_poisoned(void const volatile *p) {
    unsigned long a = (unsigned long)p;
    return !(in_buf(a, &S, sizeof(struct sess)) || in_buf(a, &MT, sizeof(struct method)) || in_buf(a, FMT, 8));
}
int __sanitizer_get_ownership(const void *p) { (void)p; return 0; }
unsigned long __sanitizer_get_allocated_size(const void *p) { (void)p; return 0; }
void H(struct sess *s, const char *fmt, int n) { """ + capture.rules_splice(params2, rules10) + r""" }
int main(void) {
    S.hk = &MT; MT.init = g_init;
    if (!vp_carve_begin()) return 2;
    H(&S, FMT, 1);
    vp_carve_finish();
    return 0;
}
"""
    open(f"{d}/p10.c", "w").write(PROBE10)
    b10 = subprocess.run(["clang-14", "-O0", "-Wno-everything", f"{d}/p10.c", "-o", f"{d}/p10"],
                         capture_output=True, text=True)
    run10 = subprocess.run([f"{d}/p10"], capture_output=True, text=True,
                           env=dict(os.environ, VPC_MODE="carve", VPC_K="1")) if b10.returncode == 0 else None
    out10 = run10.stderr if run10 else ""
    regs10, _a10 = capture.parse_carve(out10) if run10 else ([], [])
    mt = next((r for r in regs10 if r["size"] == 24), None)
    check("the carver carves hk's object and names its init word as a function pointer (VPC CODE)",
          mt is not None and "VPC CODE %d 16 " % mt["id"] in out10,
          (b10.stderr[-400:], [(r["id"], r["size"]) for r in regs10], [l for l in out10.split("\n") if "CODE" in l]))
else:
    check("the carver carves hk's object and names its init word as a function pointer (VPC CODE)", False,
          "no Step 10")

if hasattr(carvecrit, "STEP10"):
    carvecrit.STEP10 = False
    r9 = carvecrit.vulnerability_rules(ll2, "h", line2, False, params2, ["%struct.sess*", "i8*", "i32"],
                                       {"object_size": 8, "heap": True}, sink_arg=1)
    carvecrit.STEP10 = True
    check("Step 10 switched off (STEP10 = False): the criteria are Steps 3-9's alone",
          r9 == [r for r in rules10 if r["why"] != "own.reads"], r9)
else:
    check("Step 10 switched off (STEP10 = False): the criteria are Steps 3-9's alone", False, "no STEP10")

shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
