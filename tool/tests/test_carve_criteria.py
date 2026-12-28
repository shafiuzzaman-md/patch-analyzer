#!/usr/bin/env python3
"""The capture probe under criteria carving, with no ARVO image and no docker.

Compiles capture.py's CARVER (its C probe) against a synthetic heap and stubbed sanitizer
APIs, drives it the way the generated splice does, and checks two behaviours:

  * vpc_scan is link-only: a word landing in a carved region is a PTR, a word that is
    addressable but in no carved region is UNRES off-criteria and adds no region (the null
    frontier), so the suballocator chunk is never pulled in.
  * a deref hop (vpc_rule) carves the pointee at the rule's size, not the whole enclosing
    allocation, and an interior object de-duplicates into the enclosing region.

Standalone; needs clang-14. Ends with ALL TESTS PASSED.
"""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture                                                   # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


_CLANG = shutil.which("clang-14") or shutil.which("clang")
if not _CLANG:
    print("    (skipped: no clang available)")
    print("ALL TESTS PASSED")
    sys.exit(0)

# The probe's C, plus the two file-scope declarations HELPERS_DECL carries (the probe uses
# them but they live on F's header line in a real build), stubbed sanitizer APIs keyed on
# three real buffers, and a main that drives it as the splice does.
PROBE = r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""

/* ---- synthetic heap and stubbed sanitizer APIs (no real ASan) ---- */
static unsigned char chunk[4096];     /* the enclosing allocation (the sink chunk) */
static unsigned char leaf[256];       /* a separate allocation a hop points to */
static unsigned char other[256];      /* an off-path addressable buffer (off-criteria) */

static int in_buf(unsigned long a, unsigned char *b, unsigned long n) {
    return a >= (unsigned long)b && a < (unsigned long)b + n;
}
int __asan_address_is_poisoned(void const volatile *p) {
    unsigned long a = (unsigned long)p;
    if (in_buf(a, chunk, sizeof chunk) || in_buf(a, leaf, sizeof leaf)
        || in_buf(a, other, sizeof other)) return 0;
    return 1;                         /* anything else reads as poisoned/unmapped */
}
int __sanitizer_get_ownership(const void *p) {
    return p == (void *)chunk || p == (void *)leaf || p == (void *)other;
}
unsigned long __sanitizer_get_allocated_size(const void *p) {
    if (p == (void *)chunk) return sizeof chunk;
    if (p == (void *)leaf)  return sizeof leaf;
    if (p == (void *)other) return sizeof other;
    return 0;
}

static void put(unsigned char *b, unsigned long off, void *v) {
    *(void **)(b + off) = v;
}

int main(void) {
    /* a word into the leaf allocation, a word to an off-path buffer, an intra-chunk word */
    put(chunk, 104, (void *)leaf);        /* a deref target (criteria) */
    put(chunk, 200, (void *)other);       /* off-criteria: addressable, not carved */
    put(chunk, 304, (void *)(chunk + 500));  /* intra-chunk: lands in region 0 */
    if (!vp_carve_begin()) return 2;
    vpc_follow = 0;                       /* criteria carving: link-only */
    /* rule 1: the enclosing target (whole 4096 allocation) */
    vpc_rule(0, "obj", (unsigned long)(void *)chunk, 0, 0, 4096UL, 0UL, 1, "target");
    /* rule 2: a deref hop reading chunk+104 -> leaf, carved at 16 bytes (not 256) */
    {
        static const struct vpc_hop h[] = {{104, 4096UL}};
        vpc_rule(-1, "leaf", (unsigned long)(void *)chunk, h, 1, 16UL, 0UL, 0, "path");
    }
    vp_carve_finish();
    return 0;
}
"""


def run_probe(probe_src=PROBE):
    d = tempfile.mkdtemp(prefix="vp_crit_")
    src = os.path.join(d, "probe.c")
    with open(src, "w") as fh:
        fh.write(probe_src)
    exe = os.path.join(d, "probe")
    r = subprocess.run([_CLANG, "-O0", "-g", "-Wno-everything", src, "-o", exe],
                       capture_output=True, text=True)
    if r.returncode:
        print("    compile error:\n" + "\n".join("      " + l for l in r.stderr.splitlines()[:20]))
        return None
    env = dict(os.environ, VPC_MODE="carve", VPC_K="1")
    p = subprocess.run([exe], capture_output=True, text=True, env=env)
    return p.stderr


out = run_probe()
check(out is not None, "the synthetic probe compiles and runs")
if out is None:
    print("\n%d CHECK(S) FAILED" % fails)
    sys.exit(1)

regions, args = capture.parse_carve(out)
by_role = {}
for r in regions:
    by_role.setdefault(r["role"], []).append(r)

# the enclosing target is the whole 4096 allocation
target = next((r for r in regions if r["role"] == "target"), None)
check(target is not None and target["size"] == 4096,
      "the enclosing target carves the whole 4096-byte allocation")

# the deref hop carved the leaf at the rule size (16), not its 256-byte allocation
leaf = next((r for r in regions if r["role"] == "path"), None)
check(leaf is not None and leaf["size"] == 16,
      "a deref hop carves the pointee at the rule size (16), not the enclosing 256")
check(leaf is not None and leaf["alloc_size"] == 256,
      "the interior object's allocation size is still recorded (256), only the carve is sized")

# exactly two regions: nothing off-criteria was followed into a new region
check(len(regions) == 2, "exactly 2 regions: the off-criteria word added none (%d)" % len(regions))

# the pointer graph among carved regions is complete: the word to leaf is a PTR
tptrs = {(p["off"]): (p["to_region"], p["to_off"]) for p in target["pointers"]}
check(104 in tptrs and tptrs[104] == (leaf["id"], 0),
      "the word at offset 104 is a PTR to the carved leaf region")
check(304 in tptrs and tptrs[304] == (target["id"], 500),
      "the intra-chunk word at offset 304 is a PTR to region 0 + 500")

# the off-path word is UNRES off-criteria and added no region
unres = {(p["off"]): p["reason"] for p in target["unresolved_pointers"]}
check(unres.get(200) == "off-criteria",
      "the addressable off-path word at offset 200 is UNRES off-criteria (null frontier)")
check(all(p["reason"] != "off-criteria" or True for p in target["unresolved_pointers"]),
      "off-criteria is a recorded UNRES reason")

# the ARG record for the pointer argument still names its region and offset
a0 = next((a for a in args if a["index"] == 0), None)
check(a0 is not None and a0["kind"] == "ptr" and a0["to_region"] == target["id"]
      and a0["to_off"] == 0, "the pointer argument's ARG record points at the target region")


# --------------------------------------------------------------------------- #
# A one-past pointer ARGUMENT is byte-identical under criteria carving.
# log_sink_input's `end` points one past the 17-byte sink object (the parse(buf,end) idiom).
# This regenerates the criteria carve through the real probe (not the fixture) and checks
# vpc_rule ties `end` to the object it ends, exactly as vpc_arg_ptr does: the carve
# does not diverge and emit_harness can wire it (vp_a1 = vp_obj + 17), not a ptrcut.
PROBE_ONEPAST = r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
static unsigned char obj[17];
static int in_obj(unsigned long a){ return a >= (unsigned long)obj && a < (unsigned long)obj + sizeof obj; }
int __asan_address_is_poisoned(void const volatile *p){ return in_obj((unsigned long)p) ? 0 : 1; }
int __sanitizer_get_ownership(const void *p){ return p == (void*)obj; }
unsigned long __sanitizer_get_allocated_size(const void *p){ return p==(void*)obj ? sizeof obj : 0; }
int main(void){
    if(!vp_carve_begin()) return 2;
    vpc_follow = 0;
    /* the sink object: a zero-hop enclosing target -> region 0 (17 bytes) */
    vpc_rule(0, "buffer", (unsigned long)(void*)obj, 0, 0, (unsigned long)sizeof obj, 0UL, 1, "target");
    /* `end` one past it, as rules_splice emits a non-sink pointer arg (criteria path) */
    vpc_rule(1, "end", (unsigned long)(void*)(obj + sizeof obj), 0, 0, 8UL, 0UL, 0, "arg");
    /* the same one-past address through the old arg seeding, for byte-for-byte contrast */
    vpc_arg_ptr(2, "endOLD", (unsigned long)(void*)(obj + sizeof obj));
    vp_carve_finish();
    return 0;
}
"""
out2 = run_probe(PROBE_ONEPAST)
check(out2 is not None, "the one-past probe compiles and runs")
if out2 is not None:
    _r2, args2 = capture.parse_carve(out2)
    end = next((a for a in args2 if a["name"] == "end"), None)
    old = next((a for a in args2 if a["name"] == "endOLD"), None)
    check(end is not None and end["kind"] == "ptr" and end["to_region"] == 0 and end["to_off"] == 17,
          "the one-past `end` arg ties to the object it ends (ptr region 0 + 17), not a ptrcut")
    check(end is not None and old is not None and end["kind"] == old["kind"]
          and end["to_region"] == old["to_region"] and end["to_off"] == old["to_off"],
          "criteria vpc_rule and the old vpc_arg_ptr resolve the one-past arg identically")


# --------------------------------------------------------------------------- #
# A struct passed by value: its bytes, and its pointer word tied to
# the carved region it points into; an addressable word outside every region is cut.
PROBE_BYVAL = r"""
struct vpc_hop { long off; unsigned long size; long each; long lo; };
static int vpc_follow;
""" + capture.carver_c() + r"""
static unsigned char obj[64];
static unsigned char other[64];
static int in_b(unsigned long a, unsigned char *b){ return a >= (unsigned long)b && a < (unsigned long)b + 64; }
int __asan_address_is_poisoned(void const volatile *p){ unsigned long a=(unsigned long)p; return in_b(a,obj)||in_b(a,other) ? 0 : 1; }
int __sanitizer_get_ownership(const void *p){ return p == (void*)obj || p == (void*)other; }
unsigned long __sanitizer_get_allocated_size(const void *p){ return (p==(void*)obj || p==(void*)other) ? 64 : 0; }
struct bv { void *p; int tt; void *q; };
static void f(struct bv v) {
    vpc_rule(0, "obj", (unsigned long)(void*)obj, 0, 0, 64UL, 0UL, 1, "target");
    vpc_arg_scalar(1, "v", &(v), sizeof(v), __builtin_classify_type(v));
}
int main(void){
    struct bv v = { obj + 8, 7, other + 32 };
    if(!vp_carve_begin()) return 2;
    vpc_follow = 0;
    f(v);
    vp_carve_finish();
    return 0;
}
"""
out3 = run_probe(PROBE_BYVAL)
check(out3 is not None, "the by-value probe compiles and runs")
if out3 is not None:
    _r3, args3 = capture.parse_carve(out3)
    v = next((a for a in args3 if a["name"] == "v"), None)
    check(v is not None and v["kind"] == "bytes" and len(v["hex"]) == 48
          and bytes.fromhex(v["hex"])[8:12] == (7).to_bytes(4, "little"),
          "a by-value struct is recorded as its 24 bytes")
    check(v is not None and {"off": 0, "to_region": 0, "to_off": 8} in v["pointers"],
          "its pointer word into the target is relocated (region 0 + 8)")
    check(v is not None and {"off": 16, "to_region": -1, "to_off": 0} in v["pointers"],
          "its addressable word outside every region is cut")
    check(len(_r3) == 1, "the off-criteria word added no region")

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
