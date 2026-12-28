#!/usr/bin/env python3
"""A block of the program's own allocator is not the object (allocator.py).

ASan reports one allocation where the program's own allocator carved many objects out of
one block (allocator_block_array: a 65584-byte chunk holding the context, the xref table and the
1840-byte xref array), so an off-by-one past the indexed array stays inside the block and
the checker never sees it. The agent names the object, the program sizes it on a fresh
capture, the tool validates the measurement and makes that object the sink object:

  the allocator question and the parse of its answer (true, false, not an answer)
  the validation of a measured extent: the accept case and each refusal
  the split of an allocator_block_array-shaped carve: sink 1840, rz 40, limit 46 (assume_for), the deciding bytes at
    sink offset 1016, ctx -> block + 88, entry -> sink + 1000, the array word -> the sink
  the probe: the extent call only where allocator.json says so, its record parsed, a fault
    in an expression caught, carve.json's object_extent
  CarveProposer with a scripted agent: asked, CARVE_NEEDS_EXTENT; false, the block as
    the sink; a false refuted by SANITIZER_NOT_REPRODUCED, asked once more; a valid extent,
    the split; an invalid one, EXTENT_REJECTED and the question again
  VP_S follows the extent in every later phase (carve_plan.json, targetspec at import)

The allocator_block_array shape is a small module written here, so analyse() runs the tool's own slice
over it (clang-14 and opt-14; those parts say so and skip without them). No ARVO image.
Ends with ALL TESTS PASSED.
"""
import json, os, shutil, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")      # a target these checks never read
os.environ.setdefault("VP_HARNESS", "reference")    # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import allocator, capture, materialize, targetspec, engine, synthesize   # noqa: E402
import signals as SIG                                                     # noqa: E402
from targetspec import Target                                             # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


_CLANG = shutil.which("clang-14")
_TOOLS = bool(_CLANG and shutil.which("opt-14"))

# --------------------------------------------------------------------------- #
# The allocator_block_array shape: one block of a toy allocator holds the context (at 88), the xref
# table (at 19152: xref_size at 19168, xref at 19176) and the 46-entry xref array (at 47608,
# 40-byte entries, the cache pointer at 32). The allocator records each object's size in
# the word before it, which toy_object_size reads, as gs_object_size reads its header.
# --------------------------------------------------------------------------- #
MODULE = r"""typedef struct { long long offset; unsigned int generation_num; } uncompressed_t;
typedef struct { long long compressed_stream_num; unsigned int object_index; } compressed_t;
typedef struct xref_entry_s {
    int type;
    int free;
    long long object_num;
    union { uncompressed_t uncompressed; compressed_t compressed; } u;
    void *cache;
} xref_entry;
typedef struct { char common[16]; unsigned long long xref_size; xref_entry *xref; } xref_table_t;
typedef struct { char pad[8]; void *memory; xref_table_t *xref_table; } pdf_context;
unsigned long toy_object_size(const void *p)
{
    return ((const unsigned long *)p)[-1];
}

int deref_compressed(pdf_context *ctx, unsigned long obj, unsigned long gen, void **object,
                     const xref_entry *entry)
{
    xref_entry *compressed_entry = &ctx->xref_table->xref[entry->u.compressed.compressed_stream_num];
    if (compressed_entry->cache == 0)
        return 1;
    (void)obj; (void)gen; (void)object;
    return 0;
}
"""
FAULT = 1 + MODULE.split("\n").index("    if (compressed_entry->cache == 0)")
FIRST = 1 + next(i for i, l in enumerate(MODULE.split("\n")) if l.startswith("int deref_compressed"))
BLOCK, CTX, TABLE, XREF, ENTRY, SIZE = 65584, 88, 19152, 47608, 48608, 1840
BASE = 0x631000050800
POINTER, SIZE_EXPR = "ctx->xref_table->xref", "toy_object_size(ctx->xref_table->xref)"


def block_bytes():
    raw = bytearray(BLOCK)
    struct.pack_into("<Q", raw, TABLE + 16, 46)                 # xref_size
    struct.pack_into("<Q", raw, XREF - 8, SIZE)                 # the allocator's size word
    struct.pack_into("<Q", raw, ENTRY + 16, 762)                # entry 25's stream number
    return raw


def carve_doc(extent=None):
    d = {"format": "carve/v1", "target": "fixalloc", "function": "deref_compressed",
         "pointer_bytes": 8,
         "crash": {"kind": "heap-buffer-overflow", "line": FAULT, "access_bytes": 8,
                   "write": False, "side": "right", "object_size": BLOCK, "past_bytes": 12536},
         "regions": [
             {"id": 0, "role": "target", "base_addr": str(BASE), "size": BLOCK,
              "alloc_size": BLOCK, "alloc_kind": "heap", "ownership": True, "truncated": False,
              "global_name": None, "bytes_inline": block_bytes().hex(), "bytes_file": None,
              "pointers": [{"off": CTX + 16, "to_region": 0, "to_off": TABLE},       # ctx->xref_table
                           {"off": TABLE + 24, "to_region": 0, "to_off": XREF},     # table->xref
                           {"off": XREF + 32, "to_region": 0, "to_off": 30000},     # xref[0].cache
                           {"off": XREF + 72, "to_region": 0, "to_off": XREF + 400}],
              "unresolved_pointers": [{"off": XREF + 112, "addr": "7", "reason": "off-criteria"}]},
             {"id": 1, "role": "arg", "base_addr": "4096", "size": 8, "alloc_size": None,
              "alloc_kind": "unknown", "ownership": False, "truncated": False,
              "global_name": None, "bytes_inline": "00" * 8, "bytes_file": None,
              "pointers": [], "unresolved_pointers": []},
             {"id": 2, "role": "reached", "base_addr": "8192", "size": 16, "alloc_size": 16,
              "alloc_kind": "heap", "ownership": True, "truncated": False,
              "global_name": None, "bytes_inline": "00" * 16, "bytes_file": None,
              "pointers": [{"off": 8, "to_region": 0, "to_off": XREF + 80}],
              "unresolved_pointers": []}],
         "args": [{"index": 0, "name": "ctx", "kind": "ptr", "to_region": 0, "to_off": CTX},
                  {"index": 1, "name": "obj", "kind": "int", "value": 25},
                  {"index": 2, "name": "gen", "kind": "int", "value": 0},
                  {"index": 3, "name": "object", "kind": "ptr", "to_region": 1, "to_off": 0},
                  {"index": 4, "name": "entry", "kind": "ptr", "to_region": 0, "to_off": ENTRY}],
         "target_region": 0,
         "faulting": {"fault_addr": str(BASE + XREF + 762 * 40 + 32), "in_region": None,
                      "in_region_off": None}}
    if extent is not None:
        d["object_extent"] = extent
    return d


def extent_rec(addr=BASE + XREF, size=SIZE, **kw):
    return dict({"addr": str(addr), "size": size, "region": 0, "off": addr - BASE,
                 "pointer": POINTER, "size_expr": SIZE_EXPR, "evidence": "toy.c:12"}, **kw)


# The plan analyse() derives over the whole block (the fixture plan_allocator_block_array.json's numbers).
PLAN = {"index": {"region": 0, "off": ENTRY + 16, "width": 8, "carved_value": 762,
                  "array_base_off": XREF, "stride": 40, "field_off": 32, "access_width": 8},
        "rz": 24}

# --------------------------------------------------------------------------- #
# 1. The question and the parse of its answer.
# --------------------------------------------------------------------------- #
p = allocator.prompt("deref_compressed", "int deref_compressed(pdf_context *ctx, ...)",
                     "ERROR: AddressSanitizer: heap-buffer-overflow\nallocated by thread T0 here:",
                     FAULT, "   18      if (compressed_entry->cache == 0)", BLOCK, XREF, 40, 762)
check(all(s in p for s in ("65584 bytes", "starts 47608 bytes into it", "40 bytes apart",
                           "the index was 762", "allocated by thread T0 here:",
                           "compressed_entry->cache", "deref_compressed")),
      "the question carries the report, the function, the faulting line, the block, base and stride")
check('{"custom_allocator": true, "pointer": "...", "size": "...", "evidence": "file:line"}' in p
      and '{"custom_allocator": false, "evidence": "file:line"}' in p,
      "and asks for one JSON object, true with pointer, size and evidence, or false")
check("mcp__src__read" not in p and "mcp__src__read" in allocator.prompt(
    "f", "s", "r", 1, "x", 1, 1, 1, 1, tools=True), "the tree's tools are named only where served")
check("NOT ACCEPTED" not in p, "a first question carries no refusal")
p2 = allocator.prompt("f", "s", "r", 1, "x", BLOCK, XREF, 40, 762, refused=(
    "EXTENT_REJECTED", SIG.text("EXTENT_REJECTED"), "the size runs past the block",
    [{"pointer": "a->b", "size": "sz(a)", "why": "the pointer evaluates to block offset 4"}]))
check("EXTENT_REJECTED" in p2 and "the size runs past the block" in p2
      and "pointer `a->b`, size `sz(a)`: the pointer evaluates to block offset 4" in p2,
      "a refused answer comes back with its signal, the detail and the answers refused so far")

ans, why = allocator.parse('Reading pdf_xref.c:\n```json\n{"custom_allocator": true, "pointer": '
                           '" ctx->xref_table->xref ", "size": "gs_object_size(ctx->memory, '
                           'ctx->xref_table->xref)", "evidence": "pdf/pdf_xref.c:120"}\n```\nDone.')
check(why is None and ans == {"custom_allocator": True, "pointer": "ctx->xref_table->xref",
                              "size": "gs_object_size(ctx->memory, ctx->xref_table->xref)",
                              "evidence": "pdf/pdf_xref.c:120"},
      "a true answer is parsed out of prose and a fence, its expressions stripped")
ans, why = allocator.parse('{"custom_allocator": false, "evidence": "malloc(sizeof *t) at t.c:9"}')
check(ans == {"custom_allocator": False, "evidence": "malloc(sizeof *t) at t.c:9"} and why is None,
      "a false answer is parsed, with its evidence")
ans, why = allocator.parse('first {"note": 1} then {"custom_allocator": false}')
check(ans is not None and ans["custom_allocator"] is False,
      "the first JSON object carrying custom_allocator is the answer, not the first object")
for reply, what in (("I think it is a pool allocator.", "no JSON at all"),
                    ('{"pointer": "p"}', "no custom_allocator"),
                    ('{"custom_allocator": "yes", "pointer": "p", "size": "s"}', "a non-boolean"),
                    ('{"custom_allocator": true, "pointer": "p"}', "no size"),
                    ('{"custom_allocator": true, "pointer": "p; exit(0)", "size": "s"}', "a statement"),
                    ('{"custom_allocator": true, "pointer": "p", "size": "f(p\\n)"}', "a newline"),
                    ('{"custom_allocator": true, "pointer": "f(p", "size": "s"}', "unbalanced"),
                    ('{"custom_allocator": true, "pointer": "p /* c */", "size": "s"}', "a comment"),
                    ("", "an empty reply")):
    ans, why = allocator.parse(reply)
    check(ans is None and bool(why), "not an answer: %s (%s)" % (what, why))

crash = ("INFO: Seed: 1\n==14==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6310\n"
         "READ of size 8\n    #0 0xffeb2a in deref\n\nallocated by thread T0 here:\n"
         "    #1 0x8e8381 in gs_heap_alloc_bytes\nSUMMARY: AddressSanitizer: heap-buffer-overflow\n"
         "Shadow bytes around the buggy address:\n  0x0c62: fa fa\n")
rep = allocator.sanitizer_report(crash)
check(rep.startswith("==14==ERROR") and "gs_heap_alloc_bytes" in rep and rep.endswith("heap-buffer-overflow")
      and "Shadow" not in rep and "Seed" not in rep,
      "the report given is the sanitizer's, from ERROR through SUMMARY, the allocation stack kept")
module = '/* header */\n#include "shim.h"\n#line 1 "toy.c"\n' + MODULE
sig, text = allocator.excerpt(module, "deref_compressed", FAULT)
check(sig.startswith("int deref_compressed(pdf_context *ctx,") and sig.endswith("*entry)"),
      "F's signature comes from the module, on one line")
check(text.splitlines()[0].split()[0] == str(FIRST)
      and text.splitlines()[-1].split(None, 1) == [str(FAULT), "if (compressed_entry->cache == 0)"],
      "the excerpt runs from F's header to the faulting line, in the file's own numbering")

# --------------------------------------------------------------------------- #
# 2. The trigger and the round's move.
# --------------------------------------------------------------------------- #
tdir = tempfile.mkdtemp(prefix="vp_alloc_")
carve = materialize.Carve(carve_doc(), tdir)
check(allocator.asks(carve, PLAN), "the array starts 47608 bytes into a heap block: the agent is asked")
check(not allocator.asks(carve, dict(PLAN, index=dict(PLAN["index"], array_base_off=0))),
      "an array at the block's start does not trigger (the block may be the array)")
check(not allocator.asks(carve, {"decide_region": 0}), "an object-is-input plan does not trigger")
nonheap = materialize.Carve(carve_doc(), tdir)
nonheap.regions[0] = dict(nonheap.regions[0], alloc_kind="unknown")
check(not allocator.asks(nonheap, PLAN), "nor does a target region the allocator API did not own")
check(allocator.step(carve, PLAN, tdir) == ("ask", None), "no allocator.json and no extent: ask")
allocator.save(tdir, {"custom_allocator": False, "evidence": "one malloc"})
check(allocator.step(carve, PLAN, tdir)[0] == "ask",
      "allocator.json false against a carve with ctx in the block before the array: asked once more")
_plain = materialize.Carve(carve_doc(), tdir)
_plain.d["args"] = [a for a in _plain.d["args"] if a.get("name") != "ctx"]
check(allocator.step(_plain, PLAN, tdir)[0] == "block", "allocator.json false, nothing in the carve against it: the block")
check(allocator.step(carve, PLAN, tdir, refuted=True)[0] == "ask",
      "a false the last round refuted (the block as the sink, the report not reproduced): ask again")
allocator.save(tdir, {"custom_allocator": False, "evidence": "one malloc",
                      "refuted": {"signal": "SANITIZER_NOT_REPRODUCED", "detail": "SEGV"}})
check(allocator.step(carve, PLAN, tdir, refuted=True)[0] == "block",
      "a false given after a refutation: the block, not asked a third time")
allocator.save(tdir, {"custom_allocator": True, "pointer": POINTER, "size": SIZE_EXPR, "evidence": ""})
check(allocator.step(carve, PLAN, tdir)[0] == "recapture",
      "allocator.json true and no extent in the carve: the capture has to run again")
check(allocator.requested(tdir) == {"pointer": POINTER, "size": SIZE_EXPR, "evidence": ""},
      "and the capture is asked to evaluate its two expressions")
measured = materialize.Carve(carve_doc(extent_rec()), tdir)
check(allocator.step(measured, PLAN, tdir)[0] == "validate", "the carve measured them: validate")
stale = materialize.Carve(carve_doc(extent_rec(pointer="ctx->other")), tdir)
check(allocator.step(stale, PLAN, tdir)[0] == "recapture",
      "a carve that measured other expressions is stale: capture again, no question")
check(allocator.step(measured, PLAN, tdir, rejected=True)[0] == "ask",
      "after EXTENT_REJECTED the agent is asked again")
os.remove(allocator.path(tdir))
check(allocator.step(measured, PLAN, tdir)[0] == "validate",
      "an extent in the carve is validated even with no allocator.json beside it")
check(allocator.requested(tdir) is None, "no allocator.json: the probe evaluates nothing")

# --------------------------------------------------------------------------- #
# 3. Validation: the program measured it, the tool checks it.
# --------------------------------------------------------------------------- #
def rejection(ext, plan=PLAN, **doc):
    d = carve_doc(ext)
    d.update(doc)
    return materialize.extent_rejection(materialize.Carve(d, tdir), plan)


check(rejection(extent_rec()) is None, "accepted: the array's start, 1840 bytes, the fault outside")
for ext, kw, part, what in (
        (dict(extent_rec(), addr=None, error="evaluating the pointer expression faulted"), {},
         "faulted", "no measurement (the expression faulted)"),
        (extent_rec(addr=BASE + XREF - 8), {}, "block offset 47600", "the pointer is not the array's start"),
        (extent_rec(addr=BASE + BLOCK + 64), {}, "outside the 65584-byte block", "the pointer is outside the block"),
        (extent_rec(size=BLOCK - XREF + 8), {}, "runs past the 65584-byte block", "the object runs past the block"),
        (extent_rec(size=32), {}, "less than one 40-byte element", "smaller than one element"),
        (extent_rec(), {"faulting": {"fault_addr": str(BASE + XREF + 1000)}},
         "lies inside", "the reported fault inside the object"),
        (extent_rec(), {"faulting": {"fault_addr": None}}, "no fault address", "no fault address to check")):
    why = rejection(ext, **kw)
    check(why is not None and part in why, "refused: %s (%s)" % (what, why))
whole = dict(PLAN, index=dict(PLAN["index"], array_base_off=0))
why = rejection(extent_rec(addr=BASE, size=BLOCK), plan=whole)
check(why is not None and "the whole 65584-byte block" in why, "refused: the whole block (%s)" % why)
why = rejection(extent_rec(), plan={"decide_region": 0})
check(why is not None and "indexes no array" in why, "refused: a plan that indexes no array")

# --------------------------------------------------------------------------- #
# 4. The split: the measured object is the sink, the rest of the block a region.
# --------------------------------------------------------------------------- #
carve = materialize.Carve(carve_doc(extent_rec()), tdir)
sp = materialize.split_carve(carve)
sink, block = sp.regions[0], sp.regions[3]
check(sp.target_region == 0 and sink["size"] == SIZE and materialize.object_size(sp) == SIZE,
      "the sink object is the 1840-byte object, not the 65584-byte block")
check(int(sink["base_addr"]) == BASE + XREF, "at the array's address")
check(block["role"] == "block" and block["size"] == BLOCK and sp.d["split"]["block_region"] == 3,
      "the block is a region of its own, id 3, its size and offsets kept")
check(sp.region_bytes(0) == bytes(block_bytes()[XREF:XREF + SIZE]),
      "the sink holds the block's bytes [47608, 49448)")
check(sp.region_bytes(3)[XREF:XREF + SIZE] == bytes(SIZE)
      and sp.region_bytes(3)[TABLE + 16:TABLE + 24] == struct.pack("<Q", 46),
      "the block keeps everything else, the moved object zeroed in it")
check(int.from_bytes(sp.region_bytes(0)[1016:1024], "little") == 762,
      "the deciding bytes moved with their object: the index 762 at sink offset 1016")
check(sp.arg(0)["to_region"] == 3 and sp.arg(0)["to_off"] == CTX, "ctx -> block + 88")
check(sp.arg(4)["to_region"] == 0 and sp.arg(4)["to_off"] == 1000, "entry -> sink + 1000")
check(sp.pointer_at(3, TABLE + 24) == {"off": TABLE + 24, "to_region": 0, "to_off": 0},
      "the table's xref word now points at the sink")
check(sp.pointer_at(3, CTX + 16)["to_region"] == 3, "a word into the rest of the block stays in it")
check(sp.pointer_at(0, 32) == {"off": 32, "to_region": 3, "to_off": 30000}
      and sp.pointer_at(0, 72) == {"off": 72, "to_region": 0, "to_off": 400},
      "a word inside the object moves with it, to the block or within the sink")
check(sp.unresolved_at(0, 112) is not None and sp.unresolved_at(3, XREF + 112) is None,
      "and so does a null-frontier word")
check(sp.pointer_at(2, 8) == {"off": 8, "to_region": 0, "to_off": 80},
      "another region's word into the object is relocated to the sink")
check(carve.regions[0]["size"] == BLOCK and carve.arg(4)["to_off"] == ENTRY,
      "the carve split is a new carve; the loaded one is unchanged")
check(sp.materialized_bytes(3)[TABLE + 24:TABLE + 32] == bytes(8)
      and sp.materialized_bytes(0)[72:80] == bytes(8),
      "relocated words are zero in the bytes and patched in setup")

# The plan relative to the sink: base_off 0, size 1840, so the first violating index is 46.
i0, past = materialize._first_past(0, 40, 32, 8, SIZE)
need = materialize._round8(0 + i0 * 40 + 32 + 8 - SIZE)
asm, finding = materialize.assume_for(0, 40, 32, 8, SIZE, need, 0xFFFF)
check((i0, need) == (46, 40) and asm["limit"] == 46 and asm["violating_admitted"] == [46]
      and finding is None, "relative to the sink: index 46 is the first past, rz 40, idx <= 46")
old, _f = materialize.assume_for(XREF, 40, 32, 8, BLOCK, 24, 0xFFFF)
check(old["limit"] == 449 and old["violating_admitted"] == [449]
      and 46 * 40 + 32 + 8 <= BLOCK - XREF,
      "over the block the off-by-one at index 46 is admitted and stays inside it (the miss)")

sig = {"ret": "int", "params": [["pdf_context *", "ctx"], ["unsigned long", "obj"],
                                ["unsigned long", "gen"], ["void **", "object"],
                                ["const xref_entry *", "entry"]],
       "tags": ["typedef struct pdf_context pdf_context;", "typedef struct xref_entry_s xref_entry;"]}
plan_sp = {"layout": "OWN", "n": 2, "decide_region": 0, "decide_off": 1016, "decide_len": 8,
           "assume": dict(asm, idx_region=0, idx_off=1016, idx_width=8, split=True), "reason": "x"}
h = materialize.emit_harness(sp, plan_sp, "", sig)
check("memcpy(vp_obj, vp_obj_bytes, 1840);" in h, "the harness fills the 1840-byte sink object")
check("unsigned char *vp_r3 = (unsigned char *)malloc(65584);" in h and "vp_track(vp_r3, 65584);" in h,
      "the block is allocated and tracked like any other region")
check("*(void **)((char *)vp_r3 + 19176) = (char *)vp_obj + 0;" in h,
      "the table's xref word is patched to the sink")
check("vp_a0 = (void *)((char *)vp_r3 + 88);" in h and "vp_a4 = (void *)((char *)vp_obj + 1000);" in h,
      "ctx is wired to block + 88 and entry to sink + 1000")
check("klee_assume(vp_idx <= (uint64_t)46);" in h and "memcpy(&vp_idx, (char *)vp_obj + 1016, 8);" in h,
      "the index is read at sink + 1016 and kept at most 46")

# --------------------------------------------------------------------------- #
# 5. The probe: the extent call only where allocator.json asks for it.
# --------------------------------------------------------------------------- #
params = [("pdf_context *", "ctx"), ("unsigned long", "obj"), ("unsigned long", "gen"),
          ("void * *", "object"), ("const xref_entry *", "entry")]
plain, a, b = capture.instrument(MODULE, "deref_compressed", params, [])
want = {"pointer": POINTER, "size": SIZE_EXPR, "evidence": ""}
probed, a2, b2 = capture.instrument(MODULE, "deref_compressed", params, [], extent=want)
check("vpc_extent" not in plain, "no allocator.json: no extent call in the probe")
check(probed.count("vpc_extent_at(ctx, obj, gen, object, entry);") == 1
      and probed.split("\n")[a - 1].count("static void vpc_extent_at(") == 1,
      "allocator.json custom: F calls the extent on the carved call, prototyped on its header line")
check(probed.split("\n")[:b] != plain.split("\n")[:b] and len(probed.split("\n")[:b2]) == b
      and probed.split("\n")[FAULT - 1] == plain.split("\n")[FAULT - 1],
      "and F keeps its line numbers")
lines = probed.split(capture.PROBE_MARK, 1)
undone = (lines[0].replace(capture.EXTENT_DECL % capture._param_decls(params), "")
          .replace(" vpc_extent_at(ctx, obj, gen, object, entry);", "")
          + capture.PROBE_MARK + lines[1].split("/* ---- object extent", 1)[0].rstrip("\n"))
check(undone == plain.rstrip("\n"), "the rest of the probe is byte-identical to the plain one")
check(capture.declean(probed).rstrip("\n") == MODULE.rstrip("\n"),
      "declean takes the extent out with the rest of the probe")

DRIVER = r"""
/* ---- the program: one block of a toy allocator, and stubbed sanitizer APIs ---- */
static unsigned char vp_blk[65584] __attribute__((aligned(16)));
static void *vp_objslot;
static int vp_in(unsigned long a, void *b, unsigned long n) {
    return a >= (unsigned long)b && a < (unsigned long)b + n;
}
int __asan_address_is_poisoned(void const volatile *p) {
    unsigned long a = (unsigned long)p;
    return !(vp_in(a, vp_blk, sizeof vp_blk) || vp_in(a, &vp_objslot, sizeof vp_objslot));
}
int __sanitizer_get_ownership(const void *p) { return p == (void *)vp_blk; }
unsigned long __sanitizer_get_allocated_size(const void *p) { return p == (void *)vp_blk ? sizeof vp_blk : 0; }
int main(void) {
    pdf_context *ctx = (pdf_context *)(vp_blk + 88);
    xref_table_t *tab = (xref_table_t *)(vp_blk + 19152);
    xref_entry *xref = (xref_entry *)(vp_blk + 47608);
    ((unsigned long *)xref)[-1] = 1840;
    ctx->xref_table = tab; tab->xref_size = 46; tab->xref = xref;
    xref[25].u.compressed.compressed_stream_num = 3;
    return deref_compressed(ctx, 25, 0, &vp_objslot, &xref[25]);
}
"""


def run_probe(extent):
    src_dir = tempfile.mkdtemp(prefix="vp_alloc_probe_")
    text, _a, _b = capture.instrument(MODULE, "deref_compressed", params, [], extent=extent)
    src = os.path.join(src_dir, "p.c")
    with open(src, "w") as fh:
        fh.write(text + DRIVER)
    exe = os.path.join(src_dir, "p")
    r = subprocess.run([_CLANG, "-O0", "-g", "-Wno-everything", src, "-o", exe],
                       capture_output=True, text=True)
    if r.returncode:
        print("    compile error:\n" + "\n".join("      " + l for l in r.stderr.splitlines()[:12]))
        return None, None
    r = subprocess.run([exe], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, VPC_MODE="carve", VPC_K="1"))
    regions, args, ext = capture.parse_carve(r.stderr, extent=True)
    return r.stderr, regions, args, ext


if not _CLANG:
    print("    (skipped the probe runs: clang-14 not available here)")
else:
    out, regions, args, ext = run_probe(want)
    base = int(regions[0]["base_addr"]) if regions else None
    check(base is not None and ext == {"addr": base + XREF, "size": SIZE},
          "the program evaluates both expressions on the carved call: the array, 1840 bytes")
    out0, regions0, _a0, ext0 = run_probe(None)
    check(ext0 is None and [(r["size"], r["pointers"]) for r in regions0]
          == [(r["size"], r["pointers"]) for r in regions] and len(capture.parse_carve(out)) == 2,
          "the carve is the one taken without the extent, and parse_carve's default shape is kept")
    doc = capture.build_carve_json("fixalloc", "deref_compressed", "/p.c", "img", "14",
                                   {"region_lo": base, "region_hi": base + BLOCK, "fault_addr": base + 78120},
                                   regions, args, 1,
                                   extent=dict(ext, pointer=POINTER, size_expr=SIZE_EXPR, evidence="toy.c:12"))
    oe = doc.get("object_extent") or {}
    check(oe == {"addr": str(base + XREF), "size": SIZE, "region": 0, "off": XREF, "pointer": POINTER,
                 "size_expr": SIZE_EXPR, "evidence": "toy.c:12"},
          "carve.json's object_extent: addr, size, region, off resolved, and the expressions")
    check("object_extent" not in capture.build_carve_json("fixalloc", "f", "/p.c", "img", "14", {},
                                                          regions, args, 1),
          "no extent asked for: no object_extent key")
    out, regions, args, ext = run_probe({"pointer": "((pdf_context *)8)->xref_table", "size": "1",
                                         "evidence": ""})
    check(ext == {"fault": "pointer"} and "VPC END" in (out or "")
          and [(r["size"], r["pointers"]) for r in regions]
          == [(r["size"], r["pointers"]) for r in regions0],
          "a pointer expression that faults is caught and recorded; the carve completes as without it")
    ext = run_probe({"pointer": POINTER, "size": "toy_object_size((void *)8)", "evidence": ""})[3]
    check(ext == {"fault": "size"}, "and so is a size expression that faults")
    oe = capture.object_extent({"pointer": "p", "size_expr": "s", "evidence": "",
                                "error": "evaluating the size expression faulted on the carved call"}, regions)
    check(oe.get("error") and "addr" not in oe and materialize.extent_rejection(
        materialize.Carve(carve_doc(oe), tdir), PLAN).startswith("the program did not evaluate"),
          "a fault is recorded as the error, which validation refuses")

# --------------------------------------------------------------------------- #
# 6. CarveProposer, with a scripted agent through the real answer() path.
# --------------------------------------------------------------------------- #
class FakeAgent(synthesize.ClaudeProposer):
    """The agent the environment would select, its replies scripted."""
    def __init__(self, target, replies):
        super().__init__(target, 2, "the report")
        self.replies, self.prompts = list(replies), []

    def ready(self):
        return True, "scripted"

    def ask(self, prompt, workdir):
        self.prompts.append(prompt)
        return self.replies.pop(0)


TRUE = json.dumps({"custom_allocator": True, "pointer": POINTER, "size": SIZE_EXPR,
                   "evidence": "toy.c:12"})


def target_dir(extent=None, alloc=None):
    d = tempfile.mkdtemp(prefix="vp_alloc_t_")
    with open(os.path.join(d, "vul.c"), "w") as fh:
        fh.write(MODULE)
    with open(os.path.join(d, "carve.json"), "w") as fh:
        json.dump(carve_doc(extent), fh)
    os.makedirs(os.path.join(d, "task"))
    with open(os.path.join(d, "task", "crash.txt"), "w") as fh:
        fh.write(crash)
    if alloc is not None:
        allocator.save(d, alloc)
    return d


def proposer(d, replies=()):
    t = Target(
        name="fixalloc", function="deref_compressed", ret="int",
        params=[("pdf_context *", "a_ctx"), ("unsigned long", "a_obj"), ("unsigned long", "a_gen"),
                ("void **", "a_object"), ("const xref_entry *", "a_entry")],
        sink_arg=0, directory=d, runtime="object-gated",
        report={"kind": "heap-buffer-overflow", "access": "READ of size 8", "file": "toy.c",
                "lines": [FIRST, FAULT + 4], "frame": [0, "deref_compressed", "toy.c", FAULT],
                "object": {"kind": "heap", "size": BLOCK, "at": {"bytes": 12536, "side": "right"}}})
    targetspec.TARGETS["fixalloc"] = t
    agent = FakeAgent(t, replies)
    return synthesize.CarveProposer(t, 2, d, agent=agent), agent


def propose(prop, d, signal=None, detail=""):
    """(harness text or None, the RoundSignal raised or None) for one round."""
    engine.adopt_rz(8)
    wd = tempfile.mkdtemp(prefix="vp_alloc_wd_", dir=d)
    try:
        path = prop.propose(0, signal, detail, wd)
    except synthesize.RoundSignal as e:
        return None, e
    return (open(path).read() if os.path.exists(path) else None), None


def carve_plan(d):
    with open(os.path.join(d, "carve_plan.json")) as fh:
        return json.load(fh)


rz_was = engine.RZ
if not _TOOLS:
    print("    (skipped CarveProposer: clang-14 and opt-14 are needed for analyse)")
else:
    # (a) The trigger: the agent is asked, allocator.json is written, and the round stops.
    d = target_dir()
    prop, agent = proposer(d, ["Looking at the allocator.\n" + TRUE])
    h, sigl = propose(prop, d)
    rec = allocator.load(d)
    check(len(agent.prompts) == 1 and "starts 47608 bytes into it" in agent.prompts[0]
          and "gs_heap_alloc_bytes" in agent.prompts[0],
          "the array starts inside the heap block: the agent is asked, with the allocation stack")
    check(rec is not None and rec["custom_allocator"] is True and rec["pointer"] == POINTER
          and rec["asked"]["block_size"] == BLOCK and rec["asked"]["array_base_off"] == XREF,
          "its answer is written to allocator.json, with what it was asked")
    check(h is None and sigl is not None and sigl.signal == "CARVE_NEEDS_EXTENT" and POINTER in sigl.detail,
          "and the round stops with CARVE_NEEDS_EXTENT, naming the expressions to evaluate")
    check(not SIG.agent_visible("CARVE_NEEDS_EXTENT") and "CARVE_NEEDS_EXTENT" in SIG.ENGINE,
          "CARVE_NEEDS_EXTENT is an engine fact: the run ends on it")
    check(prop.usage is agent.usage and prop.transcript and prop.transcript[-1]["question"] == "allocator",
          "the question's cost and reply are the synthesis record's")
    h, sigl = propose(prop, d)
    check(len(agent.prompts) == 1 and sigl is not None and sigl.signal == "CARVE_NEEDS_EXTENT",
          "asked once: until the capture runs again, the next round stops without asking")

    # (a') The same with the domain agent on: the question comes
    # before the domain agent's plan, which does not carry the analysis's index the question keys on.
    saved = {k: os.environ.get(k) for k in ("VP_DOMAIN_AGENT", "VP_G_EDIT")}
    os.environ.update(VP_DOMAIN_AGENT="1", VP_G_EDIT="1")
    try:
        d = target_dir()
        prop, agent = proposer(d, [TRUE])
        h, sigl = propose(prop, d)
    except IndexError:
        h, sigl = None, None            # a second question found the scripted agent without a reply
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    check(len(agent.prompts) == 1 and "starts 47608 bytes into it" in agent.prompts[0]
          and sigl is not None and sigl.signal == "CARVE_NEEDS_EXTENT",
          "the domain agent on: the allocator question first, and the round stops with CARVE_NEEDS_EXTENT")

    # The loop: CARVE_NEEDS_EXTENT ends the run after one round.
    d = target_dir()
    prop, agent = proposer(d, [TRUE])
    root = tempfile.mkdtemp(prefix="vp_alloc_synth_", dir=d)
    c, hist = synthesize.synthesize(prop.target, 2, prop, 3, root, verbose=False)
    check(c is None and len(hist) == 1 and hist[0]["signal"] == "CARVE_NEEDS_EXTENT"
          and hist[0]["harness"] is None,
          "synthesize() ends the run on CARVE_NEEDS_EXTENT after one round, no harness derived")
    with open(os.path.join(root, "synthesis.json")) as fh:
        rec = json.load(fh)
    check(rec["history"][-1]["signal"] == "CARVE_NEEDS_EXTENT" and not rec.get("unavailable"),
          "and files the round, not as an unavailable agent")

    # (b) The agent says no: recorded, never asked again, and the block is the sink. (b) and (b2) run with
    # the carve's own contradiction off (tests/test_allocator_no.py), so the REFUTES_NO path is what they test.
    _contradiction, allocator.contradiction = allocator.contradiction, lambda carve, plan: None
    d = target_dir()
    prop, agent = proposer(d, ['{"custom_allocator": false, "evidence": "one malloc per table, toy.c:12"}'])
    h, sigl = propose(prop, d)
    check(sigl is None and h is not None and allocator.load(d)["custom_allocator"] is False,
          "the agent says no: allocator.json records it and the round goes on")
    check("memcpy(vp_obj, vp_obj_bytes, 65584);" in h and "klee_assume(vp_idx" not in h
          and carve_plan(d) == {"rz": materialize._vp_rz(), "split": False}
          and prop.target.object_extent == {},
          "the harness is today's: the 65584-byte block, the index unbounded, no object size")
    h, sigl = propose(prop, d)
    check(len(agent.prompts) == 1 and h is not None, "and the question is not asked again")

    # (b2) The no is refuted: the round with the block as the sink did not reproduce the report
    # (the access is 12536 bytes past the block, past any redzone: SEGV, not the report's kind).
    # The agent is asked once more with that result; a yes recaptures, a second no is final.
    seg = ("the reported input gives SEGV at deref_compressed toy.c:%d; the report is "
           "heap-buffer-overflow at deref_compressed toy.c:%d" % (FAULT, FAULT))
    d = target_dir()
    prop, agent = proposer(d, ['{"custom_allocator": false, "evidence": "a separate allocation, toy.c:12"}', TRUE])
    h, sigl = propose(prop, d)
    check(sigl is None and h is not None and allocator.load(d)["custom_allocator"] is False,
          "round 1: the agent says no, the block is the sink")
    h, sigl = propose(prop, d, "SANITIZER_NOT_REPRODUCED", seg)
    rec = allocator.load(d)
    check(len(agent.prompts) == 2 and "YOUR LAST ANSWER WAS NOT ACCEPTED" in agent.prompts[1]
          and seg in agent.prompts[1] and "custom_allocator false (a separate allocation, toy.c:12)" in agent.prompts[1],
          "round 2 after SANITIZER_NOT_REPRODUCED: asked again, with the round's result and the refused no")
    check(h is None and sigl is not None and sigl.signal == "CARVE_NEEDS_EXTENT"
          and rec["custom_allocator"] is True and rec["refuted"]["signal"] == "SANITIZER_NOT_REPRODUCED"
          and rec["rejected"][-1]["custom_allocator"] is False,
          "a yes: allocator.json records it with the refuted no, and the capture runs again")
    d = target_dir()
    prop, agent = proposer(d, ['{"custom_allocator": false, "evidence": "one malloc per table, toy.c:12"}'] * 2)
    propose(prop, d)
    h, sigl = propose(prop, d, "SANITIZER_NOT_REPRODUCED", seg)
    check(len(agent.prompts) == 2 and sigl is None and h is not None and allocator.load(d).get("refuted"),
          "a second no: recorded as given after the refutation, the block is the sink")
    h, sigl = propose(prop, d, "SANITIZER_NOT_REPRODUCED", seg)
    check(len(agent.prompts) == 2 and h is not None, "and the question is not asked a third time")
    allocator.contradiction = _contradiction
    h, sigl = propose(prop, d, "NO_VIOLATION", "")
    check(len(agent.prompts) == 2, "nor after a signal that does not refute the block")

    # (c) A valid extent: the measured object is the sink, VP_S follows it.
    d = target_dir(extent_rec(), alloc=dict(json.loads(TRUE)))
    prop, agent = proposer(d)
    h, sigl = propose(prop, d)
    check(sigl is None and h is not None and not agent.prompts, "a valid extent: no question, a harness")
    check("memcpy(vp_obj, vp_obj_bytes, 1840);" in (h or "") and "vp_track(vp_r3, 65584);" in (h or ""),
          "the sink object is the 1840-byte object and the block a tracked region")
    check("vp_a0 = (void *)((char *)vp_r3 + 88);" in (h or "")
          and "vp_a4 = (void *)((char *)vp_obj + 1000);" in (h or "")
          and "*(void **)((char *)vp_r3 + 19176) = (char *)vp_obj + 0;" in (h or ""),
          "ctx -> block + 88, entry -> sink + 1000, the xref word -> the sink")
    check("memcpy((char *)vp_obj + 1016, vp_in," in (h or "")
          and "klee_assume(vp_idx" not in (h or "") and "vp_dynamic_bound" not in (h or ""),
          "the plan relative to the sink: the index at sink + 1016, every value in the domain")
    check("while (vp_v <= (uint64_t)45 && vp_idx != vp_v) vp_v++;" in (h or "")
          and "if (vp_v <= (uint64_t)45) memcpy((char *)vp_obj + 1016, &vp_v, 8);" in (h or ""),
          "paths split on the in-object indices 0..45; every other value stays symbolic")
    cp = carve_plan(d)
    check(cp.get("rz") == materialize._vp_rz() and cp.get("split") is False and cp.get("object_size") == SIZE
          and cp["object_extent"]["object_size_reported"] == BLOCK
          and cp["object_extent"]["size_expr"] == SIZE_EXPR and cp["object_extent"]["off"] == XREF,
          "carve_plan.json records the default redzone and, beside it, the object size and its provenance")
    check(prop.target.sink_bytes(2) == SIZE
          and "VP_S=1840" in engine.sink_defines(prop.target, 2),
          "VP_S takes effect in this process for the builds")
    check(targetspec.carve_extent(prop.target) == prop.target.object_extent,
          "and later phases read the same extent from carve_plan.json")

    # (d) An invalid extent: refused, with the condition, and nothing deleted.
    d = target_dir(extent_rec(addr=BASE + XREF + 40, size=SIZE - 40), alloc=dict(json.loads(TRUE)))
    prop, agent = proposer(d, [json.dumps({"custom_allocator": True, "pointer": "ctx->xref_table->xref + 0",
                                           "size": SIZE_EXPR, "evidence": "toy.c:12"})])
    h, sigl = propose(prop, d)
    check(h is None and sigl is not None and sigl.signal == "EXTENT_REJECTED"
          and "block offset 47648" in sigl.detail and "starts at block offset 47608" in sigl.detail,
          "an extent that does not start at the array is refused with EXTENT_REJECTED, the condition named")
    check(SIG.agent_visible("EXTENT_REJECTED") and os.path.exists(os.path.join(d, "carve.json"))
          and allocator.load(d)["refused"] == sigl.detail,
          "it is feedback for another round; the carve stays, allocator.json records the refusal")
    h, sigl2 = propose(prop, d, "EXTENT_REJECTED", sigl.detail)
    rec = allocator.load(d)
    check(len(agent.prompts) == 1 and "YOUR LAST ANSWER WAS NOT ACCEPTED" in agent.prompts[0]
          and sigl.detail in agent.prompts[0] and POINTER in agent.prompts[0],
          "the next round asks again, with the refusal and the refused answer")
    check(rec["pointer"] == "ctx->xref_table->xref + 0" and rec["rejected"][0]["why"] == sigl.detail
          and sigl2 is not None and sigl2.signal == "CARVE_NEEDS_EXTENT",
          "the new answer replaces it, the refused one kept in its history, and the capture runs again")

    # (e) A reply that is not an answer: refused, and nothing written.
    d = target_dir()
    prop, agent = proposer(d, ["I am not sure."])
    h, sigl = propose(prop, d)
    check(sigl is not None and sigl.signal == "EXTENT_REJECTED" and "not an answer" in sigl.detail
          and allocator.load(d) is None, "a reply that is not an answer: EXTENT_REJECTED, nothing written")

    # (f) No agent to ask: the round ends as an unavailable agent, not a guess.
    d = target_dir()
    prop, agent = proposer(d)
    prop.agent = None
    h, sigl = propose(prop, d)
    check(h is None and sigl is None and prop.unavailable and "no agent" in prop.unavailable,
          "no agent: AGENT_UNAVAILABLE, the block is not silently kept")
engine.adopt_rz(rz_was)
targetspec.TARGETS.pop("fixalloc", None)

# --------------------------------------------------------------------------- #
# 7. Every later phase reads the object size beside the redzone, at import.
# --------------------------------------------------------------------------- #
tmp = tempfile.mkdtemp(prefix="vp_alloc_rz_")
tdir2 = os.path.join(tmp, "strntol")
shutil.copytree(os.path.join(L.TARGETS, "strntol"), tdir2)
code = ("import sys; sys.path.insert(0, %r); import targetspec, engine; "
        "t = targetspec.TARGETS['strntol']; print(t.sink_bytes(2), engine.RZ, "
        "' '.join(engine.sink_defines(t, 2)[:3]))" % os.path.join(SRC, "common"))


def fresh():
    env = dict(os.environ, VP_TARGET="strntol", VP_TARGET_DIR=tdir2)
    env.pop("VP_RZ", None)
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    return r.stdout.strip() or "ERR " + (r.stderr.strip().splitlines() or [""])[-1]


before = fresh()
with open(os.path.join(tdir2, "carve_plan.json"), "w") as fh:
    json.dump({"rz": 40, "split": True, "object_size": SIZE,
               "object_extent": {"object_size_reported": BLOCK, "size_expr": SIZE_EXPR}}, fh)
check(fresh() == "1840 40 VP_SINK_OBJECT=1 VP_RZ=40 VP_S=1840",
      "a fresh phase adopts the extent's size as VP_S beside the redzone (%s)" % fresh())
with open(os.path.join(tdir2, "carve_plan.json"), "w") as fh:
    json.dump({"rz": 40, "split": True}, fh)
check(fresh().split()[0] == before.split()[0] and "VP_S=%s" % before.split()[0] in fresh(),
      "no object size recorded: the sink object is the reported one (%s)" % fresh())
shutil.rmtree(tmp, ignore_errors=True)

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
