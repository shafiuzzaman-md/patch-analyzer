#!/usr/bin/env python3
"""A candidate's view stores a recorded address based on the call's own argument from the argument the
call is made with (for strtoll(cbuf, &endp, 10) on a candidate's local cbuf, endp gets that cbuf + 1,
not the PoC run's).

1. based_writes names the recorded words: one equal to a pointer argument of its call (any callee), one at or
   past the string argument of a strtol-family callee; not a word the replay relocates into a carved region,
   not an address past an argument of another callee, not a value that is no address.
2. The emitted view keeps the call's pointer arguments and stores the word from them; built and run natively
   where a C compiler is present.
3. A view with no such write is emitted unchanged.

Ends with ALL TESTS PASSED.
"""
import json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_view_recorded_address_argument_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
import materialize, own_harness as OH             # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def word(v):
    return int(v).to_bytes(8, "little").hex()


def region(rid, base, raw, name, role):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
            "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
            "unresolved_pointers": [], "functions": []}


R0, R1 = 0x603000000100, 0x602000000200
STK = 0x7f5805d7b270          # the PoC run's stack: endp at STK, cbuf at STK + 0x20


def carve(recs):
    """A run of F(io, table): region 0 is io, region 1 the target object."""
    return {"format": "carve/v1", "target": "t195", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
            "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, R0, bytes(16), "io", "arg"), region(1, R1, bytes(4), "table", "target")],
            "args": [{"index": 0, "name": "io", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "table", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 1, "faulting": {"fault_addr": str(R1 + 4), "in_region": None, "in_region_off": None},
            "calls": {"ids": {n: i for i, n in enumerate(sorted(recs))}, "records": recs}}


def rec(seq, ret, writes, args):
    return {"seq": seq, "line": 7, "ret": word(ret), "writes": [{"arg": a, "off": o, "hex": h} for a, o, h in writes],
            "args": {str(k): (word(v) if v >= 1 << 32 else int(v).to_bytes(4, "little").hex())
                     for k, v in args.items()}}


d = os.path.join(TMP, "t")
os.makedirs(os.path.join(d, "own_cand"))
vul = carve({"cmp": [rec(0, 1, [], {})]})
cand = carve({
    "cmp": [rec(0, 1, [], {})],
    # The end pointer one byte into the local string; a second call that parses nothing
    "strtoll": [rec(0, 3, [(1, 0, word(STK + 0x21))], {0: STK + 0x20, 1: STK, 2: 10}),
                rec(1, 0, [(1, 0, word(STK + 0x20))], {0: STK + 0x20, 1: STK, 2: 10})],
    # The callee stores its first argument in the object its third names, among other bytes
    "match": [rec(0, 1, [(2, 16, "07000000000000000" [:16] + word(STK + 0x40) + word(5))],
                  {0: STK + 0x40, 1: 4, 2: STK + 0x80})],
    # no strtol: an address past an argument is no evidence; an address into a carved region is the replay's
    "other": [rec(0, 0, [(1, 0, word(STK + 0x21))], {0: STK + 0x20, 1: STK}),
              rec(1, 0, [(1, 0, word(R0 + 4))], {0: R0, 1: STK}),
              rec(2, 0, [(1, 0, word(0x21))], {0: STK + 0x20, 1: STK})],
})
for sub, c in (("", vul), ("own_cand", cand)):
    with open(os.path.join(d, sub, "carve.json"), "w") as fh:
        json.dump(c, fh)
vc = materialize.Carve.load(d)
pc = OH.align(vc, os.path.join(d, "own_cand"))
defs, regs, names = OH._replay(vc, [], [])
odefs, oregs, onames = OH._replay(pc, [], [])

print("[the recorded words based on an argument]")
bw = OH.based_writes(pc, onames)
C = onames.index
check("the end pointer of a strtol-family callee, by its distance past the string",
      (C("strtoll"), 0, 1, 0, 0, 1) in bw and (C("strtoll"), 1, 1, 0, 0, 0) in bw, bw)
check("a word equal to an argument of its call, in any callee, at its offset in the write",
      (C("match"), 0, 2, 24, 0, 0) in bw, bw)
check("nothing else: no address past another callee's argument, none in a carved region, no small value",
      len(bw) == 3, bw)
check("the family holds the shim's names", "shim_strtol" in OH.END_FAMILY and "strtod" in OH.END_FAMILY)
check("a run with no such word names none", OH.based_writes(vc, names) == [])

HEAD = """#include <string.h>
#include <stdlib.h>
extern unsigned char vp_in[];
unsigned long vp_input_size(void);
void *vp_sink_object(void);
void vp_track(void *p, unsigned long n);
void vp_own_view_differs(void);
int F(void *io, void *table);
unsigned char *vp_obj;
static void *vp_a0, *vp_a1;
%s
int vp_harness_call(void)
{
    return F(vp_a0, vp_a1);
}

void vp_harness_setup(void)
{
    unsigned char *vp_r0 = (unsigned char *)malloc(16);
    vp_obj = (unsigned char *)vp_sink_object();
%s
%s
    vp_a0 = vp_r0;
    vp_a1 = vp_obj;
}
"""
H = HEAD % ("\n".join(defs), "\n".join(regs), OH.ANCHOR)


def view(based):
    return {"target_region": 1, "regions": [0, 1], "delta": [], "extent": 4, "shared_extent": 4,
            "differs": False, "fixups": [], "extra": {}, "extra_functions": {},
            "differing": OH.differing_results(vc, pc), "shared_callees": [], "shared_calls": {},
            "geometry": materialize.geometry(vc), "geometry_own": materialize.geometry(pc), "pointers_into": {},
            "replay_defs": odefs, "replay_regs": oregs, "replay_names": onames, "based_writes": based}


print("\n[the emitted view]")
new, old = OH.emit(H, view(bw), "alone"), OH.emit(H, view([]), "alone")
merged = [x for x in new.splitlines() if x.startswith("const char vp_rr_names[]")]
check("the view keeps the call's pointer arguments",
      "static void *vp_ro_cur[8];" in new and "{ if (a >= 0 && a < 8) vp_ro_cur[a] = p; vp_ro_out(vp_ro_map[c], a, p); }" in new)
check("and stores the word from them before the call returns",
      "{ vp_ro_based(vp_ro_map[c], vp_rr_seq[c]); return vp_ro_ret(vp_ro_map[c]); }" in new
      and "void *q = (char *)vp_ro_cur[0] + 1;" in new and "(char *)vp_ro_cur[2] + 24" in new,
      [x for x in new.splitlines() if "vp_ro_cur" in x][:6])
check("a view with no such write is emitted as before",
      "vp_ro_cur" not in old and "vp_ro_based" not in old
      and "        if (vp_ro_map[c] >= 0) return vp_ro_ret(vp_ro_map[c]);" in old
      and "vp_ro_map[c] >= 0) vp_ro_out(vp_ro_map[c], a, p);" in old)

names_m = merged[0].split('"')[1].split(",") if merged else []
DRIVER = """
#include <stdio.h>
unsigned char vp_in[1] = {9};
unsigned long vp_input_size(void) { return 1; }
static unsigned char obj[4];
void *vp_sink_object(void) { return obj; }
void vp_track(void *p, unsigned long n) { (void)p; (void)n; }
void vp_own_view_differs(void) { }
unsigned long long vp_rr_ret(int c);
void vp_rr_out(int c, int a, void *p);
struct md { long a, b, n; const char *subject; long m; };
int F(void *io, void *table)
{
    char cbuf[48] = "3x", *endp = 0;
    struct md m = {0};
    (void)io; (void)table;
    for (int i = 0; i < 2; i++) {
        vp_rr_out(%d, 0, cbuf); vp_rr_out(%d, 1, &endp);
        unsigned long long r = vp_rr_ret(%d);
        printf("%%llu %%ld ", r, (long)(endp - cbuf));
    }
    vp_rr_out(%d, 0, cbuf); vp_rr_out(%d, 2, &m);
    vp_rr_ret(%d);
    printf("%%d %%ld %%ld", m.subject == cbuf, m.n, m.m);
    return 0;
}
void vp_harness_setup(void);
int vp_harness_call(void);
int main(void) { vp_harness_setup(); vp_harness_call(); printf("\\n"); return 0; }
"""


def run(text, tag):
    s, m = names_m.index("strtoll"), names_m.index("match")
    src = os.path.join(TMP, tag + ".c")
    with open(src, "w") as fh:
        fh.write(text + DRIVER % (s, s, s, m, m, m))
    exe = os.path.join(TMP, tag)
    b = subprocess.run([shutil.which("cc"), "-w", "-o", exe, src], capture_output=True, text=True)
    if b.returncode:
        return "build: " + b.stderr[:600]
    return subprocess.run([exe], capture_output=True, text=True, timeout=30).stdout.split()


print("\n[the view run natively]")
if shutil.which("cc") and "strtoll" in names_m and "match" in names_m:
    got = run(new, "own")
    check("the end pointer lands in the call's own string, the stored argument is the call's own",
          got == ["3", "1", "0", "0", "1", "7", "5"], got)
    got = run(old, "before")
    check("without it the PoC run's addresses are stored", got[:1] == ["3"] and got[1:2] != ["1"] and got[4:5] == ["0"], got)
else:
    print("  (no C compiler: not run)")

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
