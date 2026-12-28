#!/usr/bin/env python3
"""test_locals.py -- a callee that writes through a pointer to its caller's local.

strip_local_stores deletes the store callbacks for memory the measured call owns,
so the undo log is not asked to restore a frame that no longer exists. The fixture
is a callee writing through a parameter that points at the caller's local
(callee: find_sep's `c`, filled by step(p, i, &c)).

  (a) A pointer reloaded from a plain spill slot is local iff every store into the
      slot put a local there. Plain means the slot's address reaches nothing but
      same-typed loads and stores of the slot: a bitcast, gep, memcpy or call that
      sees the address disqualifies it (adv_slotmemcpy).
  (b) A callee parameter is local iff the callee is never address-taken, is not an
      entry the harness may call, and EVERY call site in the module passes a local
      pointer. Computed upward from nothing, so recursion never bootstraps one.
  (c) The rule in (b) rests on having seen every call site, and the harness is
      not in the module. The engine therefore scans the harness bitcode and
      refuses a harness that calls or names any module-defined function other
      than the function under test and the target's declared setup_calls.

On any doubt the callback is kept.
"""
from __future__ import annotations
import glob, os, re, subprocess, sys, tempfile
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
VP = os.path.dirname(HERE)
import probes, targetspec, engine                            # noqa: E402

KINC = L.klee_include()
KLEE = L.klee()
SCR = os.environ.get("VP_WORK") or tempfile.mkdtemp(prefix="vp_test_locals_")
fails = []


def check(ok, msg):
    print(("  ok:   " if ok else "  FAIL: ") + msg)
    if not ok:
        fails.append(msg)


def emit(src, out, incdir=None):
    subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", engine.SANCOV,
                    *([f"-I{incdir}"] if incdir else []), f"-I{KINC}", src, "-o", out],
                   check=True)
    return open(out).read()


def kept_per_function(ll):
    out, cur = {}, None
    for line in ll.split('\n'):
        m = re.match(r'^define[^@]*@([\w.$]+)', line)
        if m:
            cur = m.group(1)
        if "@__sanitizer_cov_store" in line and not line.startswith("declare"):
            out[cur] = out.get(cur, 0) + 1
    return out


CONTROLS = r'''
#include <stddef.h>
#include <string.h>
extern char *g_out;
/* address-taken: never summarised */
static void wr_taken(char *o) { *o = 1; }
void (*fp)(char *) = wr_taken;
/* &local at one site, a global at another: never summarised */
static void wr_mixed(char *o) { *o = 2; }
/* &local at every site: summarised */
static void wr_ok(char *o) { *o = 3; }
/* recursion passing its own parameter: never bootstraps */
static void wr_rec(char *o, int n) { *o = 4; if (n) wr_rec(o, n - 1); }
/* the callee spills its parameter and writes through the reload (step's shape) */
static void wr_spill(char *o) { char *q = o; *q = 5; }
/* a parameter handed on to a summarised callee: local transitively */
static void wr_chain(char *o) { wr_ok(o); }
int entry(const char *p, size_t n) {
    char a, b, c, d, e, f, g;
    wr_taken(&a);
    wr_mixed(&b); wr_mixed(g_out);
    wr_ok(&c);
    wr_rec(&d, 2);
    wr_spill(&e);
    /* a slot rewritten through memcpy, then a write through it: kept */
    { char *slot = &f; memcpy(&slot, &g_out, sizeof slot); *slot = 6; }
    wr_chain(&g);
    /* recursion into the entry with a local: the entry is never summarised */
    if (n > 100) { char h; return entry(&h, 0); }
    return a + b + c + d + e + f + g + p[0];
}
'''

SIBLING = r'''
#include <stddef.h>
/* the intra-function sibling: a store through a pointer reloaded from a spilled
   &local, no callee involved */
int find_sep(const char *p, size_t n) {
    size_t i = 0; char c; char *pc = &c;
    while ((*pc = p[i]) != ':') i++;
    return (int)i;
}
'''

print("[static: which store callbacks go, and which stay]")
os.makedirs(SCR, exist_ok=True)
open(os.path.join(SCR, "controls.c"), "w").write(CONTROLS)
ll = emit(os.path.join(SCR, "controls.c"), os.path.join(SCR, "controls.ll"))
stripped, n = probes.strip_local_stores(ll, entry=("entry",))
kept = kept_per_function(stripped)
summ = probes.local_summary(ll, entry=("entry",))
check(set(summ) == {"wr_ok", "wr_spill", "wr_chain"},
      f"summarised exactly the callees every site passes a local to: {sorted(summ)}")
for fn in ("wr_ok", "wr_spill", "wr_chain"):
    check(kept.get(fn, 0) == 0, f"{fn}: the write through the parameter is stripped")
check(kept.get("wr_taken", 0) == 1, "wr_taken: address-taken, callback kept")
check(kept.get("wr_mixed", 0) == 1, "wr_mixed: one site passes a global, callback kept")
check(kept.get("wr_rec", 0) == 1, "wr_rec: recursion never bootstraps a summary, callback kept")
check(kept.get("entry", 0) == 1,
      "entry: the write through the memcpy'd slot is kept, and every other local store goes")
check("entry" not in summ, "the entry function is never summarised, whatever calls it")

callee = targetspec.TARGETS["callee"]
for f in ("vul.c", "patched.c"):
    ll = emit(callee.path(f), os.path.join(SCR, f"callee_{f}.ll"), callee.directory)
    before = kept_per_function(ll)
    stripped, n = probes.strip_local_stores(ll, entry=engine.entry_functions(callee))
    after = kept_per_function(stripped)
    # step carries its own spills plus the one write through `out`, which the harness cannot register
    check(before.get("step", 0) >= 1 and after == {},
          f"callee {f}: step's write to find_sep's local loses its callback "
          f"({sum(before.values())} callbacks, {n} stripped, {sum(after.values())} left)")

open(os.path.join(SCR, "sibling.c"), "w").write(SIBLING)
ll = emit(os.path.join(SCR, "sibling.c"), os.path.join(SCR, "sibling.ll"))
stripped, n = probes.strip_local_stores(ll, entry=("find_sep",))
check(kept_per_function(stripped) == {},
      f"d27_sibling: the store through the reloaded &c is stripped ({n} of {n})")

strntol = targetspec.TARGETS["strntol"]
ref = kept_per_function(probes.strip_local_stores(
    emit(strntol.path("patched.c"), os.path.join(SCR, "patched.ll"), strntol.directory),
    entry=engine.entry_functions(strntol))[0])
adv = kept_per_function(probes.strip_local_stores(
    emit(strntol.path("adv_slotmemcpy.c"), os.path.join(SCR, "slot.ll"), strntol.directory),
    entry=engine.entry_functions(strntol))[0])
check(ref.get("git__strntol64", 0) == 2,
      f"strntol patched keeps exactly its two writes through parameters ({ref})")
check(adv.get("git__strntol64", 0) == 3,
      f"adv_slotmemcpy keeps one more: the write through the memcpy'd slot ({adv})")

if not os.path.exists(KLEE):
    print(f"\nSKIPPED the engine checks: no KLEE at {KLEE}")
    print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + '; '.join(fails)}")
    sys.exit(1 if fails else 0)

print("\n[the harness may enter the module only through the function under test]")
src = open(callee.path("harness_reference.c")).read()
bad = src.replace("int find_sep(const char *p, size_t n);",
                  "int find_sep(const char *p, size_t n);\n"
                  "int step(const char *p, size_t i, char *out);\nstatic char h_c;")
bad = bad.replace("vp_bound_set(h_buf, h_buf + VP_N);",
                  "vp_bound_set(h_buf, h_buf + VP_N);\n\tstep(h_buf, 0, &h_c);")
open(os.path.join(SCR, "harness_bad.c"), "w").write(bad)
try:
    engine.build_spec(callee, os.path.join(SCR, "harness_bad.c"), 2, os.path.join(SCR, "bad"))
    check(False, "a harness calling step() is refused")
except engine.BuildError as e:
    check("step" in str(e) and "find_sep" in str(e),
          f"a harness calling step() is refused, naming the call: {str(e)[:60]}...")
flac = targetspec.TARGETS["flacrice"]
src = open(flac.path("harness_reference.c")).read()
fp = src.replace("int vp_harness_call(void)",
                 "FLAC__bool FLAC__bitreader_read_raw_uint32(FLAC__BitReader *, uint32_t *, "
                 "uint32_t);\nvoid *h_fp = (void *)FLAC__bitreader_read_raw_uint32;\n"
                 "int vp_harness_call(void)")
open(os.path.join(SCR, "harness_fp.c"), "w").write(fp)
try:
    engine.build_spec(flac, os.path.join(SCR, "harness_fp.c"), 2, os.path.join(SCR, "fp"))
    check(False, "a harness that only takes a module function's address is refused")
except engine.BuildError as e:
    check("FLAC__bitreader_read_raw_uint32" in str(e) and "FLAC__bitreader_init" in str(e),
          "a harness that only takes a module function's address is refused, and the "
          "refusal names the setup calls the target allows")
for name in ("callee", "flacrice", "scan", "tlv"):
    c = targetspec.TARGETS[name]
    try:
        engine.build_spec(c, c.path("harness_reference.c"), 2, os.path.join(SCR, f"ok_{name}"))
        check(True, f"{name}: the reference harness passes the scan")
    except engine.BuildError as e:
        check(False, f"{name}: the reference harness passes the scan ({str(e)[:80]})")
tlv = targetspec.TARGETS["tlv"]
try:
    engine.build_spec(tlv, tlv.path(tlv.caller_harness), 2, os.path.join(SCR, "ok_tlv_caller"),
                      extra_sources=(tlv.path(tlv.caller),))
    check(True, "tlv: the escalation caller enters only through parse_tlv, and passes")
except engine.BuildError as e:
    check(False, f"tlv: the escalation caller passes the scan ({str(e)[:80]})")

print("\n[contract synthesis on callee: the run is sound and every path is attributed]")
linked, n_blocks = engine.build_spec(callee, callee.path("harness_reference.c"), 2,
                                     os.path.join(SCR, "spec_callee"))
facts, paths, notes = engine.run_klee(linked, os.path.join(SCR, "spec_callee", "kleeout"),
                                      max_time=120, fn=callee.function)
check(len(notes["cov"]) == (n_blocks + 7) // 8 and n_blocks > 0,
      f"the coverage bitmap is sized to the {n_blocks} instrumented blocks ({len(notes['cov'])} bytes)")
v_ll = open(os.path.join(SCR, "spec_callee", "v.ll")).read()
check(kept_per_function(v_ll) == {}, "no store callback is left in the vulnerable module")
check(not notes["unsound"], "the runtime never saw a store outside the pre-state")
check(notes["unattributed"] == 0 and len(paths) > 0 and facts["exploration_completed"],
      f"{len(paths)} paths, {notes['unattributed']} unattributed, exploration_completed={facts['exploration_completed']}")
check(sum(p.viol_v for p in paths) >= 1,
      "the unbounded scan runs off the object on at least one path")

print("\n[contract synthesis on flacrice: sound, and refused for the true reason]")
linked, _ = engine.build_spec(flac, flac.path("harness_reference.c"), 2,
                              os.path.join(SCR, "spec_flac"))
facts, paths, notes = engine.run_klee(linked, os.path.join(SCR, "spec_flac", "kleeout"),
                                      max_time=300, fn=flac.function)
check(not notes["unsound"],
      f"the store through *val in the FLAC readers no longer trips the undo log "
      f"({len(paths)} paths, unsound={notes['unsound']})")
import contract                                             # noqa: E402
try:
    contract.derive(flac, flac.path("harness_reference.c"), 2, os.path.join(SCR, "flac_contract"))
    check(False, "flacrice is refused before any symbolic work")
except SystemExit as e:
    check("crashing input" in str(e),
          "flacrice is refused before any symbolic work, because no reported crashing "
          "input is on this machine, which is the true reason")

print("\n[adv_slotmemcpy is convicted, not verified]")
cpath = os.path.join(L.WORK, "contract_strntol_N2.json")
if not os.path.exists(cpath):
    subprocess.run([sys.executable, L.script("contract.py"), "2"],
                   capture_output=True, text=True)
r = subprocess.run([sys.executable, L.script("run.py"), "adv_slotmemcpy", "-", "2"],
                   capture_output=True, text=True,
                   env=dict(os.environ, VP_WORK=os.path.join(SCR, "slotmemcpy")))
m = re.search(r"^VERDICT: (.*?)(?:\s+\[(\w+)\])?$", r.stdout, re.M)
label = m.group(1).strip() if m else "(no verdict)"
check(label == "Complete fix but functionality differs",
      f"adv_slotmemcpy at N=2: {label}")
lr = re.search(r"witness.*", r.stdout)
if lr:
    print(f"        {lr.group(0)[:90]}")

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + '; '.join(fails)}")
sys.exit(1 if fails else 0)
