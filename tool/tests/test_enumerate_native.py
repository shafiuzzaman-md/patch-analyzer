#!/usr/bin/env python3
"""differential_analysis/enumerate_native.py: every input of a small live domain, natively, through the program
KLEE runs (the linked module of engine.build_diff / build_spec).

On the gtoy fixture with the frontier word set (F reads s->buf[k + 2], the object 8 bytes): fixed.c guards the read
(removed 250, equivalent 6), half.c guards it too late (remaining 4 at k = 6..9, removed 246, equivalent 6), noop
changes nothing (remaining 250, 6 trivially equivalent).
1. The native cells are those counts, the verdicts are KLEE's, and every path KLEE found has its witness
   classified the same way natively.
2. remaining witnesses are confirmed where M's gate first failed in the candidate, at the reported line.
3. A 3-byte domain whose third byte (buf[0]) no access reads: live bytes 0 and 1, the dead byte x256, the flip
   check passes, the cells are exact (removed 65530 x 256, equivalent 6 x 256).
4. The vulnerable version alone (enumerate_spec): every k >= 6 violates M at the reported access, the PoC among
   them, and the slice is covered.
5. A symbolic stub beside the domain refuses the run by name.
6. count.report labels enumerated cells counting=enumerated.
7. derive's hook (VP_ENUM_NATIVE, on by default): a spec run stopped at its limit takes every input natively,
   the contract is admitted on it, and klee_feedback.feedback reports the round as enumerated; a judge on that
   contract enumerates up front.
8. klee_is_symbolic in the twin answers as KLEE does: a size computed from a domain byte is symbolic, a size a
   branch on that byte chose and a constant are concrete (built with DFSan; without it every value is concrete).

Needs the image (clang-14, KLEE). Ends with ALL TESTS PASSED.
"""
import io, contextlib, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_enum_")
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis", "differential_analysis",
                                               "patch_impact_analysis")] + [SRC, os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

FIXED = gtoy.VUL.replace("    if (!s->ext)\n", "    if (!s->ext || k + *s->ext >= 8)\n")
HALF = gtoy.VUL.replace("    if (!s->ext)\n", "    if (!s->ext || k + *s->ext >= 12)\n")
td, T = gtoy.make(TMP, extra_files={"fixed.c": FIXED, "half.c": HALF})
os.environ.update(VP_TARGETS=td, VP_TARGET="gtoy", VP_SINK_OBJECT="1", VP_RZ="8", VP_ZERO_SLACK="1")
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14") or not os.path.exists(L.klee()):
    print("SKIPPED: no clang-14 or KLEE"); sys.exit(0)

import targetspec, materialize, engine, classify as C                  # noqa: E402
import enumerate_native as E                                            # noqa: E402

t = targetspec.TARGETS["gtoy"]
carve = materialize.Carve.load(T)
t.poc[1] = bytes([6])
H = os.path.join(TMP, "harness.c")
open(H, "w").write(gtoy.with_ext(gtoy.draft(carve)))

# 1-2. three candidates, native against hand counts and against KLEE
want = {"fixed": ("Complete fix and functionally equivalent",
                  {"removed": 250, "remaining": 0, "equivalent": 6}),
        "half": ("Incomplete fix", {"removed": 246, "remaining": 4, "equivalent": 6}),
        "noop": ("Incomplete fix", {"removed": 0, "remaining": 250, "equivalent": 0,
                                                         "trivially_equivalent": 6})}
for cand, (verdict, cells) in want.items():
    w = os.path.join(TMP, f"diff_{cand}")
    linked, _info = engine.build_diff(t, H, t.path(cand + ".c"), 1, w, defines=("VP_ZERO_SLACK",))
    d = E.judge(t, cand, 1, os.path.join(TMP, f"enum_{cand}"), harness=H, linked=linked)
    got = d.get("cells") or {}
    check(f"{cand}: native cells {cells}", not d.get("refused") and all(got.get(k) == v for k, v in cells.items())
          and got.get("total") == 256, d.get("refused") or d.get("lines"))
    check(f"{cand}: verdict {verdict}, EXHAUSTIVE, counting=enumerated",
          d.get("verdict") == verdict and d.get("completeness") == "EXHAUSTIVE"
          and d["lines"][1].endswith("counting=enumerated"), d.get("lines"))
    facts, paths, _notes = engine.run_klee(linked, os.path.join(w, "kleeout"), max_time=60, fn="F")
    binary = os.path.join(TMP, f"enum_{cand}", "twin", "twin")
    disagree = []
    for p in paths:
        if not p.ktest:
            continue
        wit = engine.witness(os.path.join(w, "kleeout"), p.ktest, 1)
        s, _ = E.run(binary, os.path.join(TMP, f"w_{cand}_{p.ktest}"), 1, wit, [], count=1, jobs=1)
        q, _how = E.path_of(s[0])
        if q is None or C.classify(q) != C.classify(p):
            disagree.append((p.ktest, wit.hex(), C.CLASS_NAME[C.classify(p)], q and C.CLASS_NAME[C.classify(q)]))
    check(f"{cand}: every KLEE path's witness is classified the same natively ({len(paths)} paths)",
          facts["exploration_completed"] and paths and not disagree, disagree)
    if cand != "fixed":
        ws = (d.get("witnesses") or {}).get("remaining") or []
        check(f"{cand}: remaining witnesses confirmed where M's gate failed in the candidate (F:9)",
              ws and all(x["confirmed"] and x["m_site"] == "F:9" for x in ws), ws)

# 3. a dead byte: the domain is len's two low bytes and buf[0], which no access reads
PLAN3 = dict(gtoy.PLAN, n=3, parts=[{"kind": "region", "region": 1, "off": 0}, {"kind": "region", "region": 1, "off": 1},
                                    {"kind": "region", "region": 0, "off": 0}], poc=[6, 0, 1])
H3 = os.path.join(TMP, "harness3.c")
open(H3, "w").write(gtoy.with_ext(materialize.emit_harness(carve, PLAN3, "", gtoy.SIG)))
t.poc[3] = bytes([6, 0, 1])
w3 = os.path.join(TMP, "diff3")
linked3, _ = engine.build_diff(t, H3, t.path("fixed.c"), 3, w3, defines=("VP_ZERO_SLACK",))
d3 = E.judge(t, "fixed", 3, os.path.join(TMP, "enum3"), harness=H3, linked=linked3)
c3 = d3.get("cells") or {}
check("a dead byte: live bytes [0, 1], dead [2] at the PoC's value, x256",
      d3.get("live_bytes") == [0, 1] and d3.get("dead_bytes") == [2], (d3.get("refused"), d3.get("notes")))
check("a dead byte: the flip check passed", any("changed no record" in x for x in d3.get("notes") or []), d3.get("notes"))
check("a dead byte: removed 65530 x 256, equivalent 6 x 256, total 256^3",
      c3.get("removed") == 65530 * 256 and c3.get("equivalent") == 6 * 256 and c3.get("total") == 256 ** 3, c3)

# 4. the vulnerable version alone, as the I2 dict
facts_g = {"f": {"name": "F", "file": t.path("vul.c")}, "report": {"site": {"line": 9, "function": "F"}},
           "slice": {"lines": [5, 7, 9]}, "patches": [], "poc": {"n": 1}}
sp = E.enumerate_spec(t, H, 1, os.path.join(TMP, "spec"), facts_g)
check("spec: enumerated and exhaustive, 256 inputs", not sp.get("refused") and sp["run"]["stopped_by"] == "enumerated"
      and sp["run"]["exhaustive"] and sp["run"]["completed"] == 256, sp.get("refused") or sp["run"])
check("spec: 250 inputs violate M (k >= 6), every one at the reported access (counted past the list's 20) and confirmed",
      sp["violations_total"] == 250 and sp["violations_at_access"] == 250
      and all(v["at_reported_access"] and v["confirmed"] for v in sp["violations"]), sp["violations"][:3])
check("spec: the PoC is among them, confirmed; ASan agrees beside it",
      sp["enumeration"]["poc_confirmed"] and sp["enumeration"]["poc_asan"] not in (None, "clean"), sp["enumeration"])
check("spec: the slice lines 5, 7, 9 are covered", sp["coverage"]["slice"]["covered"] == 3, sp["coverage"])

# 5. something symbolic beside the domain refuses the run by name
STUB = ("long helper2(long x) { long v; (void)x; klee_make_symbolic(&v, sizeof v, \"helper2_out\"); return v; }\n")
H5 = os.path.join(TMP, "harness5.c")
txt = gtoy.with_ext(gtoy.draft(carve))
txt = txt.replace("    /* the deciding bytes", "    { long q = helper2(0); (void)q; }\n    /* the deciding bytes", 1)
open(H5, "w").write(txt.replace("#include <stdint.h>\n", "#include <stdint.h>\n" + STUB, 1))
linked5, _ = engine.build_diff(t, H5, t.path("fixed.c"), 1, os.path.join(TMP, "diff5"), defines=("VP_ZERO_SLACK",))
d5 = E.judge(t, "fixed", 1, os.path.join(TMP, "enum5"), harness=H5, linked=linked5)
check("a symbolic value beside the domain refuses enumeration by name",
      d5.get("refused") and "helper2_out" in d5["refused"], d5.get("refused") or d5.get("lines"))

# 7. derive's hook (VP_ENUM_NATIVE=1): a spec run that stopped at its limit takes every input natively instead
import contract, klee_feedback                                          # noqa: E402
_real = engine.run_klee


def halted(*a, **k):
    f, p, n = _real(*a, **k)
    f = dict(f, exploration_completed=False, halted=True)      # as a run its time limit stopped
    return f, p, n


engine.run_klee = halted
try:
    os.environ["VP_ENUM_NATIVE"] = "0"          # off: not the default
    c0, f0, p0, _n0 = contract.derive(t, H, 1, os.path.join(TMP, "derive_off"), max_time=60)
    os.environ.pop("VP_ENUM_NATIVE", None)       # on: the default, as in the full run
    c1, f1, p1, _n1 = contract.derive(t, H, 1, os.path.join(TMP, "derive_on"), max_time=60)
finally:
    engine.run_klee = _real
    os.environ.pop("VP_ENUM_NATIVE", None)
out1 = os.path.join(TMP, "derive_on", "spec", "kleeout")
check("derive with the switch off: KLEE's paths, no marker",
      len(p0) < 256 and not os.path.exists(os.path.join(TMP, "derive_off", "spec", "kleeout", "enumerated.json")),
      (len(p0), f0.get("exploration_completed")))
check("derive with VP_ENUM_NATIVE=1: every input, exploration complete, the contract admitted with its violation",
      len(p1) == 256 and f1["exploration_completed"] and c1["admitted"] and c1["violation"]["present"],
      (len(p1), f1.get("exploration_completed"), c1.get("admitted"), c1.get("violation")))
fb = klee_feedback.feedback(out1, os.path.join(TMP, "derive_on", "spec", "linked.bc"), facts_g)
check("klee_feedback.feedback reports the round as enumerated (no second enumeration downstream)",
      fb["run"]["stopped_by"] == "enumerated" and fb["violations_total"] == 250, fb["run"])
# the judge goes native up front on a contract whose derivation was enumerated, only with the switch on
_r1 = os.path.join(L.WORK, "synth_gtoy_N1", "round1", "spec", "kleeout")
os.makedirs(_r1, exist_ok=True)
shutil.copy(os.path.join(out1, "enumerated.json"), _r1)
_up = []
for sw in ("0", None):
    os.environ.pop("VP_ENUM_NATIVE", None) if sw is None else os.environ.update(VP_ENUM_NATIVE=sw)
    _up.append((E.upfront(t, 1, {"synthesis": {"rounds": 1}}), E.upfront(t, 1, {"synthesis": {"rounds": 2}})))
os.environ.pop("VP_ENUM_NATIVE", None)
check("upfront: the judge enumerates first where the admitted round's derivation was enumerated, with the switch on",
      _up == [(False, False), (True, False)], _up)

# 8. klee_is_symbolic natively: data flow from the domain, as KLEE's expressions carry it; a branch forks instead
PROG = r"""
#include <stdint.h>
#include <stddef.h>
struct vp_record { uint32_t magic; uint8_t hit, viol_v, viol_p, eq, unsound, nobs, ret_eq, mem_eq; };
void klee_make_symbolic(void *, size_t, const char *);
unsigned klee_is_symbolic(uintptr_t);
void vp_native_emit(const struct vp_record *, const char *);
int vp_probe_viol(int v) { (void)v; return 0; }
void __real_vp_probe_running(int v) { (void)v; }
void __real_vp_bound_check_w(int v, const void *a, uint64_t n) { (void)v; (void)a; (void)n; }
void __real_vp_bound_check_range(int v, const void *a, uint64_t n) { (void)v; (void)a; (void)n; }
void __real_vp_harness_setup(void) { }
static unsigned char vp_input[9];
int vp_klee_main(void)
{
    klee_make_symbolic(vp_input, sizeof vp_input, "vp_input");
    unsigned x = vp_input[8];
    size_t size = 16 + 2 * (size_t)x, pick = 64;
    if (x > 5)
        pick = 32;
    struct vp_record r = {0};
    r.hit = (uint8_t)klee_is_symbolic(size);
    r.viol_v = (uint8_t)klee_is_symbolic(pick);
    r.viol_p = (uint8_t)klee_is_symbolic(48);
    vp_native_emit(&r, "vp_rec");
    return 0;
}
"""
open(os.path.join(TMP, "sym.c"), "w").write(PROG)
answers = {}
for taint in (True, False):
    b = os.path.join(TMP, f"sym_{taint}")
    E.build(os.path.join(TMP, "sym.c"), b, 1, 8, taint=taint)
    s8, _ = E.run(b, os.path.join(TMP, f"sym_run_{taint}"), 1, bytes([7]), [0], count=256, jobs=4)
    answers[taint] = {(x.kind, x.rec[1], x.rec[2], x.rec[3]) for x in s8}
check("klee_is_symbolic with DFSan: the computed size symbolic on every input, the chosen size and the constant not",
      answers[True] == {(E.K_REC, 1, 0, 0)}, answers[True])
check("klee_is_symbolic without DFSan: every value concrete", answers[False] == {(E.K_REC, 0, 0, 0)}, answers[False])

# 6. count.report's line for enumerated cells
try:
    import count
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        count.report({"removed": 250, "remaining": 0, "introduced": 0, "divergent": 0, "equivalent": 6,
                      count.TRIVIAL: 0}, 256, 0, "enumerated")
    check("count.report labels enumerated cells", "counting=enumerated" in out.getvalue(), out.getvalue()[-300:])
except (ImportError, SystemExit):
    print("  (count.py needs z3; its label is checked where it imports)")

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
