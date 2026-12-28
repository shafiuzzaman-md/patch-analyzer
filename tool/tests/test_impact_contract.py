#!/usr/bin/env python3
"""The one contract C every candidate is judged on (differential_analysis/extend.py,
verify.py --candidates): C_vul, the patch-blind vulnerability part, extended once with the
union over all candidates of the bytes their changes decide on.

  slicing each changed operation back to its origins, and the extent rule (a count whose value
  x stride is the measured extent is symbolic, at most that extent; others are free over their type)
  introduced globals: read before defined is symbolic, write-only is an observable
  a carve without a target object is refused by name, and the report's column
  picks the faulting access among those on its line (bigint.c:93:25 is (x->p)[i])
  C keeps C_vul's M and target object; its harness only adds the free values
  one contract per target, judged by every candidate; C_vul where nothing is added
  UNCHANGED_PROGRAM and PATCH_NOT_EXERCISED as outcomes beside the verdict

clang-14 and opt-14 for the IR parts (skipped without them). No KLEE, no image.
Ends with ALL TESTS PASSED.
"""
import contextlib, io, json, os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, L.DIFFERENTIAL_ANALYSIS)
sys.path.insert(0, SRC)
import controldeps, materialize, extend, verify, record_run          # noqa: E402
import contract as contract_mod                                      # noqa: E402
from verdicts import PATCH_VERIFIED, STILL_CRASHES, FIXES_BUT_CHANGES  # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


HAVE_CLANG = bool(shutil.which("clang-14") and shutil.which("opt-14"))

VUL = """struct s { int flag; int idx; unsigned char mode; char buf[8]; };
int f(struct s *p, int n) {
    int r = 0;
    if (p->flag > 3) {
        r = p->buf[p->idx];
    }
    return r + n;
}
"""
CND = VUL.replace("        r = p->buf[p->idx];",
                  "        if (p->mode == 2 && p->idx < 8)\n            r = p->buf[p->idx];")


def ll_of(text, d, name):
    c = os.path.join(d, name + ".c")
    with open(c, "w") as fh:
        fh.write(text)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", c, "-o", c[:-2] + ".ll"],
                   check=True)
    return open(c[:-2] + ".ll").read()


def carve_of(size=16):
    """One region holding *p (flag at 0, idx at 4, mode at 8, buf at 9), argument 0 into it."""
    raw = bytes([5, 0, 0, 0, 2, 0, 0, 0, 1]) + b"ABCDEFG"
    return materialize.Carve({"format": "carve/v1", "target": "t", "function": "f",
                              "target_region": 0, "pointer_bytes": 8,
                              "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                                       {"index": 1, "kind": "int", "value": 0}],
                              "regions": [{"id": 0, "size": size, "role": "target",
                                           "bytes_inline": raw[:size].hex()}],
                              "crash": {"line": 5}}, "/nonexistent")


T42 = """struct e { long a; long b; };
struct tbl { long size; struct e *xref; };
struct ctx { int debug; struct tbl *t; };
struct ent { long num; };
long f(struct ctx *c, struct ent *en) {
    long r = 0;
    if (c->debug > 3) r = 1;
    r += c->t->xref[en->num].b;
    return r;
}
"""
FIXED = T42.replace("    r += c->t->xref[en->num].b;",
                    "    if (en->num >= c->t->size)\n        return -1;\n    r += c->t->xref[en->num].b;")
WITH_GLOBAL = "long g_limit;\n" + T42.replace("    r += c->t->xref[en->num].b;",
                                             "    if (en->num >= g_limit)\n        return -1;\n    r += c->t->xref[en->num].b;")


def carve42(size=4):
    """ctx (region 0) -> tbl (region 1: size, xref) -> the array (region 2, the target, 4 x 16
    bytes); entry (region 3) holds the index."""
    import struct
    regs = [{"id": 0, "size": 16, "role": "arg", "bytes_inline": (bytes([5, 0, 0, 0]) + bytes(12)).hex(),
             "pointers": [{"off": 8, "to_region": 1, "to_off": 0}]},
            {"id": 1, "size": 16, "role": "path", "bytes_inline": (struct.pack("<q", size) + bytes(8)).hex(),
             "pointers": [{"off": 8, "to_region": 2, "to_off": 0}]},
            {"id": 2, "size": 64, "role": "target", "bytes_inline": bytes(64).hex()},
            {"id": 3, "size": 8, "role": "arg", "bytes_inline": struct.pack("<q", 4).hex()}]
    return materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 2,
                              "pointer_bytes": 8, "crash": {"line": 8},
                              "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                                       {"index": 1, "kind": "ptr", "to_region": 3, "to_off": 0}],
                              "regions": regs}, "/nonexistent")


PLAN42 = {"n": 1, "decide_region": 3, "decide_off": 0, "decide_len": 1,
          "index": {"region": 3, "off": 0, "width": 8, "array_base_off": 0, "stride": 16}}

print("[slicing the change's operations, and the extent rule]")
if HAVE_CLANG:
    d = tempfile.mkdtemp(prefix="vp_tp_")
    v, c, g = ll_of(T42, d, "vul"), ll_of(FIXED, d, "cnd"), ll_of(WITH_GLOBAL, d, "glob")
    added = controldeps.added_blocks(v, c, "f")
    check("the added check is a block of its own", bool(added), added)
    bounds = extend.index_bounds(c, "f", added, carve42(), PLAN42)
    check("the size the check compares against the deciding index is a bound (tbl.size)",
          bounds == [(1, 0, 8)], bounds)
    org = extend.changed_origins(
        extend.slice_origins(c, "f", added, carve42(), PLAN42, 0, set()),
        extend.slice_origins(v, "f", controldeps.removed_blocks(v, c, "f"), carve42(), PLAN42, 0, set()))
    kinds = sorted((o["kind"], o.get("region"), o.get("off")) for o in org)
    check("slicing the added check names tbl.size as captured state and the index as C_vul's "
          "domain; c->debug, which the change does not use, is not named",
          ("captured", 1, 0) in kinds and ("cvul", None, None) in kinds
          and ("captured", 0, 0) not in kinds and not [o for o in org if o["kind"] == "unresolved"], org)
    eb = extend.extent_bound(carve42(4), PLAN42, 1, 0, 8, set(bounds))
    check("tbl.size 4 x stride 16 = the 64-byte array: symbolic, at most 4 elements",
          eb and eb[0] == 4 and "measured extent" in eb[1], eb)
    check("a size the allocation does not account for (5 x 16 != 64) is free over its type",
          extend.extent_bound(carve42(5), PLAN42, 1, 0, 8, set(bounds)) is None)
    eb = extend.extent_bound(carve42(64), PLAN42, 1, 0, 8, set(bounds))
    check("a value equal to the measured size in bytes is bounded in bytes",
          eb and eb[0] == 64 and "in bytes" in eb[1], eb)
    gl = extend.slice_origins(g, "f", controldeps.added_blocks(v, g, "f"), carve42(), PLAN42, 0,
                              {"g_limit"})
    check("a global the patch introduces is an origin of its own", {"kind": "introduced", "name": "g_limit"} in gl, gl)
    check("read before any write, so it is used before defined",
          controldeps.used_before_defined(g, "f", "g_limit"))
    iv = controldeps.introduced_variables(v, g, "f")
    check("a global the patch introduces and reads is reported, with its linkage",
          [(x["name"], x["reads"], x["writes"], x["linkage"]) for x in iv]
          == [("g_limit", True, False, "external")], iv)
    w = ll_of("long g_seen;\n" + T42.replace("    r += c->t->xref[en->num].b;",
                                               "    g_seen = 1;\n    r += c->t->xref[en->num].b;"), d, "wr")
    iw = controldeps.introduced_variables(v, w, "f")
    check("one it only writes is a new observable, not a read",
          [(x["name"], x["reads"], x["writes"]) for x in iw] == [("g_seen", False, True)], iw)
    check("an unchanged program introduces nothing", controldeps.introduced_variables(v, v, "f") == [])
    check("an unchanged program has no changed blocks",
          controldeps.added_blocks(v, v, "f") == [] and controldeps.delta_vul_blocks(v, v, "f") == [])
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skip: clang-14/opt-14 not found")

print("\n[a carve that names no target object is refused by name]")
seg = materialize.Carve({"format": "carve/v1", "target": "strntol", "function": "strntol",
                         "target_region": None, "pointer_bytes": 8,
                         "crash": {"kind": "SEGV", "line": 1, "object_size": None},
                         "args": [], "regions": [{"id": 0, "size": 8, "role": "arg",
                                                  "bytes_inline": "00" * 8}]}, "/nonexistent")
try:
    materialize.analyse(os.path.join(SRC, "targets", "strntol"), seg, 2)
    got = "no error"
except materialize.NoTarget as e:
    got = "NoTarget"
except Exception as e:
    got = type(e).__name__ + ": " + str(e)[:80]
check("analyse raises NoTarget, not KeyError, before reading a size", got == "NoTarget", got)
syn = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
check("which CarveProposer turns into CARVE_NO_TARGET", 'RoundSignal("CARVE_NO_TARGET"' in syn)
check("and any other reason analyse cannot place the deciding bytes into CARVE_UNPLACED, not a traceback",
      'RoundSignal("CARVE_UNPLACED"' in syn)
cap = open(os.path.join(L.CONTRACT_SYNTHESIS, "capture.py")).read()
check("and a criteria capture names the target from the target rule's region when the report has none",
      'tr = [r["id"] for r in regions if r["role"] == "target"' in cap)

print("\n[C extends C_vul: the same M and target object, the domain only grows]")
cvul = {"function": "f", "specification": {"bound": {"size": 40}}, "object_extent": {"object_size": 40},
        "sink_object": {"rz": 8, "sink_bytes": 40, "E_is_object_end": True},
        "domain": {"space": 1 << 16}}
cc = json.loads(json.dumps(cvul))
cc["domain"] = {"space": 1 << 48}
check("a C whose domain alone grew changes no part of the claim", extend.claim_differs(cc, cvul) == [])
cc["sink_object"]["sink_bytes"] = 65584
cc["specification"] = {"bound": {"size": 65584}}
check("one that changes the object is caught on both the sink object and the specification",
      set(extend.claim_differs(cc, cvul)) == {"specification", "sink_object.sink_bytes"},
      extend.claim_differs(cc, cvul))
cv = carve_of()
cv.regions[0]["pointers"] = [{"off": 8, "to_region": 0, "to_off": 0}]
ex = extend.excluded_bytes(cv, {"decide_region": 0, "decide_off": 4, "decide_len": 2, "n": 2})
check("a pointer word and the deciding bytes are excluded", {(0, 4), (0, 5), (0, 8), (0, 15)} <= ex
      and (0, 0) not in ex, sorted(ex))
sig = {"ret": "int", "params": [["struct s *", "p"], ["int", "n"]], "tags": ["struct s;"]}
base_plan = {"n": 4, "decide_region": 0, "decide_off": 4, "decide_len": 4, "reason": "r"}
h0 = materialize.emit_harness(carve_of(), base_plan, "", sig)
VALS = {"values": [{"region": 0, "off": 0, "width": 4, "kind": "free"},
                   {"region": 0, "off": 8, "width": 1, "kind": "free"}]}
h1 = materialize.emit_harness(carve_of(), dict(base_plan, impact=VALS), "", sig)
check("a plan without impacted values emits C_vul's harness unchanged",
      h0 == materialize.emit_harness(carve_of(), dict(base_plan, impact={"values": []}), "", sig))
added = [ln for ln in h1.splitlines() if ln not in h0.splitlines()]
check("C's harness only adds the impact object and the XOR into the free captured values",
      any('vp_make_symbolic(vp_imp, sizeof vp_imp, "vp_impact")' in ln for ln in added)
      and sum("^= vp_imp[" in ln for ln in added) == 5
      and not [ln for ln in h0.splitlines() if ln not in h1.splitlines()], added)
check("and constrains nothing: a value the captured state does not determine ranges over its type",
      not any("klee_assume" in ln for ln in added))
check("the bound and the engine's object are untouched (no vp_bound_set or vp_sink_object added)",
      not any("vp_bound_set" in ln or "vp_sink_object" in ln for ln in added))
import contract as contract_mod                                      # noqa: E402
base = {"space": 1 << 16, "inputs": 47 * 256, "excluded": (1 << 16) - 47 * 256, "assumes": True}
adm = contract_mod._admission_sink(2, {"checked": True, "full": False, "assumes": 3},
                                   {"other_symbolic": 1, "declared": {"bytes": 8}},
                                   dict(base, extra_values=47))
check("C admits C_vul's enumerated domain times the values the bound admits (xref_size 0..46)",
      adm["inputs"] == 47 * 256 * 47 and adm["space"] == 1 << (8 * 10)
      and adm["inputs"] + adm["excluded"] == adm["space"] and adm["by"] == "extension", adm)
check("without C_vul's count the domain is left to the counter, as before",
      contract_mod._admission_sink(2, {"checked": True, "full": False, "assumes": 3},
                                   {"other_symbolic": 1, "declared": {"bytes": 8}})["inputs"] is None)

print("\n[the report's column picks the faulting access]")
if HAVE_CLANG:
    import slice as vp_slice
    d = tempfile.mkdtemp(prefix="vp_tp_")
    ll = ll_of("""#include <stddef.h>
typedef struct { size_t sz; unsigned long *p; } mpz_t;
size_t
digits(mpz_t *x)
{
  size_t i;
  for (i = (x->sz) - 1; (x->p)[i] == 0 ; i--)
    if (i == 0) break;
  return i+1;
}
""", d, "digits")
    a = vp_slice.analyse(ll, "digits", 7, False, ["x"])
    b = vp_slice.analyse(ll, "digits", vp_slice.at(7, 25), False, ["x"])
    check("without a column the indexed access on the line is taken ((x->p)[i] over x->sz)",
          a["sink"]["origin"]["kind"] == "field" and a["sink"]["index_loop"], a["sink"])
    check("with column 25 the faulting access is (x->p)[i], an array read through a field",
          b["sink"]["origin"]["kind"] == "field" and b["sink"]["index_loop"], b["sink"])
    check("the column is read off the report's frame for the function and line",
          vp_slice.report_column("    #0 0x5e5bd7 in digits /src/x/bigint.c:93:25\n", "digits", 93) == 25
          and vp_slice.report_column("    #0 0x5e5bd7 in digits /src/x/bigint.c:93:25\n", "other", 93) is None)
    check("a Loc is the line wherever a line is compared", vp_slice.at(7, 25) == 7 and vp_slice.at(7, None) == 7)
    ll2 = ll_of("""int dns_gsnprintf(char *s, unsigned long n, const char *f, long v);
void f(char *np, int maxname, long v)
{
  int print_len;
  print_len = dns_gsnprintf(np, maxname + 1, "%02lx", v);
  (void)print_len;
}
""", d, "snp")
    acc = vp_slice.analyse(ll2, "f", vp_slice.at(5, 15), True, ["np", "maxname", "v"])
    check("a formatted write through a renamed snprintf is the faulting write",
          acc is not None and acc["sink"]["origin"].get("index") == 0, acc and acc["sink"])
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skip: clang-14/opt-14 not found")

print("\n[a contract per candidate, over the shared vulnerability part]")
T = types.SimpleNamespace(name="t")
check("each candidate's contract has its own file; the union keeps the plain name",
      contract_mod.impact_contract_path(T, 2, "a").endswith(("contract_t_N2_impact_a.json",
                                                              "contract_t_N2_sink_impact_a.json"))
      and contract_mod.impact_contract_path(T, 2).endswith(("contract_t_N2_impact.json",
                                                             "contract_t_N2_sink_impact.json")))
ext = {"extends": "contract_t_N2.json", "candidates": {"a": {}, "b": {}},
       "impact": {"values": [{"region": 0, "off": 1024, "width": 4, "captured": 2, "by": "b"}],
                  "determined": [{"region": 2, "off": 19168, "width": 8, "captured": 46}],
                  "introduced": [], "new_observables": [], "origins": []}}
used, rec = verify.contract_record(T, 2, {"admitted": True, "impact_extension": ext}, own="b")
check("a candidate's contract that adds bytes and is admitted is the one it is judged on",
      used == contract_mod.impact_contract_path(T, 2, "b") and rec["built_from"] == ["a", "b"]
      and rec["added"][0]["off"] == 1024 and rec["determined"][0]["captured"] == 46, rec)
used, rec = verify.contract_record(T, 2, {"admitted": True, "impact_extension": dict(ext, same_as_C_vul=True)})
check("where nothing is added, C_vul is judged on, and the record says why",
      used == contract_mod.contract_path(T, 2) and "adds" in rec["why_C_vul"], rec)
used, rec = verify.contract_record(T, 2, {"admitted": False, "refusal": {"signal": "IMPACT_CLAIM_CHANGED"},
                                          "impact_extension": ext})
check("a refused extension leaves C_vul, named by its signal",
      used == contract_mod.contract_path(T, 2) and rec["why_C_vul"] == "IMPACT_CLAIM_CHANGED", rec)
vsrc = open(os.path.join(SRC, "verify.py")).read()
check("verify judges and counts each candidate on its own contract",
      'env.update(VP_CONTRACT=judged, VP_ALLOW_SHORT_CARVE="1", VP_ALLOW_SHORT_DOMAIN="1")' in vsrc
      and "def two_part" not in vsrc)
check("C_vul, the patch-blind part, is derived before the candidates are read",
      vsrc.index("rc = phase1()") < vsrc.index("impact_contract(target, a.n, [a.candidate], env", vsrc.index("def main")))
run_src = open(os.path.join(L.DIFFERENTIAL_ANALYSIS, "run.py")).read()
check("run.py says PATCH_NOT_EXERCISED when no path runs a changed block, UNCHANGED_PROGRAM for the no-op",
      'elif not EXERCISED:' in run_src and 'print(f"UNCHANGED_PROGRAM: ' in run_src)
tx = ("VERDICT: Incomplete fix   [EXHAUSTIVE]\n"
      "UNCHANGED_PROGRAM: noop.c changes no block of f\n"
      'CONTRACT: {"contract": "contract_t_N2_impact.json", "status": "UNCHANGED_PROGRAM"}\n'
      "cells removed=0 remaining=47 introduced=0 divergent=0 equivalent=46 trivially_equivalent=46 "
      "total=93 domain=93 uncounted=0 equivalent_pct=100.0 counting=exact\n")
vl = record_run.verdict_line(tx)
check("the run record keeps the verdict and the outcome beside it",
      vl["verdict"] == STILL_CRASHES and vl["outcome"] == "UNCHANGED_PROGRAM", vl)
check("and the contract's account", record_run.contract_line(tx)["contract"] == "contract_t_N2_impact.json")
cl = record_run.cells_line(tx)
check("V = (remaining + introduced) / |A| from the cells", (cl["remaining"] + cl["introduced"]) / cl["domain"] == 47 / 93)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
