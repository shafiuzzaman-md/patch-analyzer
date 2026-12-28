#!/usr/bin/env python3
"""The native enumeration holds its dead bytes at the contract's PoC, and is set aside where it does not fail
M where another measurement did.

targetspec's PoC map may hold the fuzzer input only and no PoC of the domain's length. Dead bytes held at zero
can make every enumerated input return before the reported access, and flipping them changes nothing, so the
dead-byte check alone does not catch it. Such a clean native run must not replace a symbolic run on which M failed.

1. base_input: the contract's PoC line where it covers the domain, else the target's PoC of that length, else none.
2. reproduces / contradiction on records built by hand: the PoC's stand-in running clean, excluded, or failing M
   in the candidate where the candidate's violation ended the path.
3. own_harness.poc_declared: the contract's record, C_vul's under C.
4. judge_hook on gtoy: kept on the contract's PoC; set aside on a PoC the twin runs clean and on a symbolic path
   the twin does not reproduce; refused with no PoC of the domain's length.
5. run.py and contract.py hand the PoC and the symbolic run's paths over; BUDGET and the handoff carry the reason.

Ends with ALL TESTS PASSED.
"""
import contextlib, io, json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_enumeration_dead_bytes_")
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis", "differential_analysis",
                                               "patch_impact_analysis")] + [SRC, os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

FIXED = gtoy.VUL.replace("    if (!s->ext)\n", "    if (!s->ext || k + *s->ext >= 8)\n")
td, T = gtoy.make(TMP, extra_files={"fixed.c": FIXED})
os.environ.update(VP_TARGETS=td, VP_TARGET="gtoy", VP_SINK_OBJECT="1", VP_RZ="8", VP_ZERO_SLACK="1")
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import enumerate_native as E                                            # noqa: E402
import own_harness                                                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Target:
    def __init__(self, poc):
        self.poc = poc

    def poc_for(self, n):
        return self.poc.get(n)


print("[1. the input the dead bytes are held at]")
check("the contract's PoC line, its domain bytes", E.base_input(Target({173: b"x" * 173}), 3, [1, 2, 3, 9]) == b"\1\2\3")
check("the target's PoC of the domain's length where the contract's line is shorter",
      E.base_input(Target({3: b"abc"}), 3, [1, 2]) == b"abc")
check("none without either, where zeros were", E.base_input(Target({173: b"x" * 173}), 37) is None)

print("[2. records the enumeration contradicts]")


def slot(inp, kind=E.K_REC, variant=255, viol_v=0, viol_p=0, suffix=b""):
    rec = (0, 1, viol_v, viol_p, 1, 0, 0, 1, 1)
    raw = E.SLOT.pack(kind, variant, 1, 0, 0, 0, 0, 0, *rec, *(0,) * 9, suffix, 0, 0, 0, 0)
    return E.Slot(raw, bytes(inp))


LIVE = [1]
clean = [slot([0, v]) for v in range(256)]                   # byte 0 dead, held at zero: every input returns at once
POC = bytes([173, 222])
why = E.contradiction(clean, LIVE, [("the PoC, by the contract's replay,", POC, True, False)])
check("the PoC's stand-in runs clean: contradicted, both inputs named",
      why and "the PoC" in why and POC.hex() in why and "00de" in why and "neither version" in why, why)
fixed = list(clean); fixed[222] = slot([0, 222], viol_v=1)
check("the stand-in fails M in the vulnerable version: no contradiction",
      E.contradiction(fixed, LIVE, [("the PoC", POC, True, False)]) is None)
ended = list(clean); ended[222] = slot([0, 222], kind=E.K_ERR, variant=1, suffix=b"vpm")
check("the candidate's violation ended the stand-in's path: the vulnerable version's failure is not contradicted",
      E.contradiction(ended, LIVE, [("the PoC", POC, True, False)]) is None)
check("a symbolic path failing M in the candidate, the stand-in clean: contradicted",
      "the candidate" in (E.contradiction(clean, LIVE, [("path test000008", POC, False, True)]) or ""))
excl = list(clean); excl[222] = slot([0, 222], kind=E.K_EXCL)
check("the stand-in excluded: contradicted",
      "ends excluded" in (E.contradiction(excl, LIVE, [("the PoC", POC, True, False)]) or ""))
check("no cases: nothing to contradict", E.contradiction(clean, LIVE, []) is None)
check("no live byte: the one record stands for every input",
      E.contradiction([slot([0, 0], viol_v=1)], [], [("the PoC", POC, True, False)]) is None)

print("[3. whether M failed on the PoC in the contract's replay]")
cv = {"poc": {"bytes": [1, 2], "declared": True}, "domain": {"input_bytes": 2}}
open(os.path.join(TMP, "cvul.json"), "w").write(json.dumps(cv))
cc = {"impact_extension": {"extends": "cvul.json"}, "poc": {"bytes": [9, 9, 9], "declared": False}}
cpath = os.path.join(TMP, "cimp.json")
check("C_vul: its own record", own_harness.poc_declared(cv, os.path.join(TMP, "cvul.json"), "V") is True)
check("C: C_vul's record, not the witness C searched for",
      own_harness.poc_declared(cc, cpath, "C") is True and own_harness.poc_input(cc, cpath, "C") == [1, 2])
check("no record: not declared", own_harness.poc_declared({}, cpath, "V") is False)

print("[4. judge_hook on gtoy]")
if not shutil.which("clang-14") or not os.path.exists(L.klee()):
    print("  (needs clang-14 and KLEE: skipped)")
else:
    import targetspec, materialize, engine                              # noqa: E402
    t = targetspec.TARGETS["gtoy"]
    t.poc.pop(1, None)                       # the target's map holds no PoC at this length
    carve = materialize.Carve.load(T)
    H = os.path.join(TMP, "harness.c")
    open(H, "w").write(gtoy.with_ext(gtoy.draft(carve)))
    linked, _ = engine.build_diff(t, H, t.path("fixed.c"), 1, os.path.join(TMP, "diff"), defines=("VP_ZERO_SLACK",))

    def hook(tag, **kw):
        aside, out = [], io.StringIO()
        with contextlib.redirect_stdout(out):
            r = E.judge_hook(t, "fixed", 1, os.path.join(TMP, "j_" + tag), linked, H, t.path("fixed.c"),
                             aside=aside, **kw)
        return r, aside, out.getvalue()

    r, aside, txt = hook("none")
    check("no PoC of the domain's length: enumeration does not apply",
          r is None and not aside and "no PoC of the domain's length" in txt, txt[-300:])
    r, aside, txt = hook("poc", poc=[6], poc_fails=True)
    check("the contract's PoC (k = 6) fails M in the vulnerable version natively: the enumeration decides",
          r is not None and not aside and "set aside" not in txt and r["enumerated"]["per"]["removed"] == 250,
          txt[-400:])
    r, aside, txt = hook("clean_poc", poc=[3], poc_fails=True)
    check("a PoC the contract's replay saw fail M runs clean natively (k = 3): set aside, the symbolic run decides",
          r is None and len(aside) == 1 and aside[0].startswith("the PoC") and "the symbolic run decides" in txt,
          txt[-400:])
    r, aside, txt = hook("seen", kfacts={"halted": True}, poc=[6], poc_fails=True,
                         seen=[("the symbolic run's path test000001", bytes([7]), False, True)])
    check("a symbolic path on which the candidate failed M, clean natively: set aside, the partial result stands",
          r is None and len(aside) == 1 and "test000001" in aside[0]
          and "the symbolic run's partial result stands" in txt, txt[-400:])

print("[5. the handover]")
rs = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
check("run.py hands both enumerations the contract's PoC and whether M failed on it",
      rs.count("poc=POC_INPUT, poc_fails=POC_FAILS_M") == 2)
check("run.py hands the fallback enumeration the symbolic run's paths",
      "seen=enumerate_native.seen(out, paths, N)" in rs)
check("BUDGET and the handoff carry why it was set aside",
      'BUDGET["enumeration_set_aside"]' in rs and '{"enumeration_set_aside": ENUM_ASIDE}' in rs)
cs = open(os.path.join(SRC, "contract_synthesis", "contract.py")).read()
check("derive hands the spec-side enumeration KLEE's paths", "seen=enumerate_native.seen(out, paths, N)" in cs)
en = open(os.path.join(SRC, "differential_analysis", "enumerate_native.py")).read()
check("no zero fallback for the dead bytes", "or bytes(n))" not in en)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
