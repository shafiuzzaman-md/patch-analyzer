#!/usr/bin/env python3
"""test_verdict_wording.py -- the three verdicts say what they found about the patch, and the completeness tag
beside them says how far the evidence reaches.

A verdict states a claim about the patch, and the tag beside it states how far the evidence reaches, so one
string does not carry both (a verdict over a run with uncounted paths is tagged [PARTIAL]). The EXPECT tokens
callers pass keep their names, and records written under the earlier names must still read.
Ends with ALL TESTS PASSED.
"""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import verdicts as VD                                                          # noqa: E402
import classify as C                                                           # noqa: E402
from classify import Path                                                       # noqa: E402
SRC = os.path.dirname(HERE)
fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[1. the names state a finding about the patch, not a claim about the evidence]")
check("the equivalent verdict, in the paper's words",
      VD.PATCH_VERIFIED == "Complete fix and functionally equivalent", VD.PATCH_VERIFIED)
check("the behaviour-change verdict, in the paper's words",
      VD.FIXES_BUT_CHANGES == "Complete fix but functionality differs", VD.FIXES_BUT_CHANGES)
check("the incomplete verdict, in the paper's words",
      VD.STILL_CRASHES == "Incomplete fix", VD.STILL_CRASHES)
check("the two absence claims are named, and the presence claim is not among them",
      set(VD.ABSENCE_CLAIMS) == {VD.PATCH_VERIFIED, VD.FIXES_BUT_CHANGES}, VD.ABSENCE_CLAIMS)
check("concludes_from_absence agrees, in either spelling",
      VD.concludes_from_absence("PATCH_VERIFIED") and VD.concludes_from_absence(VD.FIXES_BUT_CHANGES)
      and not VD.concludes_from_absence(VD.STILL_CRASHES)
      and not VD.concludes_from_absence("STILL CRASHES (BUG NOT FULLY FIXED)"))
check("the exploration tag says PARTIAL, which no longer collides with the verdict about the fix",
      C.INCOMPLETE == "PARTIAL" and C.EXHAUSTIVE == "EXHAUSTIVE", (C.EXHAUSTIVE, C.INCOMPLETE))
check("none of them says verified, which was the word that overstated",
      not any("VERIFIED" in v.upper() for v in VD.ALL), VD.ALL)
check("three, all distinct", len(VD.ALL) == 3 and len(set(VD.ALL)) == 3, VD.ALL)

print("[2. records written before today still read]")
for old, new in (("PATCH_VERIFIED", VD.PATCH_VERIFIED),
                 ("FIXES CRASH BUT CHANGES BEHAVIOR", VD.FIXES_BUT_CHANGES),
                 ("STILL CRASHES (BUG NOT FULLY FIXED)", VD.STILL_CRASHES)):
    check(f"canonical maps {old[:28]!r} to today's name", VD.canonical(old) == new, VD.canonical(old))
    check(f"and is_verdict accepts it", VD.is_verdict(old, new) and VD.is_verdict(new, new))
check("a name already current passes through", VD.canonical(VD.STILL_CRASHES) == VD.STILL_CRASHES)
check("something that is neither is left alone", VD.canonical("PATHS_UNATTRIBUTED") == "PATHS_UNATTRIBUTED")
check("and whitespace does not defeat it", VD.canonical("  PATCH_VERIFIED  ") == VD.PATCH_VERIFIED)
check("both spellings are listed for each verdict",
      all(len(set(VD.ALL_SPELLINGS[v])) == 2 for v in VD.ALL), VD.ALL_SPELLINGS)
check("classify re-exports them, since its callers hold the labels",
      C.canonical("PATCH_VERIFIED") == VD.PATCH_VERIFIED)

print("[3. the EXPECT tokens callers pass are NOT renamed]")
rsrc = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
check("run.py still maps the three tokens",
      '"PATCH_VERIFIED": C.PATCH_VERIFIED' in rsrc and '"STILL_CRASHES": C.STILL_CRASHES' in rsrc,
      [l.strip() for l in rsrc.splitlines() if "C.PATCH_VERIFIED" in l][:2])
check("and reads its expectation from argv as before", 'EXPECT = sys.argv[2]' in rsrc)
vsrc = open(os.path.join(SRC, "verify.py")).read()
check("verify.py decides the PoC contradiction by name, not by matching the old text",
      "VD.is_verdict(verdict.group(1).strip(), STILL_CRASHES)" in vsrc
      and '"STILL CRASHES" not in verdict.group(1)' not in vsrc,
      [l.strip() for l in vsrc.splitlines() if "is_verdict" in l or "STILL CRASHES" in l][:3])

print("[4. the old output strings are gone from the tree]")
stale = []
for root, dirs, files in os.walk(SRC):
    dirs[:] = [d for d in dirs if d not in ("__pycache__", "work", "runs", ".git")]
    for fn in files:
        # verdicts.py holds them deliberately, to read an old record; this file quotes them to
        # check that it does
        if not fn.endswith(".py") or fn in ("verdicts.py", "test_verdict_wording.py"):
            continue
        p = os.path.join(root, fn)
        try:
            t = open(p).read()
        except (OSError, UnicodeDecodeError):
            continue
        for s in ("STILL CRASHES (BUG NOT FULLY FIXED)", "FIXES CRASH BUT CHANGES BEHAVIOR"):
            if s in t:
                stale.append(os.path.relpath(p, SRC) + ": " + s[:30])
check("no file but verdicts.py still writes the old strings", not stale, stale[:6])
check("verdicts.py keeps them, which is how an old record is read",
      all(s in open(os.path.join(SRC, "common", "verdicts.py")).read()
          for s in ("STILL CRASHES (BUG NOT FULLY FIXED)", "FIXES CRASH BUT CHANGES BEHAVIOR")))

print("[5. an absence claim states how much of the domain the counts account for]")
csrc = open(os.path.join(SRC, "patch_impact_analysis", "count.py")).read()
check("report states the covered share instead of a third mode word",
      "% of the domain counted" in csrc and "counting mode: {mode}" not in csrc,
      [l.strip() for l in csrc.splitlines()
       if "of the domain counted" in l or "counting mode" in l][:3])
check("and says an absence claim reaches no further",
      "an absence claim reaches no further" in csrc)
check("a fully counted domain says so plainly, rather than EXACT",
      "the whole domain, counted exactly" in csrc)
check("the fitted derivation keeps its own word, naming a derivation and not a shortfall",
      "at the real size" in csrc)
check("the percentage is taken over integers, since a domain outgrows a float",
      "def _pct(part, whole):" in csrc and "// int(whole)" in csrc)
rsrc2 = open(os.path.join(SRC, "record_run.py")).read()
check("and the manifest carries it beside V", '"covered_pct"' in rsrc2,
      [l.strip() for l in rsrc2.splitlines() if "covered_pct" in l][:2])
check("count.json carries the figure too, and no longer a three-valued mode",
      rsrc2.count('"covered_pct"') == 2 and '"mode": ("INCOMPLETE"' not in rsrc2,
      [l.strip() for l in rsrc2.splitlines() if '"mode"' in l][:2])
check("the verdict line keeps a one-word tag, which every reader of a record parses",
      'r"^VERDICT: (.*?)\s+\[(\w+)\]"' in open(os.path.join(SRC, "verify.py")).read())

print("[6. decide returns the new labels, and the gate still holds]")
d = C.decide([Path(1, 1, 1, 0, ktest="t1")], violation_present=True, exploration_completed=True)
check("a violating path gives the incomplete-fix verdict",
      isinstance(d, C.Verdict) and d.label == VD.STILL_CRASHES, getattr(d, "signal", None) or d.label)
g = C.decide([Path(1, 0, 1, 0, v_ran=False, ktest="u%d" % i) for i in range(15)]
             + [Path(1, 1, 0, 1, ktest="f%d" % i) for i in range(8)],
             violation_present=True, exploration_completed=True)
check("and the attribution gate is untouched by the rename",
      isinstance(g, C.Feedback) and g.signal == "VIOLATION_NOT_ATTRIBUTABLE",
      getattr(g, "label", None) or g.signal)
print("[7. the completeness tag is spelled once, in classify, and nowhere else]")
# A literal of the tag left elsewhere splits the vocabulary. Printing sites would put another word in a
# NO VERDICT line than the verdict lines carry, and count.py's cut_short would compare the tag against a
# word nothing produces, so a shortfall would be withdrawn as COUNT_MISMATCH instead of reported as
# COUNT_INCOMPLETE, which keeps the cells as lower bounds. This reads the tree, not one file.
stale = []
for _root, _dirs, _files in os.walk(SRC):
    _dirs[:] = [d for d in _dirs if d not in ("__pycache__", "work", "runs", "tests",
                                              "classify_test", ".git")]
    for _fn in _files:
        if not _fn.endswith(".py"):
            continue
        _p = os.path.join(_root, _fn)
        for _i, _line in enumerate(open(_p, errors="ignore"), 1):
            if '"INCOMPLETE"' in _line or "'INCOMPLETE'" in _line:
                stale.append(f"{os.path.relpath(_p, SRC)}:{_i}")
check("no source file spells the completeness tag out", not stale, stale)
check("classify holds the one spelling", C.INCOMPLETE == "PARTIAL", C.INCOMPLETE)
csrc3 = open(os.path.join(L.PATCH_IMPACT_ANALYSIS, "count.py")).read()
check("and a partial exploration is recognised through it, so its cells stay lower bounds",
      'cut_short = v.get("completeness") == C.INCOMPLETE' in csrc3,
      [l.strip() for l in csrc3.splitlines() if "cut_short =" in l])

print("[8. the hardware oracle still speaks in EXPECT tokens, which are not renamed]")
gsrc = open(os.path.join(SRC, "crosscheck", "groundtruth.py")).read()
check("groundtruth.py prints the tokens on its own VERDICT line",
      '? "PATCH_VERIFIED" : "PATCH_VERIFIED"' in gsrc and '"STILL_CRASHES"' in gsrc,
      [l.strip() for l in gsrc.splitlines() if "PATCH_VERIFIED" in l][:2])
check("and no verdict string leaked into it", VD.PATCH_VERIFIED not in gsrc)
check("the test that pins its output pins the token, not the verdict",
      '"VERDICT PATCH_VERIFIED" in out' in open(os.path.join(SRC, "tests", "test_domain.py")).read())

print("[9. counting order: the cells a verdict rests on go first, and cheapest first within a tier]")
sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)
import tempfile                                                                # noqa: E402
import count as CT                                                             # noqa: E402
_tmp = tempfile.mkdtemp(prefix="verdict_wording_order_")
# Four paths whose constraint files stand in for their cost: an expensive and a cheap `remaining`,
# a cheap `removed`, and the cheapest path of all in a functionality cell. The cheapest path must
# still go last, because its cell is one whose ratio is computed over what was counted.
_plan = [("rem_big", "candidate_violates_bound", False, True, 9000),
         ("rem_small", "candidate_violates_bound", False, True, 100),
         ("rmv", "crash_removed", False, True, 50),
         ("eqv", "effects_agree", False, True, 1)]
for _stem, _k, _r, _v, _size in _plan:
    with open(os.path.join(_tmp, _stem + ".smt2"), "w") as fh:
        fh.write("x" * _size)
_paths = [{"ktest": s, "class": k, "regression": r, "v_ran": v} for s, k, r, v, _ in _plan]
_order = CT.count_order(_tmp, _paths)
got = [rec["ktest"] for _c, rec in _order]
check("the exact cells come before the functionality cells, whatever they cost",
      got.index("rmv") < got.index("eqv") and got.index("rem_big") < got.index("eqv"), got)
check("the cheap exact cell before the expensive one, so neither starves the other",
      got.index("rmv") < got.index("rem_small"), got)
check("within a cell the cheaper path first, so the budget buys the most paths",
      got.index("rem_small") < got.index("rem_big"), got)
check("every path is still offered, none dropped by the ordering",
      sorted(got) == sorted(p["ktest"] for p in _paths), got)
check("each path is filed under the cell cell_of gives it, so ordering decides order alone",
      all(c == CT.cell_of(r["class"], r.get("regression", False), r.get("v_ran", True))
          for c, r in _order), [(c, r["ktest"]) for c, r in _order])
check("a path with no constraints file still appears, counted as free",
      len(CT.count_order(_tmp, _paths + [{"ktest": "absent", "class": "effects_agree",
                                          "regression": False, "v_ran": True}])) == 5)
check("impact counts in that order, not the one the handoff was written in",
      "for cell, rec in count_order(outdir, handoff[" in csrc3,
      [l.strip() for l in csrc3.splitlines() if "count_order(" in l])

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
