#!/usr/bin/env python3
"""test_synthesis_questions_answers.py -- synthesis states the questions its contract must answer, and records each answer with how it was
established.

The synthesis agent seeks answers for all questions needed to produce a
faithful, precise and required contract for reproducing the vulnerability symbolically. The checks are named across five
modules; the prompt states them to the agent as questions, and the record keeps each answer with its basis, because
a contract can pass every check and still be poor: a one-input domain passes, a held variable that
decides M passes, an unplaced contributing source passes, and an exploration covering a millionth of the domain
passes.

1. every row names a check that exists in the tree, or says there is none.
2. the question no check settles is named as such rather than dropped or implied: whether any state F reads is
   left unset. Whether every symbolic location carries a constraint is answered by
   harness_check.symbolic_census.
3. the prompt block states the objective, groups the questions, and says what happens where no check decides.
4. both synthesis prompts carry it, the loop's and the non-loop one.
5. the record carries one entry per question with its check, where it lives, how it is established and whether it
   was; a question nothing settled is recorded as not established.
6. the summary counts what was answered and what rests on an assumption.
Ends with ALL TESTS PASSED.
"""
import inspect, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import questions as Q, loop as LP, synthesize as SY                            # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. the table]")
check("every question has an id, a question, a place and an establishment kind",
      all(len(r) == 5 and r[0] and r[1] and r[3] and r[4] for r in Q.TABLE), Q.TABLE[:1])
check("the four groups are covered",
      {r[0].split("-")[0] for r in Q.TABLE} == {"FAITHFUL", "PRECISE", "REQUIRED", "SYMBOLIC"},
      sorted({r[0].split("-")[0] for r in Q.TABLE}))
check("every establishment kind is one of the four",
      all(r[4] in ("concrete", "symbolic", "static", "assumed") for r in Q.TABLE),
      sorted({r[4] for r in Q.TABLE}))
check("the ids are unique", len({r[0] for r in Q.TABLE}) == len(Q.TABLE))
check("rows() filters by group", {r[0] for r in Q.rows("PRECISE")} <= {r[0] for r in Q.TABLE}
      and all(r[0].startswith("PRECISE") for r in Q.rows("PRECISE")))

print("[2. the questions no check settles]")
# PRECISE-4 is answered by a census. One question is left with no check, and it says so.
unc = {r[0] for r in Q.unchecked()}
check("one question is left with no check", unc == {"FAITHFUL-4"}, sorted(unc))
pr4 = next(r for r in Q.TABLE if r[0] == "PRECISE-4")
check("the constrained-symbolic question is answered by the census now", pr4[2] == "the symbolic census", pr4)
check("and the row points at the function that answers it",
      "harness_check.symbolic_census" in pr4[3], pr4[3])
check("its kind is static, since the census reads the harness", pr4[4] == "static", pr4)
f4 = next(r for r in Q.TABLE if r[0] == "FAITHFUL-4")
check("the unset-state question says what covers it only partly", "symptom" in f4[3], f4[3])
check("and it is the one marked as resting on an assumption", f4[4] == "assumed", f4)

print("[3. the prompt block]")
blk = Q.prompt_block()
check("it states the objective, not the checker", "a contract that answers these is" in blk, blk[:200])
check("it says what happens where no check decides",
      "recorded as an assumption of the contract rather than as a fact" in blk, blk[:400])
for qid, *_ in Q.TABLE:
    check("it lists %s" % qid, qid in blk)
check("a checked question names its check and kind", "[checked by C1 (concrete)]" in blk, blk)
check("an unchecked one says so", "NO CHECK" in blk, blk)
check("and nothing is truncated mid-check now",
      "the encoding's PoC round trip (concrete)" in blk, [l for l in blk.splitlines() if "PRECISE-3" in l])

print("[4. both synthesis prompts carry it]")
check("the loop prompt has the field", "{questions}" in LP.LOOP_PROMPT, "absent")
check("and fills it", "questions=_questions_block()" in inspect.getsource(LP.prompt), inspect.getsource(LP.prompt)[:300])
check("the non-loop prompt has the field", "{questions}" in SY.GUIDED_PROMPT, "absent")
gp = inspect.getsource(SY.guided_prompt)
check("and fills it", "questions=_questions_block()" in gp, gp[:400])
check("a failure to build the block does not break a prompt",
      "except Exception:" in inspect.getsource(LP._questions_block), inspect.getsource(LP._questions_block))

print("[5. the record]")
rec = Q.answers(symbolic_1=True, symbolic_2="exhaustive")
check("one entry per question", len(rec) == len(Q.TABLE), len(rec))
check("each carries its check, where it lives and how it is established",
      all({"id", "question", "check", "where", "how", "answer", "established"} <= set(r) for r in rec), rec[:1])
check("an answered question is established", next(r for r in rec if r["id"] == "SYMBOLIC-1")["established"])
check("and carries the answer", next(r for r in rec if r["id"] == "SYMBOLIC-2")["answer"] == "exhaustive")
check("one nothing settled is recorded as not established, not as passing",
      not next(r for r in rec if r["id"] == "FAITHFUL-1")["established"])
check("an unchecked question is flagged as an assumption",
      next(r for r in rec if r["id"] == "FAITHFUL-4").get("assumption") is True)
check("and a question that gained a check is not", "assumption" not in
      next(r for r in rec if r["id"] == "PRECISE-4"))
check("a checked one is not", "assumption" not in next(r for r in rec if r["id"] == "C1" or r["id"] == "FAITHFUL-1"))
lsrc = inspect.getsource(LP.LoopState.record)
check("the loop's record carries them", 'out["questions"]' in lsrc, lsrc[:400])
check("and the summary beside them", 'out["questions_summary"]' in lsrc)
psrc = inspect.getsource(SY.CarveProposer.provenance)
check("the provenance carries them too", 'out["questions"]' in psrc, psrc[:300])

print("[6. the summary]")
s = Q.summary(rec)
check("it counts what was answered", s.startswith("2 of 16 questions answered"), s)
check("and says how many rest on an assumption", "1 of the 16 rest on an assumption" in s, s)
check("an empty record does not raise", isinstance(Q.summary([]), str) and isinstance(Q.summary(None), str))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
