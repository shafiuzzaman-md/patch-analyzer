"""questions.py -- what contract synthesis must settle, and the check that settles each thing.

The synthesis agent seeks answers for all questions needed to produce a
faithful, precise and required contract for reproducing the vulnerability symbolically.

The checks are stated to the agent as questions, and each answer is recorded together with how it was
established. A contract can pass every check and still be a poor one: a domain of one input passes, a held
variable that decides M passes, a contributing source left unplaced passes, and an exploration covering a
millionth of the domain passes.

Every row here names a check that exists in the tree. Two questions have no check, and they say so rather than
being dropped or quietly implied:

  * FAITHFUL-4, that no state F reads is left unset, is only partly covered: env_null finds a near-null fault off
    the object, which is one way for that to show up, not the question.

PRECISE-4 is answered by a census rather than by one assertion, because the
property is kind-dependent: a domain byte with no assume is the domain's extent, a stub's output is unconstrained
by design (an unknown call result must not be narrowed), and only an introduced object with no constraint is a
value symbolic over its type with nothing recorded.

HOW is one of: concrete (a native run decided it), symbolic (a KLEE run decided it), static (analysis of the code
decided it), assumed (nothing decided it and the contract records the assumption).
"""
from __future__ import annotations

# (id, question, check, where, how)
TABLE = (
    # faithful: the environment is the real run's
    ("FAITHFUL-1", "Is F's entry state the one the PoC run had?",
     "C1", "harness_check.check (compare_state, off harness_check.run_native)", "concrete"),
    ("FAITHFUL-2", "Does every replayed call return what the PoC run's call returned?",
     "C2", "harness_check.check (compare_calls)", "concrete"),
    ("FAITHFUL-3", "What may a call the PoC run never made return?",
     "C2 stub rules, Evidence", "harness_check.stub_constraint_check, evidence.py", "static"),
    ("FAITHFUL-4", "Is any state F reads left unset?",
     None, "envfault.py finds a near-null fault off the object, which is one symptom, not the question",
     "assumed"),
    ("FAITHFUL-5", "Does the PoC fail M concretely from this entry state?",
     "C4, D3", "contract.crash_witness, domain_gate D3 (the probe)", "concrete"),
    # precise: M and the domain say exactly the right thing
    ("PRECISE-1", "Is the object M checks the one the report names at the access?",
     "D1, sink_object", "domain_gate D1, contract.sink_object", "static"),
    ("PRECISE-2", "Which entry locations contribute to the access?",
     "the slice", "slice/leaves (contract['leaves'], loop scope)", "static"),
    ("PRECISE-3", "What does each byte mean: its width, order and signedness?",
     "the encoding's PoC round trip", "widen.check_encoding", "concrete"),
    ("PRECISE-4", "Does every symbolic location carry a constraint, so none is free over its type?",
     "the symbolic census", "harness_check.symbolic_census: every symbolic location by kind, which carry a "
     "constraint, and any introduced object with none. A free domain byte is the domain's extent and a stub's "
     "output is unconstrained by design, so the answer is the census rather than one assertion", "static"),
    ("PRECISE-5", "Does the domain separate, some input failing M and some keeping it?",
     "D5, the relaxation's separation", "domain_gate D5 (concrete), widen.path_counts/run (symbolic)",
     "concrete"),
    ("PRECISE-6", "Is the PoC inside the domain?",
     "D2, D3", "domain_gate D2 and D3", "concrete"),
    # required: nothing missing and nothing superfluous
    ("REQUIRED-1", "Does every symbolic location decide M or change how far the checked accesses reach?",
     "the held-decider report", "widen (held deciders), loop RED", "symbolic"),
    ("REQUIRED-2", "Which contributing sources are not in the domain, and what does that cost?",
     "the recorded assumption", "widen.encode (a source left out becomes an assumption)", "assumed"),
    ("REQUIRED-3", "Is any bound or assumption narrower than its evidence supports?",
     "D4, the narrowing report, the discharge", "domain_gate D4, widen.discharge "
     "(PROVED, NOT_FOUND, REFUTED, DISCHARGE_FAILED)", "symbolic"),
    # reproducible symbolically
    ("SYMBOLIC-1", "Does the symbolic run reach the access and fail M?",
     "V", "loop criteria V", "symbolic"),
    ("SYMBOLIC-2", "Does the exploration complete, and if not what share of the domain does it cover?",
     "COV, the exhaustive or partial label", "loop criteria COV and label", "symbolic"),
)

GROUPS = (("faithful, the environment is the real run's", "FAITHFUL"),
          ("precise, M and the domain say exactly the right thing", "PRECISE"),
          ("required, nothing missing and nothing superfluous", "REQUIRED"),
          ("reproducible symbolically", "SYMBOLIC"))


def rows(group=None):
    """The table, or one group of it."""
    return tuple(r for r in TABLE if group is None or r[0].startswith(group))


def unchecked():
    """The questions no check settles. They are answered by the agent and recorded as assumptions."""
    return tuple(r for r in TABLE if r[2] is None)


def prompt_block(width=170):
    """The question list for an agent's prompt: what to settle, and what settles it."""
    out = ["THE QUESTIONS THIS CONTRACT MUST ANSWER",
           "  A harness that passes every check is not the goal; a contract that answers these is. Where a check",
           "  below decides a question, the tool runs it and you will see its result. Where none does, say what you",
           "  found and why, and it is recorded as an assumption of the contract rather than as a fact."]
    for title, g in GROUPS:
        out.append("  %s" % title)
        for qid, q, check, where, how in rows(g):
            tail = ("checked by %s (%s)" % (check, how)) if check else "NO CHECK: your answer is recorded as an assumption"
            line = "    %s %s  [%s]" % (qid, q, tail)
            out.append(line if len(line) <= width else line[:width - 1] + "…")
    return "\n".join(out)


def answers(**results):
    """One record per question: the answer, how it was established, and the check that settled it.

    `results` maps a question id in lower case (faithful_1, precise_4, ...) to whatever the caller established:
    True, False, a number, a string, or None where the question could not be settled this round. A question the
    caller says nothing about is recorded as not established, which is itself information about the contract.
    """
    out = []
    for qid, q, check, where, how in TABLE:
        key = qid.lower().replace("-", "_")
        got = results.get(key, None)
        out.append({"id": qid, "question": q, "check": check, "where": where, "how": how,
                    "answer": got, "established": got is not None,
                    **({"assumption": True} if check is None else {})})
    return out


def summary(recorded):
    """One line: how many questions were settled, and how many rest on an assumption."""
    n = len(recorded or [])
    got = sum(1 for r in (recorded or []) if r.get("established"))
    asm = sum(1 for r in (recorded or []) if r.get("assumption"))
    return ("%d of %d questions answered; %d of the %d rest on an assumption, because no check in the tool "
            "settles them" % (got, n, asm, n))
