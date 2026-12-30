# Reproducing the reported numbers

These scripts recompute the numbers of the evaluation from the files of this repository alone: the run records in
`../artifacts/`, the task table in `../dataset/`, the baseline outputs in `../baselines/` and the experiment outputs in
`../experiments/`. `check.py` runs them all and compares each value with `expected.json`. Most of
these values are numbers the paper reports, and the rest are values behind its statements that the text does not print.

## Running

```
python3 check.py
```

Python 3.10 or later, standard library only. A full run takes one to two minutes, most of it reading run records.
Each script can also run alone and prints its values as JSON, for example `python3 rq1.py`.

## Scripts

| Script | Computes |
|---|---|
| `common.py` | the outcome of every reported patch from its run record, with the two rules below |
| `rq1.py` | verdicts and coverage per patch set, inconclusive outcomes, verdicts from concrete execution, agreement among the four patches, the *Incomplete fix* table, domain sizes, counting limits, the divergent share |
| `validity.py` | concrete replay of every witness, concrete enumeration of the domains of one or two bytes, the scope and classes of the whole-program check |
| `rq2.py` | the comparison with crash replay, static analysis, SPatch and both variants of quantitative partial equivalence analysis |
| `symradar.py` | the comparison with SymRadar: its decisions on the vulnerabilities with a result, and the outcome of every vulnerability |
| `rq2_table.py` | the comparison figure and table: the decision of every technique on each of the 292 patches, how many decisions match or contradict the verdict of PatchAnalyzer, and the answers to Q2 of the techniques that answer it |
| `ranking_baselines.py` | how each of these baselines orders the patches of a vulnerability, against the min-max order |
| `rq3.py` | the min-max ranking, the ablation of model counting, the ablation of the ranking order, the ablation of the patch-specific environment |
| `rounds.py` | what the agent rounds before admission fail |
| `edit_kinds.py` | the kinds of edit per agent round (the table of agent edits) |
| `approx.py` | the approximate count of arvo:17069 and its control, the causes of uncounted paths |
| `cases.py` | the numbers of the Qualitative Study and of the examples in RQ1, and the contracts that bound a length by an object's extent |
| `rq4.py` | the repeated analysis |
| `synthesis.py` | contract synthesis on the reported attempt: rounds, agent calls, wall time and agent cost |
| `timing.py` | the split of a patch's analysis time, and time against the number of domain bytes |
| `rq4_patch_agent.py` | the calls and cost of the patch-side agent in the reported run of every patch |
| `stub_validation.py` | the stub validation audit of the admitted contracts, and the paths that stub validation excludes in the reported runs |

## Rules applied on top of the tool's labels

- A run labelled exhaustive is partial if its counting left a path uncounted, holds an estimate, or it excluded inputs.
- A run that counts introduced inputs is an *Incomplete fix*, since R includes the introduced inputs.
- A vulnerability without an admitted contract has no run record, and its patches are inconclusive.

The reported run of every patch is the one in `../artifacts/`: no task-specific choice is made here.

## Values that differ from the paper

None. `check.py` reproduces every value in `expected.json`.

## Values not recomputed

`check.py` recomputes the values that a script derives from the records. A few values in the paper were read by hand
and are not recomputed: the causes behind domain widening and inconclusive outcomes, the class of
each verdict in `../experiments/whole_program_check/results/verdicts.csv`, and the later fixes in the projects'
repositories. The fuzzing numbers come from the `apb_check*.json` files and the trial records in
`../baselines/fuzzing/results/`. `rq2_table.py` recomputes the fuzzing decisions of the comparison from them, and no script
here recomputes the other fuzzing numbers.
