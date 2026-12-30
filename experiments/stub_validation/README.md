# Stub validation audit

Stub validation checks each stub that a harness uses in place of a program function against the function's own code.
A witness on which the assertion fails is replayed natively twice, once with the stubs and once with the callee's own
code. The witness is consistent when the assertion fails in both replays, and inconsistent when it fails only with the
stub. It is unchecked when the callee's own code does not build or run alone.

The audit runs this check in report mode on the admitted contracts. No agent is called and no reported verdict is
changed by it.

## Inputs
The reported runs of the 67 vulnerabilities with an admitted contract, read from `RUNS_ROOT` without writing to them.
For `arvo:38872`, `arvo:44089` and `arvo:65383` these are the runs at the benchmark's `vul_commit`.

## Commands
- `stubval_queue.sh LIST SCRIPT SLOTS` runs a cell script over a list.
- `stubval_cell.sh BATCH TASK CAND N` (list `cells.tsv`, 83 runs) checks the violating witnesses of one reported run:
  the no-change patch of every vulnerability and every patch with an *Incomplete fix* verdict.
  A short run on the admitted contract rebuilds the harnesses, and the check replays the witnesses of the reported run.
  At most 64 witnesses per run are checked, sampled evenly.
- `stubval_derive.sh BATCH TASK N MAXTIME` (list `derive.tsv`, 67 contracts) checks the vulnerable version. It explores
  the function under the admitted harness again for 300 seconds and validates the stubs on the violating witnesses of
  that exploration.
- `stubval_cell_all.sh BATCH TASK CAND N` repeats a run of `cells.tsv` on every witness, for the two runs with more
  than 64 witnesses.
- `aggregate.py RESULTS_DIR OUT_CSV` writes the table from the records.

## Results
- `cells/<task>_<candidate>.out` and `.json`: the output and the check's record of each patch run. `results.tsv` has
  one line per run, except the unchanged-copy run of `arvo62911`. A run without a `.json` ended before the check or has no violating witness with a test on record.
- `derive/<task>.out` and `.json`: the same for the vulnerable version. `derive_results.tsv` has one line per contract.
- `all_witnesses/`: the repeated runs (`arvo42329` and `arvo56213`, no-change patch). The run of `arvo62911` gave no
  record.
- `stub_validation.csv`: one row per vulnerability, version and outcome group, written by `aggregate.py`.
- `audited_contract_arvo46653/`: the attempt of `arvo46653` whose contract the audit finds inconsistent, with its
  progress lines, logs and the run records of its patches, staged as in `../../artifacts/`.

The audited contract of `arvo:46653` is the one in `results/audited_contract_arvo46653/`. Its reported run in `../../artifacts/` comes
from a later attempt with stub validation enforced, and its run records list the paths that the check excludes
(`stub_inconsistent` in `manifest.json`, `stub_inconsistent_paths` in `differential_analysis/handoff.json`).
