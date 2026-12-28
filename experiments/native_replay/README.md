# Native replay

Native replay compiles the vulnerable and the patched function under the harness of the reported run, with the checks
of the assertion and the comparison of outputs compiled in, and runs the witnesses of a verdict. Each run takes the
domain variables from the witness and keeps every other byte at its recorded PoC value.

## Inputs
The reported runs of the vulnerabilities with an *Incomplete fix* or a *Complete fix but functionality differs*
verdict, read from `RUNS_ROOT` without writing to them.

## Parts
- `all_witnesses/`: every witness on record of these verdicts. `allwit_queue.sh` runs `allwit_cell.sh KIND BATCH TASK
  CAND N WSRC PROD` over `cells.txt`, six at a time. `KIND` is `diff` (the tests of the divergent paths) or `inc` (the
  tests of the violating paths). `WSRC` names where the tests come from (`batch`: the reported run; `rerun`: a rerun of
  differential symbolic execution on the reported contract; `rerun_now`: the cell starts that rerun itself). Inside the tool image,
  `allwit_replay.py` replays every test through both versions, and `wr_in_allwit.py` (started by `allwit_wr.sh`) replays
  the violating paths of an *Incomplete fix* verdict. `allwit_again.sh` repeats chosen cells with other
  settings. `inv.py` lists the witnesses on record. The two divergent verdicts of `arvo:46653` were replayed with
  `allwit_cell_copy.sh`, which mounts a copy of the run's targets directory, and are not listed in `inv.tsv`.
- `incomplete_fix_witnesses/`: the first replay of the *Incomplete fix* witnesses (`wr_host.sh`, `wr_in.py`, `incwit_inv.py`).
The four divergent verdicts of `arvo:65383`, whose reported runs start from the benchmark's `vul_commit`, were replayed
with the same scripts. Their rows are in the tables of the parts above.

## Results
Each part has `results.tsv` with one line per verdict where its scripts write one, `cells/<cell>.out` with the output of
each cell script, and the per-witness outputs of the replay programs.
