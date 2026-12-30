# Native enumeration

Every input of a domain of one or two bytes runs through the natively compiled vulnerable and patched versions, and the
inputs on which each version violates the assertion are counted.

## Parts
- `violation_counts/`: the patches of the vulnerabilities whose contract is one or two bytes wide. `en_all.sh` runs
  `en_host.sh TASK CAND BATCH N` over the cells, which starts `en_in.py` in the tool image. `en_in.py` builds the
  vulnerable version under the shared harness, takes the patched version from the replay binary of the reported run,
  and runs every input of the domain through both. `inventory.sh` lists the cells. Results: one directory per cell
  (`<task>__<candidate>`) with `run.out` (a JSON object with the counts per version), `run.err`, and the inputs and
  outcomes per version. The cells of `arvo:65383` come from its run at the benchmark's `vul_commit` (with
  the native replay memory bound `VP_REPLAY_MEM_MB` raised to 28,672 MiB).
- `violation_counts_direct/`: all five versions of `arvo:42736`, and the patched version of the 28 patches whose reported
  run kept no native binary of the patch, each with the unchanged copy of its vulnerability (`cells.txt`, 44 cells).
  The work folders of these runs no longer existed, so `rebuild_cell.sh TASK CAND BATCH N` rebuilds one from its run
  record, on the admitted contract and without the agent. `direct_cell.sh` then runs `en_direct.py` in the tool image,
  which builds both native binaries with the tool's own build step under the shared harness and runs every input of
  the domain through them. `direct_all.sh` runs both over `cells.txt`. Results: one directory per cell as in
  `violation_counts/`, and `rebuild_check.txt`, which compares each rebuilt run with the reported one. The product
  program and the harness are identical in all 44 cells; the file of the patch-specific contract differs in 10.
- `effects_arvo3408/`: the four patches of `arvo:3408`, with the outputs compared as well. `e3408_queue.sh` runs
  `e3408_cell.sh BATCH TASK CAND N` per patch, which rebuilds the product of the reported run without the agent and runs
  `e3408_enum.py` over all 65,536 inputs. Results: `cells/<cell>.out`.
