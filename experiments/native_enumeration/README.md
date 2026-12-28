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
- `effects_arvo3408/`: the four patches of `arvo:3408`, with the outputs compared as well. `e3408_queue.sh` runs
  `e3408_cell.sh BATCH TASK CAND N` per patch, which rebuilds the product of the reported run without the agent and runs
  `e3408_enum.py` over all 65,536 inputs. Results: `cells/<cell>.out`.
