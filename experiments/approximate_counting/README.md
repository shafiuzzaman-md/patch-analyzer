# Approximate counting

The patches of `arvo:17069` rerun on the reported contract, without the agent, with the approximate-count fallback
enabled and the ApproxMC binary mounted at `approxmc_bin/` (`approx_cell.sh BATCH TASK CAND N`). A control counts every
classified path formula of a rerun with the exact counter and with ApproxMC (`approx_cal.sh CAND LIMIT`, which runs
`calibrate_approxmc.py` in the tool image).

## Results
- `results.tsv`: one line per rerun (run directory, task, candidate, N, tag, status, verdict, seconds).
- `cells/<cell>.out`: the output of `approx_cell.sh`.
- `cal/rows_<candidate>_<limit>.jsonl`: one row per path formula (the exact count, the estimate, the time of each) and
  `cal/log_<candidate>_<limit>.txt`.
