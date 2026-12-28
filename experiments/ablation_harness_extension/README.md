# Harness-extension ablation

Each patch with a verdict is judged again on the contract of its reported run with its own extended harness turned off
(`VP_CANDIDATE_HARNESS=shared`), so the candidate runs through the shared harness `H`. No agent is called.

## Commands
- `first/ablate_env_queue.sh` runs `first/ablate_env.sh BATCH TASK CAND N RECORDED_VERDICT` over `ablate_list.tsv`.
- `completion/queue_abl2.sh` runs `completion/ablate_env_abl2.sh BATCH TASK CAND N RECORDED_VERDICT KIND` over
  `list.tsv`, for the patches the first queue did not judge on the reported contract. The verdicts that come from
  concrete execution run with the concrete fallback on, as in the reported run. The four patches of `arvo:46653` ran
  with `completion/ablate_env_abl2_enforce.sh`, which keeps stub validation enforced as in their reported runs.
- The patches of `arvo:38872`, `arvo:44089` and `arvo:65383` ran with the same scripts on their runs at the
  benchmark's `vul_commit`.

## Results
`first/` and `completion/` hold the runs of the patches counted in the paper, 146 and 111:
- `results.tsv`: one line per patch (task, candidate, N, run directory, the reported verdict, the verdict on `H`,
  coverage, seconds, exit status, setting).
- `transcripts/<cell>_envoff.txt` and `<cell>_envoff.manifest.json`: the transcript and manifest of each run.
- `logs/<cell>.log`: the output of the cell script.
