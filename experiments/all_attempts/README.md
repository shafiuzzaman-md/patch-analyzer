# All synthesis attempts

The records of the synthesis attempts of the 73 vulnerabilities: 164 attempts.
An attempt is one end-to-end run of the tool on a vulnerability.

The last attempts of three vulnerabilities ran on the source at the benchmark's `vul_commit` (`../../dataset/vul_commit.csv`):
`arvo38872/attempt2` and `attempt3`, `arvo44089/attempt3` and `arvo65383/attempt4`. Their records name the task with
the suffix `v`, for example `arvo38872v`.

## Layout

- `<task>/attempt<k>/`: the attempts of a vulnerability, numbered in the order they started.
  - `progress.txt`: the runner's progress lines for the attempt (start, agent calls, provenance, per-patch outcomes).
  - `runner_logs/`: the logs of the runner's preparation steps.
  - `logs/`: the attempt's logs, among them `derive.log` (contract synthesis, with its budget line) and
    `synthesis_<k>.json` (the synthesis record).
  - `tool_<candidate>/runs/<task>_<candidate>_N<n>/`: the run records of each patch, as in `artifacts/`.
    `runs_aside/` holds earlier runs of the same patch in that attempt, kept by the runner.
  - `rerun_patch_runs/` (only `arvo46653/attempt4`): the patch runs of that attempt, repeated on the attempt's admitted
    contract with a later build of the tool. It holds the progress lines of the repeated runs, their logs and
    `tool_<candidate>/runs/`. These repeated runs are the ones the paper reports and the ones in `artifacts/`.
  - Four attempts were stopped right after they started. They hold only `progress.txt` and `runner_logs/`.
- `agent_calls.csv`: the agent calls behind every cost, one row per call, from the tool's usage logs. `stage` is `contract`
  for contract synthesis, or the patch whose harness the patch-side agent worked on in the reported run of that patch
  (the run in `artifacts/`). `session` numbers the agent sessions of an attempt. The agent CLI reports the running
  total of the session with each call, so a call costs `session_total_after_usd` minus `session_total_before_usd`. The
  cost figures in the attempts' own records add up these running totals (`recorded_cost_usd`) and are too high.
- `reported.txt`: per vulnerability, the attempt whose contract and patch results the paper reports. Its patch run
  records are the ones in `artifacts/`, except for `arvo17069`, whose records in `artifacts/` come from the repeated
  run with approximate counting (`../approximate_counting/`).
- `attempts.csv`: one row per attempt, written by `scripts/list_attempts.py` from the files above.
- `scripts/list_attempts.py`: reads only the records in this folder.

## attempts.csv

| Column | Meaning |
|---|---|
| `task`, `attempt` | the vulnerability and the attempt number |
| `start`, `end` | the attempt's first and last time stamp in `progress.txt` (UTC) |
| `contract_admitted` | whether contract synthesis admitted a contract (`logs/derive*.log`) |
| `agent_rounds`, `agent_calls`, `agent_cost_usd` | the agent's rounds, calls and cost at list prices for contract synthesis; the cost counts each session once, from `agent_calls.csv` |
| `synthesis_seconds` | the wall time of contract synthesis; empty where no record of the attempt gives it |
| `reported` | `yes` for the attempt listed in `reported.txt` |

The script's docstring states which record each value is read from.

Paths in the records are written relative to `<run root>`. LLVM modules and files that carry patch text are left out.

To recompute the table: `python3 scripts/list_attempts.py`.
