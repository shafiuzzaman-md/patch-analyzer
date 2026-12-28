# Concrete-execution verdicts, repeated with the retry

Thirteen of the 15 verdicts from concrete execution come from reported runs whose symbolic exploration was limited to
120 seconds (the four patches of `arvo:33251`, `arvo:34652` and `arvo:54811`, and the Claude patch of `arvo:48959`).
Each was run again on its admitted contract, without the agent, with the retry at 3,600 seconds and 16 GB before
concrete execution. All 13 give the reported verdict.

- `results.csv`: one row per run with the verdict, the number of inputs executed concretely, the limits of the first
  exploration and of the retry, what stopped the retry, and the run time.
- `results/<run>/record.json`: the verdict, limits and times from the run's manifest.
- `results/<run>/differential_analysis/report.txt`, `patch_impact_analysis/report.txt`: the reports of the run.
