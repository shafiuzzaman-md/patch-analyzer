# Experiments

Scripts and raw outputs of the experiments that the evaluation reports beyond the analysis runs in `../artifacts/` and
the baselines in `../baselines/`. Each folder has `results/` (what the runs wrote) and, where scripts ran the
experiment, `scripts/` (the scripts as they ran). Run records inside `results/` are staged as in `../artifacts/`: LLVM modules are left out, the tool commit is
removed from `manifest.json`, and files over 5 MB are gzipped, except `manifest.json`.

| Folder | Paper section |
|---|---|
| `native_replay/` | RQ1, Validity of the Findings, Concrete replay |
| `native_enumeration/` | RQ1, Validity of the Findings, Concrete enumeration; Qualitative Study, `arvo:42327` and `arvo:53210` |
| `whole_program_check/` | RQ1, Validity of the Findings, Whole-program check |
| `approximate_counting/` | RQ1, Approximate counts |
| `concrete_execution_rerun/` | RQ1, Outcomes (the concrete-execution verdicts repeated with the retry) |
| `ablation_agent_rounds/` | RQ3, Agent rounds and Table of agent edits |
| `ablation_harness_extension/` | RQ3, Patch-specific environment |
| `stub_validation/` | RQ3, Stub validation |
| `repeated_analysis/` | RQ4, Repeated analysis |
| `reported_attempts/` | RQ4, Contract synthesis and the cost of the patch-side agent |
| `case_arvo33251/` | Qualitative Study, `arvo:33251` |

The assertion, input-partitioning and model-counting ablations of RQ3 have no runs of their own. They recompute
verdicts and rankings from the paths and counts recorded in the run records of `../artifacts/`
(`differential_analysis/handoff.json`, `patch_impact_analysis/count.json`).

Scripts read their locations from environment variables: `RUNS_ROOT` (one directory per analysis run, each with the
tool copy and run records of one vulnerability), `WORK_ROOT` (scratch space), `DATA_ROOT`, `BASELINES_ROOT` (the builds
of the program-fuzzing baseline), and `VP_CPUS` (the CPU list given to `docker --cpuset-cpus` and `taskset`). A script
argument `BATCH` names the directory under `RUNS_ROOT` that holds the reported run of the vulnerability.

The records name the tool image by the tag it had when the runs were made, `patch-verifier:symbolic`.
