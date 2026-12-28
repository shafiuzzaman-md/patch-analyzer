# Quantitative partial equivalence analysis

The implementation is PatchImpactAnalysis (https://github.com/laboni68/PatchImpactAnalysis), run unmodified with angr 9.2.23 and z3 4.10.2: `EqChecker.py` and then `EnsembleRangeSearch.py`. Its commit was not recorded. The sha256 of the two files run is `cec26eda424a30a5ea84bcc89c30f80546812d3c69e9670294baa85661366018` for `EqChecker.py` and `b68896bf5968fdb2c6497e0faef87710441763964d503494cd05e0ffe788ae3a` for `EnsembleRangeSearch.py`. `PEA_HOME` is its directory, with its Python environment in `$PEA_HOME/../venv`.

It runs in two ways.

- **As published.** Each version's module is built alone as a shared object (`pub_build.py`), and `EqChecker.py` runs on the function by name with `--r int`, at loop bound 3 and with ten minutes per pair (`pub_all.sh`, `pub_run.sh`). The units are those of the static analysis baseline (`STATIC_ROOT`).
- **Harness variant.** A wrapper built from the harness that PatchAnalyzer synthesizes presents the function's inputs as one unsigned integer (`qpe_main2.c`, built by `qbuild2.py`). It applies to vulnerabilities whose domain has at most four bytes (`qcells2.py`), and runs at loop bounds 3 and 50 with 20 minutes per pair (`qall2.sh`, `qrun2.sh`).

## Layout

`PE_ROOT` and `PE_PUB_ROOT` are the run directories of the two ways. `RUNS_LIST` lists the PatchAnalyzer runs (tab-separated, the run directory in the eighth column), `RUNS_ROOT` is where they lie, `DATA_ROOT` holds the task directories, and `TOOL_SRC` is PatchAnalyzer's source. `dk2.sh` runs a command in PatchAnalyzer's image (`TOOL_IMAGE`).

## Commands

```
python3 qcells2.py
bash qall2.sh [P]
python3 qcollect2.py
bash pub_all.sh
python3 pub_collect.py results/as_published/partial_equivalence_published.csv
```

## Results

| File | Content |
| :--- | :--- |
| `harness_variant/partial_equivalence_h.csv` | one row per pair and loop bound: the integer width, the exit status, the verdict (`equivalent`, `non-equivalent`, `partially-equivalent`, `timeout` or an error) and the share of equivalent inputs |
| `harness_variant/runs.tar.gz` | each run's `status`, `args`, exit codes, `eqchecker.log`, `range.log` and result files, from which `qcollect2.py` writes the table |
| `as_published/partial_equivalence_published.csv` | the same per pair at loop bound 3, with the last line of the log for a run without a verdict |
| `as_published/runs_lb3.tar.gz` | each run's status, logs and result files, from which `pub_collect.py` writes the table |
