# SPatch

SPatch (https://github.com/cuhk-seclab/SPatch, commit d6a5fabb) implements SPIDER's safe-patch criteria. It labels a patch `safe`, `partially_safe` or `not_safe` from the patch's syntactic and dataflow structure. `verdict.py` writes `not_analyzed` where SPatch cannot analyze the change, and `error` where the patch could not be committed or the run aborted.

The release has no driver for a single patch and no DSE engine. The scripts here commit the vulnerable tree and each patch to a git repository inside the task's image, run SPatch's `split()` on the base and each patch commit as `fetchCommit.process()` does (`driver.py`, with the small edits listed in `patch_split.py`), and extract the path conditions with Juxta's clang (https://github.com/sslab-gatech/juxta, commit 481cd6f, clang 3.6.0, built by `build_juxta.sh`). `verdict.py` turns SPatch's records into one label per patch, comparing path conditions with SPatch's own `z3helper.py`.

Tools: Joern v1.1.1298 with Temurin JDK 11; Python 3.10 with GitPython 3.1.62, ujson, networkx 3.4.2 and z3-solver 5.1.0. `py3shim/condition_container.py` is SPatch's file without its Python 2 test block.

## Layout

The scripts expect to sit in `$BASELINES_ROOT/spatch`, with SPatch in `SPatch/`, the tools in `tools/` and the compiler wrappers in `bin/`. The patches are read from the fuzzing baseline's builds (`$BASELINES_ROOT/fuzz/work`).

## Commands

```
bash task.sh arvo42327
python3 verdict.py > results/spatch.csv
```

`task.sh` runs `prep_in.sh`, `run_in.sh` and `dse_in.sh` in a container of the task's image. `BASELINE_CPUS` sets its CPU set. For `arvo38872`, `arvo44089` and `arvo65383` the image is the fuzzing baseline's image at the benchmark's `vul_commit` (`../fuzzing/README.md`), and the patches are read from the fuzzing builds at that commit.

## Results

| File | Content |
| :--- | :--- |
| `spatch.csv` | one row per patch: the label, its reason, and the run time |
| `runs/<task>/verdict_<patch>.json` | per changed function: SPatch's decision, the compile check, the path-condition comparison, and the label |
| `runs/<task>/apply_status.txt` | how each patch was committed onto the vulnerable tree |
