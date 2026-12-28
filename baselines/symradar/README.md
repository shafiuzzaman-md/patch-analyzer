# SymRadar

SymRadar (Docker image `hsh814/symradar:2025-12-24`, digest `sha256:f4cc800c2631c2f32ad3e901a43dfd6d8890e78a10f3a68f4744634af26199e7`) runs the vulnerable and the patched function from the state that the PoC execution reaches at the function entry. It is run unmodified in its PoC mode (`--tool=poc`), the mode for arbitrary patches.

This mode expects one program that contains the original function and every patched version of it, with a dispatcher that selects one. `gen_meta3.py` generates this program from the vulnerable tree and the patches. It applies a patch with `git apply`, and places a patch that git rejects with PatchAnalyzer's placement code. It leaves out a patch that changes code outside the target function, that changes its signature, or that it cannot place. The generated programs mark every exit of the function as a normal exit, so SymRadar compares the outputs at every exit.

Each vulnerability has two runs. `joint` holds the original function and all covered patches. `noop` holds the original function and an unchanged copy of it, as a control. Where a first replay on the vulnerable program alone (`== vul` in the logs) does not reach the reported violation within the limit, the two runs are not started.

Settings:

- SymRadar's own limits are kept: 12 hours for each step (`filter`, `snapshot`, `run`), 256 paths of the original function, and 64 paths of a patched function per input (`--max-fork 256,256,64`). A `run` step that reaches a limit still gives a decision, from the paths explored within the limits.
- The engine's memory for program objects is 2 GB (`--allocate-determ-size=2048`).
- The intervals at which the engine writes its instruction statistics are raised. For the two replay steps, the interval between two updates of its search statistics is raised as well (`--uncovered-update-interval`).
- The reported decision is the `default` line of SymRadar's result table. This line removes a patch when, on one input, every path of the patched function is unsafe. A path is unsafe when it crashes, or when the original function returns on the same input and SymRadar records a difference in the return value or the writes of the two functions. The `remove-crash` line applies SymRadar's heuristic, which counts a crash of the patched function only at the location of the PoC crash. Each copy of the function in the generated program has its own locations, so this line is not reported as the decision. Every result table and log holds both lines and the two `strict` lines.

## Layout

`SYMRADAR_ROOT` is the work directory. `setup.sh` fills its `llvm12/`, `gllvm/` (v1.3.1) and `libcxx12/`. `batch/tasks.json` is `tasks.json` of this folder, and `batch/patches/<task>/` holds `dev.patch`, `claude.patch`, `gemini.patch` and `gpt.patch`. The fuzzers are built in the images that `tasks.json` names.

| Script | Purpose |
| :--- | :--- |
| `run_part.sh` | one run of one vulnerability: build, generated program, whole-program bitcode, SymRadar |
| `subject.sh` | SymRadar's three steps inside its container, with checks for the time limit, disk use and a kill by the memory cap |
| `a_build.sh`, `uk-cc-a`, `uk-cxx-a`, `clang12shim/` | build of the fuzzer through gllvm at `-O0` without sanitizers |
| `s_link.sh`, `ir8.py`, `strip_x86.py`, `embed.py` | extraction of the bitcode and its adaptation to the engine |
| `models.c`, `env8.c`, `driver3.c` | models of library and system calls that the engine lacks, and the driver that passes the PoC to the fuzz target |
| `gs_extra.sh` | bitcode of CUPS and zlib for the 9 Ghostscript vulnerabilities, run in their build container |

## Commands

```
bash setup.sh
bash run_part.sh arvo43434_joint 0-3
bash run_part.sh arvo43434_noop 4-7
```

The second argument is the CPU set. `MEM` and `SWAP` set the memory cap of SymRadar's container.

## Results

| File | Content |
| :--- | :--- |
| `vulnerabilities.csv` | one row per vulnerability: the outcome and its reason |
| `symradar.csv` | one row per patch and per unchanged copy of the vulnerabilities with outcome `result`: the decision, the number of paths of the patched copies that SymRadar compares (its `sym-input` field, summed over the copies of the run), and whether the `run` step ended or reached the 12-hour limit |
| `runs/<task>/patches/`, `runs/<task>/unchanged_copy/` | the two runs: the log with SymRadar's decision lines, SymRadar's result table and the engine's info file, and for `patches/` the map from copy to patch |

A vulnerability has outcome `result` when the replay of the PoC ends within the time limit on every version of the function in both runs, the original function fails at the reported violation, the unchanged copy also fails, and the engine does not crash in either run. The other outcomes are `time limit` (the replay), `engine limit` (the replay stops before the target function), `engine crash`, `memory limit` (the replay runs out of memory at the 32 GB cap of SymRadar's container), `not detected` and `no covered patch`.

`arvo38872`, `arvo44089` and `arvo65383` run at the benchmark's `vul_commit`, in the image `<task>-vul-commit` that `dataset/<task>/vul_commit/Dockerfile` builds from `n132/arvo:<id>-vul` (see `dataset/README.md`).

Each log names the number of copies in the analyzed program (`copies=`). It is the number of covered patches plus one for `joint`, and 2 for `noop`.
