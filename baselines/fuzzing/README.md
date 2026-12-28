# Program fuzzing

AutoPatchBench's fuzzing check. Each patched program is built with its OSS-Fuzz fuzz target and AddressSanitizer, in the task's ARVO image (`n132/arvo:<id>-vul`). It is fuzzed for ten minutes from the PoC with the target's engine (libFuzzer, AFL++ or honggfuzz). A patch fails on any crash, timeout or out-of-memory error. The first failing input is then replayed on the patched and on the vulnerable build. Patches that pass were also fuzzed for 24 hours, and the crashes of these runs were triaged by replaying them on the patched, the vulnerable and the developer build.

The four OSS-Fuzz tasks have no ARVO image. `scripts/image_override.json` names the local images used for them (`fz.py` reads it from `$BASELINES_ROOT/fuzz/`).

`arvo38872`, `arvo44089` and `arvo65383` are built and fuzzed at the benchmark's `vul_commit`, in the image `<task>-vul-commit` that `dataset/<task>/vul_commit/Dockerfile` builds from `n132/arvo:<id>-vul` (see `dataset/README.md`). `scripts/image_override.json` names these images too. Their builds, trial records and rows of `apb_check_added_tasks.json` come from that run.

## Layout

The scripts expect to sit in `$BASELINES_ROOT/fuzz/bin`. They write under `$BASELINES_ROOT/fuzz`: `work/<task>/<patch>/build/` for each build and `work/<task>/<patch>/fuzz/<trial>/` for each run. Patch names are `dev`, `claude`, `gemini`, `gpt` and `vul`. `TARGETS_ROOT`, `TARGETS_EXT_ROOT` and `MODEL_PATCHES_ROOT` locate the task directories and the LLM patches that `fz.py` applies.

## Commands

```
python3 sched.py JOBFILE FIRST_CPU LAST_CPU
python3 retriage.py [CPU]
python3 apb_check.py
APB_TASKS="arvo17069 ..." APB_NAME=added_tasks python3 apb_check_tasks.py
TRIAGE_OUT=... python3 triage.py builds TASK ...
TRIAGE_OUT=... python3 triage.py stageA
TRIAGE_OUT=... python3 triage.py stageA2
TRIAGE_OUT=... python3 triage.py stageB
TRIAGE_OUT=... python3 triage.py stageBdev
TRIAGE_OUT=... python3 triage.py xbuild TASK_PATCH ...
TRIAGE_OUT=... python3 triage.py apb16
TRIAGE_OUT=... python3 triage.py apb16dev
```

A job file holds lines `build TASK PATCH NCPU` and `fuzz TASK PATCH TRIAL SECONDS`. The ten-minute trials are `fuzz TASK PATCH m10 600`, and the 24-hour runs `fuzz TASK PATCH h24 86400`. `retriage.py` replays the crash artifacts of any run that carry no sanitizer report and rewrites the run's `result.json`. `apb_check.py` takes each patch's first ten-minute trial from the PoC alone. `apb_check_tasks.py` does the same for the tasks named in `APB_TASKS`, and was run for the tasks added to the benchmark later. `triage_added_tasks.py` is the triage of the 24-hour runs of these added tasks; `TRIAGE_JOBS` names their job files. `triage.py apb16` runs the ten-minute check for the four OSS-Fuzz tasks. CPU sets come from `FZ_CPU`, `FZ_BUILD_CPU0`, `TRIAGE_CPUS` and `TRIAGE_BUILD_GROUPS`.

## Results

| File | Content |
| :--- | :--- |
| `trials/<task>/<patch>/<trial>/result.json.gz` | one run as `fz.py` recorded it: duration, restarts, every crash, timeout and out-of-memory artifact with its sanitizer report and replay, and whether a crash lies in the function under test or at the reported line. `m10` (or `m10_1`) is the ten-minute trial the check uses, `h24` the 24-hour run |
| `trials/<task>/meta.json` | the function under test and the reported line that the triage compares against |
| `builds/<task>/<patch>/status.json` | the build of each version: how the patch applied, the compiler's exit status, and the PoC replay on the build |
| `apb_check.json` | the check's outcome for each failing patch of the first 59 tasks: the first failing artifact, and the replay of its input on the patched and the vulnerable build |
| `apb_check_added_tasks.json` | the same, one row per patch, for the tasks added later |
| `apb_check_arvo43434.json` | the same for arvo43434, whose builds finished after `apb_check_added_tasks.json` was written; it replaces that file's rows of this task |
| `apb_check_ossfuzz.json`, `apb_check_ossfuzz_dev.json` | the same for the four OSS-Fuzz tasks; the second adds the patched-build replay of the developer patches |
| `triage/`, `triage_added_tasks/` | the 24-hour triage: `stageA*.json` replays crash artifacts that carry no sanitizer report, `signatures.json` lists every crash of every run with its signature (written by `stageB`), `stageB.json` and `stageB_dev.json` replay the first input of each signature on the patched, the vulnerable and the developer build, `xbuild.json` replays these inputs again on all five builds |

Fuzzing corpora, crash inputs and builds are not included.
