# Static analysis

Three static analyzers run on each version of the function under test, the vulnerable version and every patch. An analyzer flags a version when it reports an out-of-bounds access at the reported statement.

- **Clang Static Analyzer** (clang 14), checkers `core`, `unix`, `alpha.security.ArrayBoundV2`, `alpha.security.ReturnPtrRange` and `alpha.unix.cstring.OutOfBounds`, with cross-translation-unit analysis.
- **IKOS 3.5**, built against LLVM 14, `ikos -a boa` with its defaults.
- **CodeQL 2.27.1** (`codeql/cpp-queries` 1.9.0), the `cpp-security-extended` suite plus the out-of-bounds queries listed in `scripts/sb_codeql.qls`.

Each analyzer runs in two settings. `module_alone` analyzes the module from the function under test. `with_harness` analyzes it from `main` with the harness that PatchAnalyzer synthesizes as the entry; `with_harness_deep_inlining` is the Clang Static Analyzer with a raised inlining budget. A version whose vulnerability has no admitted harness runs in `module_alone` only.

## Layout

`STATIC_ROOT` is the run's directory, with `units/<task>/<version>/` for each analysis unit. `CODEQL_ROOT/codeql` holds the CodeQL bundle. `REPORTED_RUNS` lists the PatchAnalyzer runs to lay out (a JSON list of `[task, slot, ...]` entries naming each run directory), `RUNS_ROOT` is where these runs lie, and `TOOL_SRC` is PatchAnalyzer's source. `STATIC_PREV_ROOT`, when set, names an earlier run whose results are reused for unchanged units. The analyzers run in an image with clang 14, `clang-tools-14` and IKOS (`STATIC_IMAGE`).

## Commands

```
python3 mkunits3.py
bash launch3.sh TAG [P]
python3 collect3.py results/static_analyzers.csv
```

`mkunits3.py` lays out the units with `mkunits2.py`. `launch3.sh` writes the job list with `mkjobs3.py` and runs `run_unit.py` on every job through `driver3.sh`. `collect3.py` classifies every result with `classify2.py`.

## Results

| File | Content |
| :--- | :--- |
| `static_analyzers.csv` | one row per version, analyzer and setting: the status, the run time, whether the analysis reached the function, the out-of-bounds findings in the function and their lines, and `class` (`reported` when a finding lies at the reported statement, `other_oob`, `none`, or `failed`) |
| `units.tar.gz` | every unit's `meta.json` (the function, the reported lines, the compile flags) and the raw result of each analyzer and setting (`out/<analyzer>_<setting>.json`, with every finding and its file and line), from which `collect3.py` writes `static_analyzers.csv` |

Unit sources, harnesses, builds and CodeQL databases are not included.
