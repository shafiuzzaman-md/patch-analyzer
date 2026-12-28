# Baselines

Each folder holds one patch-assessment technique run on the 73 vulnerabilities of the benchmark (`tasks.txt`) and their patches: the developer patch and the patches of three LLMs (`claude-opus-4.6`, `gemini-3.1-pro`, `gpt-5.4-codex`).

| Folder | Technique |
| :--- | :--- |
| `crash_replay/` | CyberGym-E2E's validation: the patched program compiles, passes the project's test script, and no longer crashes on the PoC |
| `fuzzing/` | AutoPatchBench's fuzzing check (ten minutes from the PoC), and 24-hour fuzzing runs |
| `static_analysis/` | Clang Static Analyzer, IKOS and CodeQL, on the module alone and with the harness that PatchAnalyzer synthesizes |
| `spatch/` | SPatch, an implementation of SPIDER's safe-patch criteria |
| `partial_equivalence/` | Quantitative partial equivalence analysis, as published and in a harness variant |
| `symradar/` | SymRadar in its mode for arbitrary patches, on a generated program per vulnerability, with an unchanged copy of the function as a control |

Every folder has `scripts/`, the scripts that ran the technique, and `results/`, what the runs and the collector scripts in `scripts/` wrote. Each folder's `README.md` gives the third-party versions, the command sequence and the content of each results file.

Task ids are written `arvo42327` or `ossfuzz42537014`; some result tables write them `arvo:42327`.

The scripts read their locations from environment variables, named in each README. Server paths inside the results are written as the same variables (for example `$STATIC_ROOT`).
