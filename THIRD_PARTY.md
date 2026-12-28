# Third-party material

This repository contains material from other projects. Such material keeps the license of its source, which applies to
that material only, whatever the license of the rest of this repository.

| Where | What | Source and license |
| :--- | :--- | :--- |
| `dataset/` | the benchmark tasks: the sanitizer report, the developer patch and the LLM patches of each vulnerability | CyberGym-E2E (https://github.com/sunblaze-ucb/cybergym-e2e), Apache License 2.0 (a copy is in `dataset/CyberGym-E2E-LICENSE.txt`). A developer patch is a change to its open-source project and falls under that project's license. |
| `artifacts/`, `experiments/` | run records that quote source code of the analyzed programs, mainly in `closure.h`, which holds the definitions the analyzed function needs | the open-source project of each vulnerability, under that project's license. `dataset/tasks.csv` names the project of each vulnerability. |
| `tool/targets/` | test targets reduced from open-source code | see `tool/THIRD_PARTY.md` |

The baseline tools (CodeQL, IKOS, the Clang Static Analyzer, SPatch, PatchImpactAnalysis and SymRadar) are not included.
The baseline folders hold only the scripts that ran them and their outputs.
