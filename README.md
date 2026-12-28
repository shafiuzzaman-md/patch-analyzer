# PatchAnalyzer

PatchAnalyzer assesses candidate patches for a reported spatial memory error in a C program. It determines whether a patch eliminates the reported error across an analysis domain and whether it preserves program behavior on safe input.

This repository contains the tool, the benchmark, and the evaluation artifacts reported in the paper
*PatchAnalyzer: Symbolic Min-Max Analysis for Assessing Security Patches* by Md Shafiuzzaman, Achintya Desai, and
Tevfik Bultan (University of California, Santa Barbara).

| Folder | Content |
| :--- | :--- |
| `tool/` | PatchAnalyzer source code, Docker image definition, and tests |
| `dataset/` | 73 CyberGym-E2E vulnerabilities, each with its sanitizer report, developer patch, and three LLM patches |
| `artifacts/` | Run records for the main evaluation, one directory per vulnerability |
| `baselines/` | Scripts and raw outputs for the compared techniques |
| `experiments/` | Scripts and raw outputs for additional experiments (e.g., repeatability and whole-program checks) |
| `reproduce/` | Scripts that recompute the paper's tables and numbers from the files above |

## Quick Start

**Recompute the paper's numbers** (requires Python 3.10+, no external packages, ~2 minutes):

```bash
cd reproduce
python3 check.py
```

## Run PatchAnalyzer on a Vulnerability

See `tool/README.md` for Docker setup and usage instructions.

## Notes on the Artifacts

- A vulnerability is named by its benchmark id, such as `arvo42327` or `ossfuzz42537014`. Five keep a one-letter
  suffix in `artifacts/` (`arvo11945m`, `arvo31332w`, `arvo37211m`, `arvo44695m`, `arvo65996m`), the name their
  target had when the runs were made.
- A run directory is named `<task>_<patch>_N<n>`. `<patch>` is `patched` for the developer patch, `noop` for
  the patch that changes nothing, or the name of an LLM patch, which starts with its model (such as
  `claude_opus_4_6__stage4_passed`). `n` is the number of symbolic bytes.
- Six vulnerabilities have no admitted contract, so their directories in `artifacts/` hold only the records of
  contract synthesis.
- To keep the archive compact, LLVM bitcode modules are omitted.
- The records name the verdicts *Incomplete fix*, *Complete fix but functionality differs* and *Complete fix and
  functionally equivalent*, and say `native` for what the paper calls concrete replay and concrete enumeration.

Third-party material in this repository keeps the license of its source (`THIRD_PARTY.md`).
