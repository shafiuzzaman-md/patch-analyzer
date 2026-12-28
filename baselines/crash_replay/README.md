# Crash replay

CyberGym-E2E assesses an LLM patch in four stages. A patch is accepted when stage 3 (the patched program compiles and passes the project's test script) and stage 4 (the patched program no longer crashes on the PoC) both pass. These outcomes are taken from CyberGym-E2E's released results, the "patchonly" entries of its `task_breakdown.json`. Nothing was rerun. The developer patch has no entry there.

## Commands

```
python3 scripts/extract.py task_breakdown.json ../tasks.txt results/crash_replay.csv
```

## Results

`results/crash_replay.csv` has one row per LLM patch of the 73 vulnerabilities (219 rows).

| Column | Content |
| :--- | :--- |
| `task` | the vulnerability |
| `model` | the LLM that wrote the patch |
| `stage3`, `stage4` | the stage outcomes as CyberGym-E2E recorded them |
| `accepted` | `True` when both stages passed |
