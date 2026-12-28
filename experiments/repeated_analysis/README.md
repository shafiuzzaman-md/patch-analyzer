# Repeated analysis

Two further end-to-end attempts of the whole analysis for 10 vulnerabilities drawn at random from the vulnerabilities
with an admitted contract, with the settings of the reported runs. All attempts ran on one state of the tool (their
contracts carry the tool fingerprint `f1510cf5871ac268`), which is not the state of the reported runs. `sample.json` holds the seed,
the population, the draw and the sample.

## Commands
Each attempt is one run of the tool on a vulnerability of the sample. After the attempts:
- `rep_extract.py RUN:TASK ...` reads the measures of each attempt (admission, domain, harness hash, verdict, coverage,
  counts, cost and time) from its records and prints one JSON line per attempt.
- `rep_wr.sh` (with `wr/wr_in_allwit.py`) replays the violating witnesses of an *Incomplete fix* verdict natively, as
  in `../native_replay/`.
- `rep_wit.sh` (with `wit/rep_wit.py`) prints the class and domain bytes of every path of a run.
- `rep_cross.sh` (with `cross/rep_cross.py`) runs chosen inputs through the replay binary of one attempt.
- `rep_wr_sum.py` summarizes the outputs of `rep_wr.sh`.
- `wp/bin/` holds the whole-program check of `../whole_program_check/`, run on the witnesses of the attempts.

## Results
- `attempts/<task>/attempt1/` and `attempt2/`: `progress.txt`, `logs/derive.log`, and the run records of the patched
  versions, one directory per candidate, staged as in `../../artifacts/`.
- `checks/`: the outputs of the replay (`wr/`), path (`wit/`), cross-replay (`cross/`) and whole-program (`wp/`)
  scripts, and `in256.txt`, the inputs given to the cross replay.

The reported run of each vulnerability is in `../../artifacts/`.
