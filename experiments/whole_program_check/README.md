# Whole-program check

The check rewrites the PoC bytes that determine the domain variables at entry to the function so that they hold a
witness's values, and runs the vulnerable and the patched programs on the modified input. It uses the builds of the
program-fuzzing baseline (`BASELINES_ROOT`) and the benchmark's task images.

## Parts
- `all_incomplete_fix_verdicts/`: every *Incomplete fix* verdict, one witness at a time. `bin/getpoc.sh TID` copies the
  PoC from the task image, `bin/gdb_out.sh` (with `bin/gdb_in.sh`) reads the domain variables at entry to the function
  on the PoC under gdb, and `bin/run_out.sh TID CAND FUZZER INSUB` (with `bin/run_in.sh`) runs a build on a directory
  of inputs. Results: one directory per vulnerability with `res/` (one output per build and input) and, where the
  values were read, `gdb/` (the values at entry). The inputs are not included.
- `existing_inputs/`: inputs that exist apart from the witness and make the patched program fail in the function.
  `33071/inh_claude/r15-crash-4426bd32...` is a crash input of the 24-hour fuzzing run of Claude's patch (sha256
  `f5bb92d2...`). `56156/agent/realized.bin` is the reproducer of OSS-Fuzz issue 58405 (sha256 `8ae243f9...`).
- `crafted_inputs/`: inputs written by hand from the witness, and the searches that found no input. `42327/agent/realized.pdf`
  (sha256 `a2db48fa...`, the same bytes as `try2/m20000.pdf`) is a crafted PDF. `48959/` holds the inputs, gdb
  scripts and logs of the search that shows the violation not reachable.
- `stub_ablation_arvo46653/`: the check of the two *Incomplete fix* verdicts that `arvo:46653` gets without stub validation
  (developer and Claude patches). `run.sh BIN TAG` runs each input through a build under gdb and prints the length of
  the path argument at entry to the function (`res/<input>.<build>.txt`); `g1.sh` and `g2.sh` read the argument on the PoC
  (`gdb1.txt`, `gdb2.txt`). The length stays at most 4 on every input, so the violation is not reproduced.
- `fix_commit/`: the inputs of `44695/`, `53210/` and `56156/` run on the builds of the benchmark's `vul_commit`, with
  and without each patch (`w/` the inputs, `res/` one output per build and input).

In `existing_inputs/` and `crafted_inputs/`, `in0/` holds the unmodified PoC, `res/` and `gdb/` the outputs per build
and input as above, and `agent/` the inputs written for the check. Their scripts are in `scripts/inputs/bin/`, the same
`getpoc.sh`, `gdb_out.sh` and `run_out.sh` as above. The scripts of `fix_commit/` are in `scripts/fix_commit/bin/`
(`run_out.sh TID CAND FUZZER IMAGE` with `run_in.sh`).

`results/verdicts.csv` gives one row per *Incomplete fix* verdict: the class the check assigns (`class`), the result
at `vul_commit` (`fix_commit`: `fails`, `no_failure`, `not_run`, or `na` for a verdict with no failing input), the
failing location, and the directories of its records (`records`). `../../reproduce/validity.py` counts the classes from it.

`arvo:38872`, `arvo:44089` and `arvo:65383` have no records here. Their reported runs analyze the benchmark's
`vul_commit`, where none of their patches has an *Incomplete fix* verdict.
