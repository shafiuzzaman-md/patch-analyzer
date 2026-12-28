# arvo:33251, developer patch

Native replay of chosen domain inputs of `arvo:33251` through both versions under the reported contract
(`c33251_cell.sh [CAND]`, which runs `c33251_replay.py TASK CAND N` in the tool image), and the whole program
built by the program-fuzzing baseline run on the PoC with chosen content lengths (`gate/replay.sh`).

## Results
- `cells/<cell>.out`: the output of the replay per candidate.
- `gate/res_<version>/`: the output of each program run.
