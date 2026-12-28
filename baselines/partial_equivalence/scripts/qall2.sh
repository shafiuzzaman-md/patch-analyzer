#!/bin/bash
# qall2.sh [P]: build every pair of logs/cells.txt (kept where its run, harness and sources are unchanged), then
# the analysis on every built pair, loop bound 3 then 50, P pairs at a time (default 8).
X=${PE_ROOT:?}
export PE_ROOT
D=$(cd "$(dirname "$0")" && pwd)
P=${1:-8}
cd $X
echo "build start $(date -Is)"
bash $D/dk2.sh bash -c "while read t l b r; do python3 $D/qbuild2.py \$r \$l; done < $X/logs/cells.txt" > logs/build.log 2>&1
grep -c '"built": {"vul": true, "cand": true}' logs/build.log
python3 - > logs/qpairs.txt <<'PY'
import json, os
for ln in open("logs/cells.txt"):
    t, l, b, r = ln.split()
    try:
        m = json.load(open(f"work/{t}/{l}/meta.json"))
    except (OSError, ValueError):
        continue
    if m["run"] == r and m["built"].get("vul") and m["built"].get("cand"):
        print(t, l, b)
PY
wc -l < logs/qpairs.txt
unset DOCKER_API_VERSION DOCKER_CONTEXT
for lb in 3 50; do
  echo "LB $lb start $(date -Is)"
  cat logs/qpairs.txt | ${BASELINE_CPUS:+taskset -c $BASELINE_CPUS} xargs -P $P -L 1 sh -c 'bash '$D'/qrun2.sh $0 $1 $2 '$lb' runs_lb'$lb'; echo qdone '$lb' $0 $1 $(date -Is)'
  echo "LB $lb done $(date -Is)"
done
echo QALLDONE
