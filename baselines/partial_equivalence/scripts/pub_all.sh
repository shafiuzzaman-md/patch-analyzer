#!/bin/bash
B=${PE_PUB_ROOT:?}
S=${STATIC_ROOT:?}
export PE_PUB_ROOT STATIC_ROOT
D=$(cd "$(dirname "$0")" && pwd)
unset DOCKER_API_VERSION DOCKER_CONTEXT
mkdir -p $B/logs; cd $B
docker run --rm --name pe_pub_build --network none ${BASELINE_CPUS:+--cpuset-cpus $BASELINE_CPUS} --memory 32g -u "$(id -u):$(id -g)" -e HOME=/tmp \
  -e STATIC_ROOT=$S ${STATIC_PREV_ROOT:+-v $STATIC_PREV_ROOT:$STATIC_PREV_ROOT:ro} \
  -v $D:$D:ro -v $S:$S ${STATIC_IMAGE:-static-baselines} python3 $D/pub_build.py > logs/build.out 2>&1
python3 - > logs/pairs.txt <<PY
import json, os
U = "$S/units"
for t in sorted(os.listdir(U)):
    for v in sorted(os.listdir(U + "/" + t)):
        if v == "vul": continue
        try: m = json.load(open(f"{U}/{t}/{v}/meta.json"))
        except Exception: continue
        print(t, v, m["function"])
PY
echo "LB 3 start $(date -Is)"
cat logs/pairs.txt | ${BASELINE_CPUS:+taskset -c $BASELINE_CPUS} xargs -P 10 -L 1 sh -c 'bash '$D'/pub_run.sh $0 $1 $2 3; echo pdone $0 $1'
echo PUBALLDONE $(date -Is)
