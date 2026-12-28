#!/bin/bash
# run_out.sh TID CAND FUZZER IMAGE: the vul_commit build of CAND on the inputs of $W/TID/w.
unset DOCKER_API_VERSION DOCKER_CONTEXT
A=$RUNS_ROOT; W=$A/tmp/wp_fix_commit; FW=$A/tmp/bl1/fuzz/work
TID=$1; C=$2; FZ=$3; IMG=$4
exec docker run --rm --name vp_wp_fix_commit_${TID}_${C}_$$ --cpuset-cpus ${VP_CPUS} -e TID=$TID -e HOSTUID=$(id -u):$(id -g) \
  -v $W:/wp_fix_commit -v $FW/arvo$TID/$C/build/out:/out:ro $IMG bash /wp_fix_commit/bin/run_in.sh $FZ $C
