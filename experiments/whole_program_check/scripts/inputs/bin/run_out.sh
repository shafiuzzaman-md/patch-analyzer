#!/bin/bash
# run_out.sh TID CAND FUZZER INSUB: run the fuzzing check build of CAND (vul, dev, claude, gemini, gpt, or an absolute
# out dir with tag after a colon: /path:tag) on the inputs of $W/TID/INSUB. container vp_wp_*.
unset DOCKER_API_VERSION
W=$RUNS_ROOT/tmp/wp_inputs; FW=$BASELINES_ROOT/fuzz/work
TID=$1; C=$2; FZ=$3; IN=$4
case "$C" in /*) O=${C%%:*}; TAG=${C##*:};; *) O=$FW/arvo$TID/$C/build/out; TAG=$C;; esac
exec docker run --rm --name vp_wp_${TID}_${TAG}_$$ --cpuset-cpus ${VP_CPUS} -e TID=$TID -e HOSTUID=$(id -u):$(id -g) \
  -v $W:/wp_inputs -v $O:/out:ro n132/arvo:${TID}-vul bash /wp_inputs/bin/run_in.sh $FZ $IN $TAG
