#!/bin/bash
# gdb_out.sh TID CAND FUZZER INSUB BP [IMG]: gdb_in.sh on a build; IMG=tool uses the tool image (gdb 12), default the task image.
unset DOCKER_API_VERSION
W=$RUNS_ROOT/tmp/wp_inputs; FW=$BASELINES_ROOT/fuzz/work
TID=$1; C=$2; FZ=$3; IN=$4; BP=$5; IMG=${6:-task}
case "$C" in /*) O=${C%%:*}; TAG=${C##*:};; *) O=$FW/arvo$TID/$C/build/out; TAG=$C;; esac
if [ "$IMG" = tool ]; then I="--entrypoint bash patch-analyzer:symbolic-tools"; else I="n132/arvo:${TID}-vul bash"; fi
exec docker run --rm --name vp_wpg_${TID}_${TAG}_$$ --cpuset-cpus ${VP_CPUS} --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -e TID=$TID -e HOSTUID=$(id -u):$(id -g) \
  -v $W:/wp_inputs -v $O:/out:ro $I /wp_inputs/bin/gdb_in.sh $FZ $IN $TAG $BP
