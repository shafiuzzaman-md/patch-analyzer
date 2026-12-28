#!/bin/bash
# wr_host.sh TASK SLOT BATCH [full]: runs wr_in.py in the image on one cell; reads the cell, writes only under $WORK_ROOT/witness_replay_incwit
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY
A=$RUNS_ROOT; O=$WORK_ROOT/witness_replay_incwit
t=$1; s=$2; b=$3; mode=${4:-}
case $s in developer) pat="patched";; *) pat="${s}*";; esac
tool=$(ls -d $A/$b/$t/tool_$pat | head -1); c=${tool##*/tool_}
W=$(ls -dt $tool/src/work/work_${t}_${c}_N*_zs | head -1); n=$(echo $W | grep -oE "_N[0-9]+_zs" | tr -d "_Nzs")
out=$O/${t}_${s}; mkdir -p $out
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
[ -f $A/$b/$t/targets_$c/knobs.env ] && { set -a; . $A/$b/$t/targets_$c/knobs.env; set +a; }
env | grep "^VP_" | grep -v "VP_DOCKER_OPTS\|VP_TARGETS\|VP_CLAUDE" > $out/env.list
docker run --rm --name vp_${b}_${t}_${s}_wr --cpuset-cpus=${VP_CPUS} --memory 64g --memory-swap 64g --user "$(id -u):$(id -g)" \
  -e HOME=/tmp/home --env-file $out/env.list -e VP_TARGETS=/opt/vp/targets_ext -e VP_TARGET=$t \
  -v $tool/src:/opt/vp:ro -v $A/$b/$t/targets_$c:/opt/vp/targets_ext:ro -v $O:/wr \
  --entrypoint python3 patch-analyzer:symbolic-tools-opus55 /wr/wr_in.py /opt/vp/work/$(basename $W) /wr/${t}_${s} $n $mode > $out/run.out 2> $out/run.err
echo "$t $s rc=$? $(grep -c WRJSON $out/run.out) $(tail -1 $out/run.err | cut -c1-160)"
