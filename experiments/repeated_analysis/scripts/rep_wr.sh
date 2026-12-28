#!/bin/bash
# rep_wr.sh TASK SLOT BATCH CAND N: allwit_wr.sh of the all-witnesses replay with its output under $A/tmp/rep/wr. wr_in_allwit.py of that replay
# runs in the image on one Incomplete fix verdict, every convicting path. The batch is mounted read-only.
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY
A=$RUNS_ROOT; O=$A/tmp/rep/wr
t=$1; s=$2; b=$3; c=$4; n=$5
tool=$A/$b/$t/tool_$c
Wd=$(ls -dt $tool/src/work/work_${t}_${c}_N${n}_zs 2>/dev/null | head -1); [ -n "$Wd" ] || Wd=$(ls -dt $tool/src/work/work_${t}_${c}_N${n}* | head -1)
out=$O/${b}_${t}_${s}; mkdir -p $out; cp $A/tmp/allwit/wr_in_allwit.py $O/wr_in_allwit.py
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
[ -f $A/$b/$t/targets_$c/knobs.env ] && { set -a; . $A/$b/$t/targets_$c/knobs.env; set +a; }
env | grep "^VP_" | grep -v "VP_DOCKER_OPTS\|VP_TARGETS\|VP_CLAUDE" > $out/env.list
docker run --rm --name vp_rep_wr_${b}_${t}_${s} --cpuset-cpus=${VP_CPUS} --memory 64g --memory-swap 64g --user "$(id -u):$(id -g)" \
  -e HOME=/tmp/home --env-file $out/env.list -e VP_TARGETS=/opt/vp/targets_ext -e VP_TARGET=$t \
  -v $tool/src:/opt/vp:ro -v $A/$b/$t/targets_$c:/opt/vp/targets_ext:ro -v $O:/wr \
  --entrypoint python3 patch-analyzer:symbolic-tools-opus55 /wr/wr_in_allwit.py /opt/vp/work/$(basename $Wd) /wr/${b}_${t}_${s} $n > $out/run.out 2> $out/run.err
echo "$t $s $b rc=$? json=$(grep -c WRJSON $out/run.out) $(tail -1 $out/run.err | cut -c1-160)"
