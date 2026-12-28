#!/bin/bash
# rep_cross.sh BATCH TASK CAND N INPUTS_FILE: rep_cross.py in the image on one candidate of
# one batch. The batch is mounted read-only; writes only under $A/tmp/rep/cross.
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY
A=$RUNS_ROOT; O=$A/tmp/rep/cross
b=$1; t=$2; c=$3; n=$4; inp=$5
tool=$A/$b/$t/tool_$c
Wd=$(ls -dt $tool/src/work/work_${t}_${c}_N${n}_zs 2>/dev/null | head -1); [ -n "$Wd" ] || Wd=$(ls -dt $tool/src/work/work_${t}_${c}_N${n}* | head -1)
out=$O/${b}_${t}_${c}; mkdir -p $out; cp $A/tmp/rep/rep_cross.py $O/rep_cross.py; cp $inp $out/inputs.txt
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
[ -f $A/$b/$t/targets_$c/knobs.env ] && { set -a; . $A/$b/$t/targets_$c/knobs.env; set +a; }
env | grep "^VP_" | grep -v "VP_DOCKER_OPTS\|VP_TARGETS\|VP_CLAUDE" > $out/env.list
docker run --rm --name vp_rep_x_${b}_${t}_${c:0:6} --cpuset-cpus=${VP_CPUS} --memory 16g --memory-swap 16g --user "$(id -u):$(id -g)" \
  -e HOME=/tmp/home --env-file $out/env.list -e VP_TARGETS=/opt/vp/targets_ext -e VP_TARGET=$t \
  -v $tool/src:/opt/vp:ro -v $A/$b/$t/targets_$c:/opt/vp/targets_ext:ro -v $O:/wr \
  --entrypoint python3 patch-analyzer:symbolic-tools-opus55 /wr/rep_cross.py /opt/vp/work/$(basename $Wd) /wr/${b}_${t}_${c} $n /wr/${b}_${t}_${c}/inputs.txt > $out/run.out 2> $out/run.err
echo "$b $t $c rc=$? $(grep -c XJSON $out/run.out) $(tail -1 $out/run.err | cut -c1-160)"
