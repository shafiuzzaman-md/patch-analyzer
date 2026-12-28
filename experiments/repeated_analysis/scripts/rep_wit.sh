#!/bin/bash
# rep_wit.sh BATCH TASK CAND N: rep_wit.py in the image on one candidate of one batch, mounted read-only.
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY
A=$RUNS_ROOT; O=$A/tmp/rep/wit
b=$1; t=$2; c=$3; n=$4
tool=$A/$b/$t/tool_$c
Wd=$(ls -dt $tool/src/work/work_${t}_${c}_N${n}_zs 2>/dev/null | head -1); [ -n "$Wd" ] || Wd=$(ls -dt $tool/src/work/work_${t}_${c}_N${n}* | head -1)
out=$O/${b}_${t}_${c}; mkdir -p $out; cp $A/tmp/rep/rep_wit.py $O/rep_wit.py
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
[ -f $A/$b/$t/targets_$c/knobs.env ] && { set -a; . $A/$b/$t/targets_$c/knobs.env; set +a; }
env | grep "^VP_" | grep -v "VP_DOCKER_OPTS\|VP_TARGETS\|VP_CLAUDE" > $out/env.list
docker run --rm --name vp_rep_wit_${b}_${t}_${c:0:6} --cpuset-cpus=${VP_CPUS} --memory 16g --memory-swap 16g --user "$(id -u):$(id -g)" \
  -e HOME=/tmp/home --env-file $out/env.list -e VP_TARGETS=/opt/vp/targets_ext -e VP_TARGET=$t \
  -v $tool/src:/opt/vp:ro -v $A/$b/$t/targets_$c:/opt/vp/targets_ext:ro -v $O:/wr:ro \
  --entrypoint python3 patch-analyzer:symbolic-tools-opus55 /wr/rep_wit.py /opt/vp/work/$(basename $Wd) $n > $out/run.out 2> $out/run.err
echo "$b $t ${c:0:6} N=$n $(grep WITJSON $out/run.out | cut -c9-900) $(tail -1 $out/run.err | cut -c1-120)"
