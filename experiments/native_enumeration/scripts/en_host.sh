#!/bin/bash
# en_host.sh TASK CAND BATCH N: en_in.py in the image on one cell; reads the cell, writes only under its scratch directory
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY
A=$RUNS_ROOT; O=$WORK_ROOT/enum
t=$1; c=$2; b=$3; n=$4
tool=$A/$b/$t/tool_$c; W=$tool/src/work/work_${t}_${c}_N${n}_zs
out=$O/${t}__${c}; mkdir -p $out $out/src_task
SD=""; for d in $A/$b/$t/tool_patched/src/work/synth_${t}_N${n} $A/$b/$t/tool_patched/src/work/synth_${t}; do ls $d/round*/val/replay >/dev/null 2>&1 && { SD=$d; break; }; done
HA=$(ls $A/$b/$t/tool_patched/src/work/harness_${t}_agent.c 2>/dev/null); R=""
if [ -n "$HA" ]; then hm=$(md5sum < $HA); for r in $(ls -d $SD/round* 2>/dev/null | sort -V -r); do [ -x $r/val/replay ] && [ -f $r/harness.c ] && [ "$(md5sum < $r/harness.c)" = "$hm" ] && { R=$r; break; }; done; fi
VSRC="admitted round"; [ -z "$R" ] && { R=$(ls -d $SD/round*/val 2>/dev/null | sort -V | tail -1 | xargs -r dirname); VSRC="last round (no harness match)"; }
NV="-v $R/val:/vulbin:ro -e EN_VULSRC=$(basename $SD)/$(basename $R):${VSRC// /_}"
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
[ -f $A/$b/$t/targets_$c/knobs.env ] && { set -a; . $A/$b/$t/targets_$c/knobs.env; set +a; }
env | grep "^VP_" | grep -v "VP_DOCKER_OPTS\|VP_TARGETS\|VP_CLAUDE" > $out/env.list
s=$(echo ${c} | cut -c1-6)
timeout 3000 docker run --rm --name vp_bl2_${t}_${s} --cpuset-cpus=${VP_CPUS} --memory 32g --memory-swap 32g --user "$(id -u):$(id -g)" \
  -e HOME=/tmp/home --env-file $out/env.list -e VP_TARGETS=/opt/vp/targets_ext -e VP_TARGET=$t \
  -v $tool/src:/opt/vp:ro -v $A/$b/$t/targets_$c:/opt/vp/targets_ext:ro -v $O:/wr $NV \
  --entrypoint python3 patch-analyzer:symbolic-tools-opus55 /wr/en_in.py /opt/vp/work/$(basename $W) /wr/${t}__${c} $n $c > $out/run.out 2> $out/run.err
echo "$t $c rc=$? $(grep -c ENJSON $out/run.out) $(tail -1 $out/run.err | cut -c1-160)"
