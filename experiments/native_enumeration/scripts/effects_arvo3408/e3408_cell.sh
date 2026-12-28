#!/bin/bash
# e3408_cell.sh BATCH TASK CAND N: rebuild the product of one reported verdict by a short
# judge run on the admitted contract (no agent), then run every input of the domain natively through both versions.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP
A=$RUNS_ROOT; W=$A/tmp/e3408
b=$1; t=$2; cand=$3; n=$4
D=$A/$b/$t; tool=$D/tool_$cand
S=$W/scratch/${b}_${t}_${cand}; out=$W/cells/${b}_${t}_${cand}.out; mkdir -p $W/cells $W/scratch
cname=vp_e3408_${t}_${cand:0:6}
[ -d "$tool/src" ] || { echo "e3408_NOT_RUN no tool copy" > $out; exit 0; }
[ -e "$S" ] && S=$S.$(date +%s)
mkdir -p "$S/src" "$S/runs"
echo "e3408_START $b $t $cand N=$n $(date -Is) S=$S" > $out
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
export VP_MAX_MEMORY=8000 VP_DOMAIN_AGENT=1 VP_DOMAIN_WIDEN=1 VP_G_ROUNDS=8 R10L_BATCH=$b VP_REUSE_ADMITTED=1 VP_NO_AGENT=1
CANDS=$(awk 'NF {print $1}' "$D/targets_$cand/jobs.txt" 2>/dev/null | paste -sd, -)
[ -n "$CANDS" ] || CANDS=$(ls -d $D/tool_* | sed 's/.*tool_//' | paste -sd, -)
vprun() {
  local name=$1 to=$2 extra=$3; shift 4
  ( cd "$S/src" || exit 1
    export VP_TARGETS="$D/targets_$cand" VP_TARGET="$t" VP_CANDIDATES="$CANDS" VP_IMAGE_TAG=patch-analyzer:symbolic-tools-opus55 VP_DEV=1 \
           VP_TOOL_COMMIT="e3408 native enumeration on $(cat $A/tool/TOOL_LABEL 2>/dev/null | head -c 60)" VP_TOOL_DIRTY=1
    . "$D/targets_$cand/knobs.env"
    export VP_DOCKER_OPTS="--cpuset-cpus=${VP_CPUS} --memory 32g --memory-swap 32g $extra --name $name"
    exec timeout $to taskset -c ${VP_CPUS} ./vp "$@" )
}
rsync -a --exclude "kleeout*" --exclude "agent/tools" --exclude 'work/agent_home' --exclude '__pycache__' $tool/src/ $S/src/ || { echo "e3408_NOT_RUN copy failed" >> $out; exit 0; }
rsync -a --exclude work --exclude runs --exclude __pycache__ $A/tool/src/ $S/src/
vprun ${cname}_b 1500 "-e VP_KEEP_SCRATCH=1" -- record_run.py --target "$t" --candidate "$cand" --n "$n" --rounds 1 --max-time 20 --max-memory 8000 --count-time 30 --candidates "$CANDS" > $S/build.log 2>&1
echo "e3408_BUILD exit $? $(grep -m1 -E "^(VERDICT|NO VERDICT): " $S/runs/${t}_${cand}_N$n/transcript.txt 2>/dev/null | cut -c1-140) reused=$(grep -c "contract already admitted, reusing" $S/runs/${t}_${cand}_N$n/transcript.txt 2>/dev/null)" >> $out
ls $S/src/work/work_${t}_${cand}_N${n}*/linked.bc > /dev/null 2>&1 || { echo "e3408_NOT_RUN no linked.bc ($(tail -1 $S/build.log 2>/dev/null | cut -c1-120))" >> $out; exit 0; }
cp $W/e3408_enum.py $S/src/e3408_enum.py
vprun ${cname}_n 20000 "-e e3408_JOBS=6" -- e3408_enum.py "$t" "$cand" "$n" >> $out 2>&1
echo "e3408_ENUM exit $? $(date -Is)" >> $out
