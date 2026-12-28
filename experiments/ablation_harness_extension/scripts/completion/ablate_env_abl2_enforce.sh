#!/bin/bash
# ablate_env_abl2_enforce.sh BATCH TASK CAND N RECORDED_VERDICT KIND: ablate_env_abl2.sh with stub validation enforced
# (VP_STUB_VALIDATION=enforce), for runs whose recorded verdict comes from a run under stub validation. It judges the
# patches the first ablation did not judge on the contract the paper reports, with the settings of ablate_env.sh. Each
# cell has its own tree under tmp/abl2/trees (kept, nothing removed), the results go to tmp/abl2/results.tsv,
# and KIND=bounded turns the concrete fallback on (VP_BOUNDED_CONCRETE=1), as in the run that gave such a verdict.
# The batch's tool copy, runs, work tree, targets and progress.txt are only read.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY VP_NO_AGENT VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP VP_STUB_VALIDATION
A=$RUNS_ROOT
GD=$A/tmp/abl2/trees
b=$1; t=$2; cand=$3; n=$4; rec=${5:-}; kind=${6:-sym}
D=$A/$b/$t; tool=$D/tool_$cand; OUT=$A/tmp/abl2
[ -d "$tool/src" ] && [ -d "$D/targets_$cand" ] || { echo "no tool copy or targets for $b/$t/$cand"; exit 1; }
ls $tool/src/work/contract_${t}_N${n}*.json > /dev/null 2>&1 || { echo "no admitted contract for N=$n in $tool/src/work"; exit 1; }
T=$GD/${b}_${t}_${cand}; [ -e "$T" ] && T=${T}_$(date +%s)
mkdir -p "$T/src/work" "$T/runs" "$T/home" "$OUT/logs" "$OUT/transcripts"
rsync -a --exclude work --exclude runs --exclude __pycache__ $A/tool/src/ $T/src/
rsync -a --exclude 'work_*' --exclude 'src_*' --exclude agent_home --exclude tmp --exclude 'tools' --exclude 'runs' \
      --exclude '*.ktest' --exclude '*.kquery' --exclude '*.smt2' --exclude '*.bc' --exclude '*.ll' --exclude '*.o' \
      --exclude 'kleeout*' --max-size=256m $tool/src/work/ $T/src/work/
cp -a "$D/targets_$cand" "$T/targets_ext"
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
export VP_MAX_MEMORY=8000 VP_G2_EDIT=0 VP_REUSE_ADMITTED=1 VP_CANDIDATE_HARNESS=shared R10L_BATCH=$b
[ "$kind" = bounded ] && export VP_BOUNDED_CONCRETE=1
CANDS=$(awk 'NF {print $1}' "$D/targets_$cand/jobs.txt" 2>/dev/null | paste -sd, -)
[ -n "$CANDS" ] || CANDS=$(ls -d $D/tool_* | sed 's/.*tool_//' | paste -sd, -)
run=$T/runs/${t}_${cand}_N$n
log=$OUT/logs/${b}_${t}_${cand}.log
t0=$(date +%s)
{ echo "== $t $cand N=$n $(date -Is) (environment ablation: own harness off; kind $kind)"
  ( cd "$T/src" || exit 1
    export HOME=$T/home
    export VP_TARGETS="$T/targets_ext" VP_TARGET="$t" VP_CANDIDATES="$CANDS" \
           VP_IMAGE_TAG=patch-analyzer:symbolic-tools-opus55 VP_DEV=1 VP_TOOL_COMMIT="abl2 harness-extension ablation" VP_TOOL_DIRTY=1 \
           VP_DOCKER_OPTS="--cpuset-cpus=${VP_CPUS} --memory 64g --memory-swap 64g -e VP_STUB_VALIDATION=enforce --name vp_abl2_${t}_${cand:0:6}_ab"
    . "$T/targets_ext/knobs.env"
    taskset -c ${VP_CPUS} ./vp record_run.py --target "$t" --candidate "$cand" --n "$n" --rounds 1 \
        --max-time 1800 --max-memory 8000 --count-time 1200 --candidates "$CANDS" || echo "EXIT $? $t $cand" )
  echo "JOB_DONE $t $cand $(date -Is)"; } > "$log" 2>&1
secs=$(( $(date +%s) - t0 ))
tr=$run/transcript.txt
v=$(grep -m1 -E "^(VERDICT|NO VERDICT): " "$tr" 2>/dev/null | sed -E 's/^VERDICT: //; s/^NO VERDICT: /NO VERDICT /; s/ +/ /g')
h=$(grep -m1 "^HARNESS: " "$tr" 2>/dev/null | cut -c10-60)
off=$(grep -c "ablation" "$tr" 2>/dev/null)
agent=$(grep -c -i "agent call\|claude_call" "$tr" 2>/dev/null)
comp=$(echo "$v" | grep -oE "\[[A-Z_0-9]+\]" | head -1)
[ -f "$tr" ] && cp "$tr" "$OUT/transcripts/${b}_${t}_${cand}_N${n}_envoff.txt"
[ -f "$run/manifest.json" ] && cp "$run/manifest.json" "$OUT/transcripts/${b}_${t}_${cand}_N${n}_envoff.manifest.json"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$t" "$cand" "$n" "$b" "$rec" "${v:-no verdict line}" "${comp:-}" "$secs" "${off:-0}" "${h:-}" >> $OUT/results.tsv
echo "$t $cand: recorded [$rec] -> envoff [${v:-no verdict line}] ${secs}s ablation-lines=$off kind=$kind tree=$(du -sm "$T" 2>/dev/null | cut -f1)MB"
