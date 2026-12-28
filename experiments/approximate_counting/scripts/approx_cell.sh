#!/bin/bash
# approx_cell.sh BATCH TASK CAND N [TAG] [EXTRA_DOCKER_ENV...]: ApproxMC fallback trial.
# Rerun differential symbolic execution and counting of one reported cell on its admitted contract
# (VP_REUSE_ADMITTED=1, no agent), every file kept (VP_KEEP_SCRATCH=1), at the evaluation budget, with the approximate-count
# fallback ON (VP_APPROX_FALLBACK=1) and the ApproxMC v4.4.1 binary mounted read-only from approxmc_bin
# (APPROXMC=/approxmc_bin/approxmc; nothing copied into the live tool tree). Nothing is written into the batch, nothing deleted.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP
A=$RUNS_ROOT; W=$A/tmp/approx
b=$1; t=$2; cand=$3; n=$4; tag=${5:-fb}; shift 4; shift || true
EXTRA="$*"
D=$A/$b/$t; tool=$D/tool_$cand
S=$W/scratch/${b}_${t}_${cand}_${tag}; out=$W/cells/${b}_${t}_${cand}_${tag}.out
cname=vp_approx_${tag}_${cand:0:6}
res() { echo -e "$b\t$t\t$cand\t$n\t$tag\t$1\t$2\t$3" >> $W/results.tsv; }
[ -d "$tool/src" ] || { res NOT_RUN "no tool copy" 0; exit 0; }
[ -e "$S" ] && S=$S.$(date +%s)
mkdir -p "$S/src" "$S/runs"
rsync -a --exclude "kleeout*" --exclude "agent/tools" --exclude "work/agent_home" --exclude "__pycache__" $tool/src/ $S/src/ || { res NOT_RUN "copy failed" 0; exit 0; }
rsync -a --exclude work --exclude runs --exclude __pycache__ $A/tool/src/ $S/src/
mkdir -p $S/src/work_earlier; for w in $S/src/work/work_${t}_${cand}_N${n}*; do [ -e "$w" ] && mv "$w" $S/src/work_earlier/; done
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
export VP_MAX_MEMORY=8000 VP_DOMAIN_AGENT=1 VP_DOMAIN_WIDEN=1 VP_G_ROUNDS=8 R10L_BATCH=$b VP_REUSE_ADMITTED=1 VP_NO_AGENT=1
CANDS=$(awk "NF {print \$1}" "$D/targets_$cand/jobs.txt" 2>/dev/null | paste -sd, -)
[ -n "$CANDS" ] || CANDS=$(ls -d $D/tool_* | sed "s/.*tool_//" | paste -sd, -)
t0=$(date +%s)
echo "approx_START $b $t $cand N=$n tag=$tag extra=[$EXTRA] $(date -Is)" > $out
( cd "$S/src" || exit 1
  export VP_TARGETS="$D/targets_$cand" VP_TARGET="$t" VP_CANDIDATES="$CANDS" VP_IMAGE_TAG=patch-analyzer:symbolic-tools-opus55 VP_DEV=1 \
         VP_TOOL_COMMIT="approx approxmc fallback trial on $(cat $A/tool/TOOL_LABEL | head -c 200)" VP_TOOL_DIRTY=1
  . "$D/targets_$cand/knobs.env"
  export VP_DOCKER_OPTS="--cpuset-cpus=${VP_CPUS} --memory 64g --memory-swap 64g -e VP_KEEP_SCRATCH=1 -e VP_APPROX_FALLBACK=1 -e APPROXMC=/approxmc_bin/approxmc -v $WORK_ROOT/approxmc_bin:/approxmc_bin:ro $EXTRA --name $cname"
  exec taskset -c ${VP_CPUS} ./vp record_run.py --target "$t" --candidate "$cand" --n "$n" --rounds 1 --max-time 1800 --max-memory 8000 --count-time 1200 --candidates "$CANDS" ) > $S/run.log 2>&1 &
pid=$!
while kill -0 $pid 2>/dev/null; do
  if grep -qE "contract synthesis: synthesising|encoding round 1|agent edit" $S/run.log 2>/dev/null; then
    docker kill $cname > /dev/null 2>&1; kill $pid 2>/dev/null; sleep 5
    res SYNTHESIS_NEEDED "the rerun started contract synthesis; stopped" $(( $(date +%s) - t0 )); exit 0
  fi
  sleep 30
done
wait $pid; rc=$?
secs=$(( $(date +%s) - t0 ))
R=$S/runs/${t}_${cand}_N$n
v=$(grep -m1 -E "^(VERDICT|NO VERDICT): " $R/transcript.txt 2>/dev/null | sed -E "s/^VERDICT: //; s/ +/ /g" | cut -c1-120)
echo "approx_RUN rc=$rc secs=$secs verdict=$v" >> $out
grep -q "contract already admitted, reusing" $R/transcript.txt 2>/dev/null || echo "approx_NOTE the transcript does not say the admitted contract was reused" >> $out
grep -E "approximate fallback|counting=|COUNT_|counting time|not counted|\(estimate\)|^cells |impact output|counting with|approxmc" $R/transcript.txt $R/patch_impact_analysis/report.txt 2>/dev/null | cut -c1-600 >> $out
echo "approx_S $S" >> $out
res DONE "$v" $secs
