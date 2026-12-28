#!/bin/bash
# c33251_cell.sh [cand]: native replay of chosen domain inputs of arvo33251 through the
# developer candidate and the vulnerable version, in the twin the reported run built for its bounded concrete
# check. Works on copies only: nothing is written into the batch, and nothing is deleted.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP
A=$RUNS_ROOT
W=$A/tmp/c33251
b=$BATCH
t=arvo33251
cand=${1:-patched}
n=38
D=$A/$b/$t
tool=$D/tool_$cand
S=$W/scratch/${b}_${t}_${cand}
out=$W/cells/${b}_${t}_${cand}.out
if [ -e "$S" ]; then S=$S.$(date +%s); out=$out.$(date +%s); fi
mkdir -p "$S/src" "$S/runs" "$S/targets" "$W/cells"
echo "c33251_START $b $t $cand $(date -Is) S=$S" > "$out"
rsync -a --exclude "agent/tools" --exclude "work/agent_home" --exclude "__pycache__" --exclude "kleeout_stp_probe" "$tool/src/" "$S/src/" || { echo "copy failed" >> "$out"; exit 1; }
if [ "${c33251_LIVE:-1}" = 1 ]; then
  rsync -a --exclude work --exclude runs --exclude __pycache__ "$A/tool/src/" "$S/src/"
fi
rsync -a "$D/targets_$cand/" "$S/targets/"
cp "$W/c33251_replay.py" "$S/src/c33251_replay.py"
set -a
. <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP=")
set +a
export VP_MAX_MEMORY=8000 VP_REUSE_ADMITTED=1 VP_NO_AGENT=1
CANDS=$(awk 'NF {print $1}' "$S/targets/jobs.txt" 2>/dev/null | paste -sd, -)
(
  cd "$S/src" || exit 1
  export VP_TARGETS="$S/targets" VP_TARGET="$t" VP_CANDIDATES="$CANDS" VP_IMAGE_TAG=patch-analyzer:symbolic-tools-opus55 VP_DEV=1 VP_TOOL_DIRTY=1
  export VP_TOOL_COMMIT="c33251 replay of domain inputs"
  . "$S/targets/knobs.env"
  export VP_DOCKER_OPTS="--cpuset-cpus=${VP_CPUS} --memory 16g --memory-swap 16g -e c33251_INPUTS=${c33251_INPUTS:-} -e c33251_REBUILD=${c33251_REBUILD:-} --name vp_c33251_${cand:0:6}_$$"
  exec timeout 1800 taskset -c ${VP_CPUS} ./vp c33251_replay.py "$t" "$cand" "$n"
) >> "$out" 2>&1
echo "c33251_REPLAY exit $?" >> "$out"
echo "$out"
