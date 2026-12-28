#!/bin/bash
# allwit_again.sh KIND BATCH TASK CAND N SCRATCH TAG "ENV..." [two]: replay the tests already under
# SCRATCH/src/work/nd_inputs_allwit again on the product already there, with other replay options (allwit_STRICT=1,
# allwit_FILL=name:size). Writes $W/cells/<cell>.<TAG>.out and one line in $W/results_again.tsv. Nothing else changes.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP
A=$RUNS_ROOT; W=$A/tmp/allwit
kind=$1; b=$2; t=$3; cand=$4; n=$5; S=$6; tag=$7; envs=$8; mode=${9:-}
D=$A/$b/$t; out=$W/cells/${kind}_${b}_${t}_${cand}.$tag.out
cp $W/allwit_replay.py $S/src/allwit_replay.py
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
export VP_MAX_MEMORY=8000 VP_DOMAIN_AGENT=1 VP_DOMAIN_WIDEN=1 VP_G_ROUNDS=8 R10L_BATCH=$b VP_REUSE_ADMITTED=1 VP_NO_AGENT=1
CANDS=$(awk 'NF {print $1}' "$D/targets_$cand/jobs.txt" 2>/dev/null | paste -sd, -)
[ -n "$CANDS" ] || CANDS=$(ls -d $D/tool_* | sed 's/.*tool_//' | paste -sd, -)
eopts="-e allwit_JOBS=6 -e allwit_BUDGET=28800 -e allwit_WORK=nd_allwit_$tag"; for e in $envs; do eopts="$eopts -e $e"; done
echo "allwit_AGAIN $kind $b $t $cand N=$n tag=$tag env=$envs $(date -Is) S=$S" > $out
( cd "$S/src" || exit 1
  export VP_TARGETS="$D/targets_$cand" VP_TARGET="$t" VP_CANDIDATES="$CANDS" VP_IMAGE_TAG=patch-analyzer:symbolic-tools-opus55 VP_DEV=1 VP_TOOL_COMMIT="allwit replay" VP_TOOL_DIRTY=1
  . "$D/targets_$cand/knobs.env"
  export VP_DOCKER_OPTS="--cpuset-cpus=${VP_CPUS} --memory 64g --memory-swap 64g $eopts --name vp_allwit_a_${t}_${cand:0:6}_$tag"
  exec timeout 30000 taskset -c ${VP_CPUS} ./vp allwit_replay.py "$t" "$cand" "$n" $mode ) >> $out 2>&1
python3 - "$out" "$kind" <<'PY' > $out.sum
import sys, re, collections
out, kind = sys.argv[1:3]
rows = [l for l in open(out, errors="replace").read().split("\n") if l.startswith("ND_INPUT ") and not l.startswith("ND_INPUT the PoC")]
def cls(l):
    m = re.search(r"class=(\w+)", l); return m.group(1) if m else ("unmeasured:" + l.split("unmeasured ")[1].split()[0] if " unmeasured " in l else l.split()[-1])
ok = (lambda l: "class=effects_differ" in l) if kind == "diff" else (lambda l: " viol_p=1" in l)
by = collections.defaultdict(lambda: [0, 0, collections.Counter()])
for l in rows:
    lab = l.split()[1]; mode = lab.split("/")[1] if "/" in lab else "base"
    by[mode][0] += 1; by[mode][1] += int(ok(l)); by[mode][2][cls(l)] += 1
print("; ".join(f"{m}: replayed {v[0]} reproduce {v[1]} classes {dict(v[2])}" for m, v in sorted(by.items())) or "no ND_INPUT line")
PY
echo -e "$kind\t$b\t$t\t$cand\t$n\t$tag\t$envs\t$(cat $out.sum)" >> $W/results_again.tsv
