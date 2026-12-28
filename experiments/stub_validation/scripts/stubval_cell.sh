#!/bin/bash
# stubval_cell.sh BATCH TASK CAND N: the stub conformance check, report-only, on the recorded witnesses of one reported
# run. A copy of the run's tool tree with the development copy of the tool over it; a short run on the admitted contract
# (no agent) builds the harnesses, and the check replays the reported run's violating witnesses.
# Nothing is written into a batch; nothing is deleted. Output: $W/cells/<cell>.out, $W/cells/<cell>.json, results.tsv.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP
A=$RUNS_ROOT; W=$A/tmp/stubval; T=$WORK_ROOT/stubval/tool_dev/src
b=$1; t=$2; cand=$3; n=$4
D=$A/$b/$t; tool=$D/tool_$cand
S=$W/scratch/${b}_${t}_${cand}; cell=${b}_${t}_${cand}; out=$W/cells/$cell.out; mkdir -p $W/cells $W/scratch
res() { echo -e "$b\t$t\t$cand\t$n\t$1\t$2" >> $W/results.tsv; }
[ -d "$tool/src" ] || { res NOT_RUN "no tool copy"; exit 0; }
[ -e "$S" ] && S=$S.$(date +%s)
mkdir -p "$S/src" "$S/runs"
echo "stubval_START $b $t $cand N=$n $(date -Is) S=$S" > $out
rsync -a --exclude "kleeout*" --exclude "agent/tools" --exclude "work/agent_home" --exclude "__pycache__" \
  --exclude "work/synth_*/round*/spec" --exclude "work/synth_*/round*/enumerate" --exclude "work/synth_*/round*/replay" --exclude "work/synth_*/relax" \
  --exclude "work/frontier_*" --exclude "work/work_*" --exclude "work/tmp" $tool/src/ $S/src/ || { res NOT_RUN "copy failed"; exit 0; }
rsync -a --exclude work --exclude runs --exclude __pycache__ --exclude targets_ext $T/ $S/src/
rsync -a $D/targets_$cand/ $S/targets/      # a copy: the tool writes into the targets it is given
# the reported run's violating witnesses
B=$(ls -d $tool/src/work/work_${t}_${cand}_N${n}* 2>/dev/null | head -1)
mkdir -p $S/src/work/cf_inputs
python3 - "$B" "$S/src/work/cf_inputs" >> $out 2>&1 <<'PY'
import json, sys, os, shutil, collections
b, dst = sys.argv[1:3]
try:
    paths = json.load(open(os.path.join(b, "handoff.json"))).get("paths", [])
except Exception as e:
    print("stubval_PICK no handoff:", type(e).__name__); paths = []
f, p = [], []
for x in paths:
    c, k = x.get("class"), x.get("ktest")
    if not k or not os.path.exists(os.path.join(b, "kleeout", k + ".ktest")):
        continue
    if c == "candidate_violates_bound":
        p.append(k)
        if x.get("viol_w") is True or (x.get("v_ran") and not x.get("regression")):
            f.append(k)
    elif c == "crash_removed" or (c == "unexplained_difference"):
        f.append(k)
for k in set(f) | set(p):
    shutil.copy(os.path.join(b, "kleeout", k + ".ktest"), os.path.join(dst, k + ".ktest"))
json.dump({"f": sorted(f), "p": sorted(p)}, open(os.path.join(dst, "classes.json"), "w"))
print(f"stubval_PICK f={len(f)} p={len(p)} classes={dict(collections.Counter(x.get('class') for x in paths))} from={b}")
PY
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
export VP_MAX_MEMORY=8000 VP_DOMAIN_AGENT=1 VP_DOMAIN_WIDEN=1 VP_G_ROUNDS=8 R10L_BATCH=$b VP_REUSE_ADMITTED=1 VP_NO_AGENT=1
CANDS=$(awk 'NF {print $1}' "$D/targets_$cand/jobs.txt" 2>/dev/null | paste -sd, -)
[ -n "$CANDS" ] || CANDS=$(ls -d $D/tool_* | sed 's/.*tool_//' | paste -sd, -)
( cd "$S/src" || exit 1
  export VP_TARGETS="$S/targets" VP_TARGET="$t" VP_CANDIDATES="$CANDS" VP_IMAGE_TAG=patch-analyzer:symbolic-tools-opus55 VP_DEV=1 \
         VP_TOOL_COMMIT="stubval stub conformance audit, report-only" VP_TOOL_DIRTY=1
  . "$S/targets/knobs.env"
  export VP_DOCKER_OPTS="--cpuset-cpus=${VP_CPUS} --memory 32g --memory-swap 32g -e VP_KEEP_SCRATCH=1 -e VP_STUB_VALIDATION=report -e VP_STUB_VALIDATION_WITNESSES=/opt/vp/work/cf_inputs -e VP_STUB_VALIDATION_MAX=${stubval_MAX:-64} --name vp_stubval_${t}_${cand:0:6}_$$"
  exec timeout ${stubval_TIMEOUT:-3600} taskset -c ${VP_CPUS} ./vp record_run.py --target "$t" --candidate "$cand" --n "$n" --rounds 1 --max-time ${stubval_MAXTIME:-20} --max-memory 8000 --count-time 30 --candidates "$CANDS" ) > $S/run.log 2>&1
rc=$?
R=$S/runs/${t}_${cand}_N$n
echo "stubval_RUN rc=$rc reuse=$(grep -c 'contract already admitted, reusing' $R/transcript.txt 2>/dev/null) verdict=$(grep -m1 -E '^(VERDICT|NO VERDICT): ' $R/transcript.txt 2>/dev/null | cut -c1-100)" >> $out
grep -h "stub validation" $R/transcript.txt $S/run.log 2>/dev/null | sort -u | cut -c1-400 >> $out
rec=$(ls $S/src/work/work_${t}_${cand}_N${n}*/stub_validation/record.json 2>/dev/null | head -1)
if [ -n "$rec" ]; then cp "$rec" $W/cells/$cell.json; res DONE "$(python3 -c "
import json,sys
r=json.load(open('$rec'))
print('; '.join(s+': '+(x.get('error') or (str(x.get('checked'))+'/'+str(x.get('witnesses'))+' '+json.dumps(x.get('outcomes'))+' callees='+','.join(c['callee']+('' if c.get('built') else '(not built)') for c in x.get('callees',[])))) for s,x in sorted(r.items())))
")"; else res NO_RECORD "rc=$rc $(tail -1 $S/run.log 2>/dev/null | cut -c1-160)"; fi
