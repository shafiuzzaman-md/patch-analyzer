#!/bin/bash
# stubval_derive.sh BATCH TASK N [MAXTIME]: the vulnerable version's side. The admitted harness is derived again without
# an agent (the exploration of f under H and contract validation), with stub validation in report mode, on a copy
# of the developer run's tool tree. Nothing is written into a batch. Output: $W/derive/<task>.out and .json.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP
A=$RUNS_ROOT; W=$A/tmp/stubval; T=$WORK_ROOT/stubval/tool_dev/src
b=$1; t=$2; n=$3; mt=${4:-600}
D=$A/$b/$t; cand=$(ls -d $D/tool_* | sed 's/.*tool_//' | grep -m1 -x patched || ls -d $D/tool_* | sed 's/.*tool_//' | head -1); tool=$D/tool_$cand
S=$W/scratch/derive_${b}_${t}; out=$W/derive/$t.out; mkdir -p $W/derive $W/scratch
[ -d "$tool/src" ] || { echo -e "$b\t$t\tNOT_RUN\tno tool copy" >> $W/derive_results.tsv; exit 0; }
[ -e "$S" ] && S=$S.$(date +%s)
mkdir -p "$S/src" "$S/runs"
echo "stubval_DERIVE $b $t N=$n $(date -Is) S=$S" > $out
rsync -a --exclude "kleeout*" --exclude "agent/tools" --exclude "work/agent_home" --exclude "__pycache__" \
  --exclude "work/synth_*/round*/spec" --exclude "work/synth_*/round*/enumerate" --exclude "work/synth_*/round*/replay" --exclude "work/synth_*/relax" \
  --exclude "work/frontier_*" --exclude "work/work_*" --exclude "work/tmp" $tool/src/ $S/src/ || { echo -e "$b\t$t\tNOT_RUN\tcopy failed" >> $W/derive_results.tsv; exit 0; }
rsync -a --exclude work --exclude runs --exclude __pycache__ --exclude targets_ext $T/ $S/src/
rsync -a $D/targets_$cand/ $S/targets/      # a copy: the tool writes into the targets it is given
h=$(python3 -c "
import json,glob,sys
for p in sorted(glob.glob('$S/src/work/contract_${t}_N${n}*_sink.json')+glob.glob('$S/src/work/contract_${t}_N${n}*.json')):
    if 'impact' in p: continue
    c=json.load(open(p)); print((c.get('harness') or {}).get('name','')); break
")
[ -n "$h" ] && [ -f "$S/src/work/$h" ] || { echo -e "$b\t$t\tNOT_RUN\tno admitted harness ($h)" >> $W/derive_results.tsv; exit 0; }
cp $S/src/work/contract_${t}_N${n}*.json $S/ 2>/dev/null
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
export VP_MAX_MEMORY=8000 VP_NO_AGENT=1 VP_MAX_TIME=$mt VP_SINK_OBJECT=1
( cd "$S/src" || exit 1
  export VP_TARGETS="$S/targets" VP_TARGET="$t" VP_IMAGE_TAG=patch-analyzer:symbolic-tools-opus55 VP_DEV=1 VP_TOOL_COMMIT="stubval stub validation audit" VP_TOOL_DIRTY=1
  . "$S/targets/knobs.env"
  export VP_DOCKER_OPTS="--cpuset-cpus=${VP_CPUS} --memory 32g --memory-swap 32g -e VP_KEEP_SCRATCH=1 -e VP_STUB_VALIDATION=report -e VP_STUB_VALIDATION_MAX=${stubval_MAX:-64} --name vp_stubval_d_${t}_$$"
  exec timeout $((mt * 3 + 3600)) taskset -c ${VP_CPUS} ./vp contract_synthesis/contract.py "$n" "/opt/vp/work/$h" ) > $S/derive.log 2>&1
rc=$?
tail -25 $S/derive.log | cut -c1-300 >> $out
python3 - "$S" "$t" "$n" "$W/derive/$t.json" "$b" "$rc" >> $W/derive_results.tsv <<'PY'
import json, glob, sys, os
S, t, n, dst, b, rc = sys.argv[1:7]
rec = None
for p in sorted(glob.glob(f"{S}/src/work/contract_{t}_N{n}*.json"), key=os.path.getmtime, reverse=True):
    if "impact" in p: continue
    try: c = json.load(open(p))
    except Exception: continue
    rec = c.get("stub_validation"); viol = (c.get("violation") or {}).get("paths"); break
if rec is None:
    print(f"{b}\t{t}\tNO_RECORD\trc={rc}")
else:
    json.dump(rec, open(dst, "w"), indent=1)
    cal = ",".join(c["callee"] + ("" if c.get("built") else "(not built)") for c in rec.get("callees", []))
    print(f"{b}\t{t}\tDONE\tviolating_paths={viol} " + (rec.get("error") or f"witnesses={rec.get('witnesses')} reproduced={rec.get('reproduced')} checked={rec.get('checked')} {json.dumps(rec.get('outcomes'))} callees={cal} {rec.get('note','')}"))
PY
