#!/bin/bash
# rebuild_cell.sh TASK CAND BATCH N: rebuilds the work folder of one reported run in a scratch copy, on the admitted
# contract restored from the run record and without the agent. Writes only under $WORK_ROOT/enum_direct.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP
A=$RUNS_ROOT; t=$1; c=$2; b=$3; n=$4
D=$A/$b/$t; W=$WORK_ROOT/enum_direct; IMG=patch-analyzer:symbolic-tools-opus55
S=$W/scratch/${t}__${c}; log=$W/rebuild.log
[ -d "$D/tool_$c/src" ] || { echo "BUILD $t $c NOT_RUN no tool copy" >> $log; exit 0; }
rm -rf "$S"; mkdir -p $S/src $S/runs
rsync -a --exclude "kleeout*" --exclude "agent/tools" --exclude "work/agent_home" --exclude "__pycache__" $D/tool_$c/src/ $S/src/
rsync -a $D/targets_$c/ $S/targets/
mkdir -p $S/src/work/tmp
# the admitted contract, harness and closure from the record of the reported run, and the recorded entry-state files
# the harness includes from the capture in the target folder
R0=$D/tool_$c/runs/${t}_${c}_N$n/contract_synthesis
python3 - "$R0" "$S/src/work" "$t" "$n" >> $log 2>&1 <<'PY'
import json, os, re, shutil, sys
r0, work, t, n = sys.argv[1:5]
c = json.load(open(os.path.join(r0, "contract.json")))
shutil.copy2(os.path.join(r0, "contract.json"), os.path.join(work, f"contract_{t}_N{n}_sink.json"))
h = (c.get("harness") or {}).get("name") or f"harness_{t}_agent.c"
shutil.copy2(os.path.join(r0, "harness.c"), os.path.join(work, h))
cl = (c.get("closure") or {}).get("name")
if cl and os.path.exists(os.path.join(r0, "closure.h")):
    shutil.copy2(os.path.join(r0, "closure.h"), os.path.join(work, cl))
sy = os.path.join(r0, "synthesis.json")
if os.path.exists(sy):
    os.makedirs(os.path.join(work, f"synth_{t}_N{n}"), exist_ok=True)
    shutil.copy2(sy, os.path.join(work, f"synth_{t}_N{n}", "synthesis.json"))
tdir = os.path.join(os.path.dirname(os.path.dirname(work)), "targets", t)
got = miss = 0
for rel in sorted(set(re.findall(r'incbin \\?"/opt/vp/work/([^"\\]+)', open(os.path.join(work, h)).read()))):
    src = os.path.join(tdir, os.path.basename(rel))
    if os.path.exists(src):
        os.makedirs(os.path.dirname(os.path.join(work, rel)), exist_ok=True)
        shutil.copy2(src, os.path.join(work, rel)); got += 1
    else:
        miss += 1
print(f"RESTORE {t} harness={h} closure={cl} admitted={c.get('admitted')} regions={got} missing={miss}")
PY
CANDS=$(awk 'NF {print $1}' $D/targets_$c/jobs.txt 2>/dev/null | paste -sd, -)
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -vE "^(VP_L_COST_CAP|L_TASKS|TOOL_DIR)="); set +a
export VP_MAX_MEMORY=8000 VP_DOMAIN_AGENT=1 VP_DOMAIN_WIDEN=1 VP_G_ROUNDS=8 R10L_BATCH=$b VP_REUSE_ADMITTED=1 VP_NO_AGENT=1
( . $S/targets/knobs.env
  env | grep "^VP_" | grep -v "VP_DOCKER_OPTS\|VP_TARGETS\|VP_CLAUDE\|VP_AGENT_KEY" > $S/env.list
  timeout 1500 docker run --rm --name vp_en_${t}_${c:0:6}_b --cpuset-cpus=${VP_CPUS} --memory 32g --memory-swap 32g \
    --user "$(id -u):$(id -g)" -e HOME=/tmp/home --env-file $S/env.list -e VP_KEEP_SCRATCH=1 \
    -e VP_TARGETS=/opt/vp/targets_ext -e VP_TARGET=$t -e VP_CANDIDATES=$CANDS \
    -e VP_TOOL_COMMIT=enumeration_rebuild -e VP_TOOL_DIRTY=1 -e VP_TOOL_MOUNTED=1 -e TMPDIR=/opt/vp/work/tmp \
    -v $S/src:/opt/vp -v $S/runs:/opt/runs -v $S/targets:/opt/vp/targets_ext \
    --entrypoint python3 $IMG /opt/vp/record_run.py --target $t --candidate $c --n $n --rounds 1 --max-time 20 \
    --max-memory 8000 --count-time 30 --candidates $CANDS > $S/build.log 2>&1 )
rc=$?
R=$S/runs/${t}_${c}_N$n
echo "BUILD $t $c rc=$rc reuse=$(grep -c 'contract already admitted, reusing' $R/transcript.txt 2>/dev/null)" >> $log
