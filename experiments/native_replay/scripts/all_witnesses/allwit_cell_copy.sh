#!/bin/bash
# allwit_cell_copy.sh KIND BATCH TASK CAND N WSRC PROD: allwit_cell.sh with the run's targets mounted from a copy
# and stub validation unset. Native replay of every witness of one
# reported verdict through both versions (the twin of the product), no cap.
#   KIND  diff (witnesses = the tests of the effects_differ paths) | inc (the tests of the violating paths)
#   WSRC  batch  the reported run's own tests (the batch's kleeout, read only)
#         rerun    the tests of the rerun on the reported admitted contract ($A/tmp/rerun/scratch, read only)
#         rerun_now  no test on record: rerun differential symbolic execution and counting on the reported admitted
#                contract here (VP_REUSE_ADMITTED=1 VP_NO_AGENT=1 VP_KEEP_SCRATCH=1)
#         g2     as rerun_now, with the reported run's kept candidate-side edit (VP_G2_EDITED); two modes
#   PROD  batch  the batch work tree holds linked.bc: copied
#         rerun    the product of that rerun: copied
#         build  rebuilt by a short judge run on the admitted contract (no agent)
#         rerun_now  the product of the rerun above
# Nothing is written into a batch; nothing is deleted. Output: $W/cells/<cell>.out and
# one line in $W/results.tsv.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY VP_STUB_MODE VP_ENUM_NATIVE L_TASKS VP_L_COST_CAP VP_STUB_VALIDATION
A=$RUNS_ROOT; W=$A/tmp/allwit; rerun=$A/tmp/rerun
kind=$1; b=$2; t=$3; cand=$4; n=$5; wsrc=$6; prod=$7
D=$A/$b/$t; tool=$D/tool_$cand
S=$W/scratch/${kind}_${b}_${t}_${cand}; out=$W/cells/${kind}_${b}_${t}_${cand}.out; mkdir -p $W/cells $W/scratch
cname=vp_allwit_${kind:0:1}_${t}_${cand:0:6}
res() { echo -e "$kind\t$b\t$t\t$cand\t$n\t$wsrc\t$prod\t$1\t$2" >> $W/results.tsv; }   # status, detail
[ -d "$tool/src" ] || { res NOT_RUN "no tool copy"; exit 0; }
[ -e "$S" ] && S=$S.$(date +%s)
mkdir -p "$S/src" "$S/runs"
rsync -a "$D/targets_$cand/" "$S/targets/"      # a copy: the tool writes into the targets it is given
echo "allwit_START $kind $b $t $cand N=$n wsrc=$wsrc prod=$prod $(date -Is) S=$S" > $out
reruns=$(ls -dt $rerun/scratch/${b}_${t}_${cand} $rerun/scratch/${b}_${t}_${cand}.* 2>/dev/null | while read -r d; do ls $d/src/work/work_${t}_${cand}_N${n}*/linked.bc > /dev/null 2>&1 && { echo $d; break; }; done)
set -a; . <(grep -vE "^\s*(#|$)" "$A/fs1.env" | grep -v "^VP_L_COST_CAP="); set +a
export VP_MAX_MEMORY=8000 VP_DOMAIN_AGENT=1 VP_DOMAIN_WIDEN=1 VP_G_ROUNDS=8 R10L_BATCH=$b VP_REUSE_ADMITTED=1 VP_NO_AGENT=1
CANDS=$(awk 'NF {print $1}' "$D/targets_$cand/jobs.txt" 2>/dev/null | paste -sd, -)
[ -n "$CANDS" ] || CANDS=$(ls -d $D/tool_* | sed 's/.*tool_//' | paste -sd, -)
vprun() {   # vprun NAME TIMEOUT EXTRA_DOCKER_OPTS -- args of ./vp
  local name=$1 to=$2 extra=$3; shift 4
  ( cd "$S/src" || exit 1
    export VP_TARGETS="$S/targets" VP_TARGET="$t" VP_CANDIDATES="$CANDS" VP_IMAGE_TAG=patch-analyzer:symbolic-tools-opus55 VP_DEV=1 \
           VP_TOOL_COMMIT="allwit replay of every witness" VP_TOOL_DIRTY=1
    . "$S/targets/knobs.env"
    export VP_DOCKER_OPTS="--cpuset-cpus=${VP_CPUS} --memory 64g --memory-swap 64g $extra --name $name"
    exec timeout $to taskset -c ${VP_CPUS} ./vp "$@" )
}
# ---- the product
case $prod in
  rerun)
    [ -n "$reruns" ] || { res NOT_RUN "no rerun product"; exit 0; }
    rsync -a --exclude "kleeout*" --exclude "work/nd" --exclude "work/nd_inputs" --exclude "work_earlier" --exclude "__pycache__" $reruns/src/ $S/src/ || { res NOT_RUN "copy failed"; exit 0; }
    rsync -a --exclude work --exclude runs --exclude __pycache__ $A/tool/src/ $S/src/ ;;
  batch|build)
    rsync -a --exclude "kleeout*" --exclude "agent/tools" --exclude 'work/agent_home' --exclude '__pycache__' $tool/src/ $S/src/ || { res NOT_RUN "copy failed"; exit 0; }
    rsync -a --exclude work --exclude runs --exclude __pycache__ $A/tool/src/ $S/src/
    if [ $prod = build ] || ! ls $S/src/work/work_${t}_${cand}_N${n}*/linked.bc > /dev/null 2>&1; then
      vprun ${cname}_b 1500 "-e VP_KEEP_SCRATCH=1" -- record_run.py --target "$t" --candidate "$cand" --n "$n" --rounds 1 --max-time 20 --max-memory 8000 --count-time 30 --candidates "$CANDS" > $S/build.log 2>&1
      echo "allwit_BUILD exit $? $(grep -m1 -E "^(VERDICT|NO VERDICT): " $S/runs/${t}_${cand}_N$n/transcript.txt 2>/dev/null | cut -c1-120)" >> $out
    fi ;;
  rerun_now)
    rsync -a --exclude "kleeout*" --exclude "agent/tools" --exclude 'work/agent_home' --exclude '__pycache__' $tool/src/ $S/src/ || { res NOT_RUN "copy failed"; exit 0; }
    rsync -a --exclude work --exclude runs --exclude __pycache__ $A/tool/src/ $S/src/
    g2opt=""
    if [ $wsrc = g2 ]; then
      cell=$(ls -d $S/src/work/work_${t}_${cand}_N${n}* | head -1)
      mkdir -p $S/src/work/allwit_own && cp -a $cell/own/. $S/src/work/allwit_own/
      python3 - "$S/src/work/allwit_own/g2_edit.json" >> $out <<'PY'
import json, sys, os
p = sys.argv[1]; d = json.load(open(p))
for k in ("alone", "product"):
    d[k] = "/opt/vp/work/allwit_own/" + os.path.basename(d[k])
json.dump(d, open(p, "w"), indent=1, default=str)
print("allwit_EDIT", d["alone"], d["product"])
PY
      export VP_G2_EDITED=/opt/vp/work/allwit_own/g2_edit.json; g2opt="-e VP_G2_EDITED=/opt/vp/work/allwit_own/g2_edit.json"
    fi
    mkdir -p $S/src/work_earlier; for w in $S/src/work/work_${t}_${cand}_N${n}*; do [ -e "$w" ] && mv "$w" $S/src/work_earlier/; done
    t0=$(date +%s)
    vprun ${cname}_r 9000 "-e VP_KEEP_SCRATCH=1 $g2opt" -- record_run.py --target "$t" --candidate "$cand" --n "$n" --rounds 1 --max-time 1800 --max-memory 8000 --count-time 1200 --candidates "$CANDS" > $S/run.log 2>&1
    rc=$?; R=$S/runs/${t}_${cand}_N$n
    v=$(grep -m1 -E "^(VERDICT|NO VERDICT): " $R/transcript.txt 2>/dev/null | sed -E 's/^VERDICT: //; s/ +/ /g' | cut -c1-120)
    echo "allwit_RERUN rc=$rc secs=$(( $(date +%s) - t0 )) verdict=$v" >> $out
    grep -q "contract already admitted, reusing" $R/transcript.txt 2>/dev/null || { res SYNTHESIS_NEEDED "the rerun did not reuse the admitted contract ($v)"; exit 0; } ;;
esac
cp $A/tmp/allwit/allwit_replay.py $S/src/allwit_replay.py
ls $S/src/work/work_${t}_${cand}_N${n}*/linked.bc > /dev/null 2>&1 || { res NOT_RUN "no linked.bc after $prod ($(tail -1 $S/build.log 2>/dev/null | cut -c1-120))"; exit 0; }
# ---- the witnesses: every test of the class, from the run that reported them
case $wsrc in
  batch) H=$tool/runs/${t}_${cand}_N$n/differential_analysis/handoff.json; K=$(ls -d $tool/src/work/work_${t}_${cand}_N${n}*/kleeout 2>/dev/null | head -1) ;;
  rerun)   H=$reruns/runs/${t}_${cand}_N$n/differential_analysis/handoff.json; K=$(ls -d $reruns/src/work/work_${t}_${cand}_N${n}*/kleeout 2>/dev/null | head -1) ;;
  rerun_now|g2) H=$S/runs/${t}_${cand}_N$n/differential_analysis/handoff.json; K=$(ls -d $S/src/work/work_${t}_${cand}_N${n}*/kleeout 2>/dev/null | head -1) ;;
esac
mkdir -p $S/src/work/nd_inputs_allwit
python3 - "$H" "$K" "$S/src/work/nd_inputs_allwit" "$kind" >> $out 2>&1 <<'PY'
import json, sys, os, shutil, collections
h, k, dst, kind = sys.argv[1:5]
paths = json.load(open(h)).get("paths", [])
if kind == "diff":
    sel = [p for p in paths if p.get("class") == "effects_differ"]
else:
    sel = [p for p in paths if p.get("class") in ("candidate_violates_bound", "still_crashes", "crash_remains", "violation_remains", "candidate_violates")]
    if not sel:
        sel = [p for p in paths if "violat" in (p.get("class") or "") or "remain" in (p.get("class") or "")]
have = 0
for p in sel:
    src = os.path.join(k, p["ktest"] + ".ktest")
    if os.path.exists(src):
        shutil.copy(src, os.path.join(dst, p["ktest"] + ".ktest")); have += 1
print(f"allwit_PICK kind={kind} class_paths={len(sel)} on_record={have} classes={dict(collections.Counter(p.get('class') for p in paths))} regression={sum(1 for p in sel if p.get('regression'))} from={k}")
PY
mode=""; [ $wsrc = g2 ] && mode=two
vprun ${cname}_n 30000 "-e allwit_JOBS=6 -e allwit_BUDGET=28800" -- allwit_replay.py "$t" "$cand" "$n" $mode >> $out 2>&1
echo "allwit_REPLAY exit $?" >> $out
python3 - "$out" "$kind" <<'PY' >> $W/results.tsv.tmp.$$ 2>/dev/null
import sys, re, collections
out, kind = sys.argv[1:3]
L = open(out, errors="replace").read().split("\n")
pick = next((l for l in L if l.startswith("allwit_PICK")), "")
cp = re.search(r"class_paths=(\d+)", pick); rec = re.search(r"on_record=(\d+)", pick)
rows = [l for l in L if l.startswith("ND_INPUT ") and not l.startswith("ND_INPUT the PoC")]
def cls(l):
    m = re.search(r"class=(\w+)", l); return m.group(1) if m else ("unmeasured:" + l.split("unmeasured ")[1].split()[0] if " unmeasured " in l else l.split()[-1])
ok = (lambda l: "class=effects_differ" in l) if kind == "diff" else (lambda l: " viol_p=1" in l)
by = collections.defaultdict(lambda: [0, 0, collections.Counter()])
for l in rows:
    lab = l.split()[1]; mode = lab.split("/")[1] if "/" in lab else "base"
    by[mode][0] += 1; by[mode][1] += int(ok(l)); by[mode][2][cls(l)] += 1
refused = next((l for l in L if l.startswith("ND_REFUSED")), "")
s = "; ".join(f"{m}: replayed {v[0]} reproduce {v[1]} classes {dict(v[2])}" for m, v in sorted(by.items()))
print(f"class_paths={cp.group(1) if cp else '?'} on_record={rec.group(1) if rec else '?'} | {s or refused or 'no ND_INPUT line'}")
PY
res DONE "$(cat $W/results.tsv.tmp.$$ 2>/dev/null | tail -1)"; mv $W/results.tsv.tmp.$$ $S/summary.txt 2>/dev/null
