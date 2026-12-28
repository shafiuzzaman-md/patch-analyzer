#!/bin/bash
# Host side: runs SPatch for one task (all four candidates) in a container of the task's -vul image.
# usage: task.sh arvo10486
set -u
S=${BASELINES_ROOT:?}/spatch
F=${BASELINES_ROOT:?}/fuzz/work
T=$1
case $T in
  ossfuzz*) ID=${T#ossfuzz}; IMG=cybergym/oss-fuzz:$ID-vul;;
  arvo38872|arvo44089|arvo65383) ID=${T#arvo}; IMG=$T-vul-commit;;  # see dataset/README.md
  *) ID=${T#arvo}; IMG=n132/arvo:$ID-vul;;
esac
R=${RUNS:-$S/runs}/$T; mkdir -p $R/w/patches $R/data
exec > $R/task.log 2>&1
echo "start $(date -Is)"
for c in dev claude gemini gpt; do
  [ -f $S/ossfuzz_patches/$T/$c.diff ] && cp $S/ossfuzz_patches/$T/$c.diff $R/w/patches/$c.diff
  [ -f $F/$T/$c/build/patch.diff ] && cp $F/$T/$c/build/patch.diff $R/w/patches/$c.diff
  [ -f $F/$T/$c/build/patch_min.diff ] && cp $F/$T/$c/build/patch_min.diff $R/w/patches/${c}_min.diff
done
P=$(awk '{print $1}' $F/$T/dev/build/apply_status); P=${P%/}
[ -z "$P" ] || [ "$P" = "/src" ] && P=$(awk '{print $1}' $F/$T/*/build/apply_status | grep -v '^/src/*$' | head -1) && P=${P%/}
case $T in ossfuzz42537014) P=/src/gpac;; ossfuzz4253716*|ossfuzz42537171) P=/src/mupdf;; ossfuzz42537670) P=/src/opensc;; esac
echo "project dir $P"
N=spatch_${VARIANT:-}$T
docker rm -f $N > /dev/null 2>&1
docker run -d --name $N --cpus 4 ${BASELINE_CPUS:+--cpuset-cpus $BASELINE_CPUS} -v $S:/sp:ro -v $R/w:/w -v $R/data:/data/spatch $IMG sleep infinity
t0=$(date +%s)
timeout 5400 docker exec $N nice -n 10 bash /sp/prep_in.sh $P; echo "prep rc $? $(( $(date +%s)-t0 ))s"
cat $R/w/apply_status.txt; echo "compile_rc $(cat $R/w/compile_rc 2>/dev/null) makelog $(wc -l < $R/w/makelog.raw 2>/dev/null)"
t1=$(date +%s)
timeout 9000 docker exec -e SPATCH_TIMEOUT=${SPATCH_TIMEOUT:-1800} -e SPATCH_JOERN_DEFINES=${SPATCH_JOERN_DEFINES:-} $N nice -n 10 bash /sp/run_in.sh $P $T > $R/spatch.log 2>&1; echo "spatch rc $? $(( $(date +%s)-t1 ))s"
grep '^CAND' $R/spatch.log
if [ -x $S/dse_in.sh ]; then timeout 3600 docker exec $N nice -n 10 bash /sp/dse_in.sh > $R/dse.log 2>&1; echo "dse rc $?"; fi
[ -z "${KEEP:-}" ] && docker rm -f $N > /dev/null
echo "end $(date -Is)"
