#!/bin/bash
# approx_cal.sh CAND LIMIT [only-list-file]: control for the ApproxMC trial. In the rerun scratch copy of CAND, count
# every classified path formula with ganak and with the ApproxMC binary (calibrate_approxmc.py), LIMIT seconds each.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY
A=$RUNS_ROOT; W=$A/tmp/approx
c=$1; lim=$2; only=${3:-}
S=$W/scratch/arvo17069_${c}_fb; w=work_arvo17069_${c}_N4_zs
out=$W/cal/rows_${c:0:6}_$lim.jsonl
docker run --rm --name vp_approx_cal_${c:0:6}_$lim --cpuset-cpus=${VP_CPUS} --memory 32g --user "$(id -u):$(id -g)" \
  -v $S/src:/opt/vp -v $W:/approx -v $WORK_ROOT/approxmc_bin:/approxmc_bin:ro \
  -e APPROXMC=/approxmc_bin/approxmc -e VP_SRC=/opt/vp -e VP_COUNT_TIME=$lim -e HOME=/tmp -e ONLY="$only" -e WDIR=$w -e OUT=/approx/cal/$(basename $out) \
  --entrypoint bash patch-analyzer:symbolic-tools-opus55 -c "
    cd /opt/vp/work/\$WDIR && [ -f meta.json ] || /opt/counting/bin/python /approx/calibrate_approxmc.py prep /opt/vp/work/\$WDIR
    /opt/counting/bin/python - <<PY
import json, os, subprocess
d = \"/opt/vp/work/\" + os.environ[\"WDIR\"]
names = [p[\"ktest\"] for p in json.load(open(d + \"/handoff.json\"))[\"paths\"]]
only = os.environ.get(\"ONLY\", \"\").split()
for n in names:
    if only and n not in only: continue
    f = d + \"/kleeout/\" + n + \".smt2\"
    if os.path.exists(f):
        subprocess.run([\"/opt/counting/bin/python\", \"/approx/calibrate_approxmc.py\", \"one\", d, f, os.environ[\"OUT\"]])
PY
  " > $W/cal/log_${c:0:6}_$lim.txt 2>&1
echo "approx_CAL_DONE $c $lim $(date -Is)" >> $W/cal/done.txt
