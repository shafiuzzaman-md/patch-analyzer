#!/bin/bash
# direct_cell.sh TASK CAND BATCH N: en_direct.py in the image on one rebuilt cell, and the digests that compare the
# rebuilt run with the reported one. Writes only under $WORK_ROOT/enum_direct.
set -uo pipefail
unset DOCKER_API_VERSION DOCKER_CONTEXT ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN
A=$RUNS_ROOT; t=$1; c=$2; b=$3; n=$4
W=$WORK_ROOT/enum_direct; IMG=patch-analyzer:symbolic-tools-opus55
S=$W/scratch/${t}__${c}
Wd=$(ls -d $S/src/work/work_${t}_${c}_N${n}* 2>/dev/null | head -1)
out=$W/direct/${t}__${c}; rm -rf $out; mkdir -p $out $W/direct/tmp; cp -f $W/en_direct.py $W/direct/en_direct.py
[ -n "$Wd" ] || { echo "DIRECT $t $c NOT_RUN no work folder" >> $W/direct.log; exit 0; }
timeout 3000 docker run --rm --name vp_en_${t}_${c:0:6}_d --cpuset-cpus=${VP_CPUS} --memory 16g --memory-swap 16g --user "$(id -u):$(id -g)" \
  -e HOME=/tmp/home --env-file $S/env.list -e VP_TARGETS=/opt/vp/targets_ext -e VP_TARGET=$t -e TMPDIR=/wr/tmp \
  -v $S/src:/opt/vp:ro -v $S/targets:/opt/vp/targets_ext:ro -v $W/direct:/wr \
  --entrypoint python3 $IMG /wr/en_direct.py /opt/vp/work/$(basename $Wd) /wr/${t}__${c} $n $c > $out/run.out 2> $out/run.err
echo "DIRECT $t $c rc=$? json=$(grep -c ENJSON $out/run.out)" >> $W/direct.log
# the rebuilt run against the reported one: the patch-specific contract, the product program and the harness
R0=$A/$b/$t/tool_$c/runs/${t}_${c}_N$n; R1=$S/runs/${t}_${c}_N$n
same() { local a=$(sha256sum "$1" 2>/dev/null | cut -c1-64) b=$(sha256sum "$2" 2>/dev/null | cut -c1-64); [ -n "$a" ] && [ "$a" = "$b" ] && echo same || echo differ; }
p1=$R1/differential_analysis/wrap_diff.ll; [ -f "$p1" ] || p1=$Wd/wrap_diff.ll
echo "$t $c impact $(same $R0/contract_synthesis/contract_impact.json $R1/contract_synthesis/contract_impact.json) product $(same $R0/differential_analysis/wrap_diff.ll $p1) harness $(same $R0/contract_synthesis/harness.c $S/src/work/harness_${t}_agent.c)" >> $W/rebuild_check.txt
