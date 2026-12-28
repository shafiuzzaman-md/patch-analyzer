#!/bin/bash
# run_part.sh <task>_joint|<task>_noop <cpus>: one part of SymRadar's PoC mode on a vulnerability. joint holds the original function and every
# covered patched version, noop holds the original function and an unchanged copy of it (the control).
# The fuzzer is built in the task's OSS-Fuzz image through gllvm (the image's clang when it is version 12 or older, else LLVM 12). Bitcode
# linking and SymRadar run in SymRadar's container.
# SYMRADAR_ROOT: work directory with batch/tasks.json, batch/patches/<task>/<label>.patch, llvm12/, gllvm/ and libcxx12/ (README.md).
# MEM, SWAP: memory cap of SymRadar's container. SR_SEQ=1: the snapshot replay runs after the filter replay instead of beside it.
B=${SYMRADAR_ROOT:?}; export SYMRADAR_ROOT; Q=$B/batch; S=$(cd "$(dirname "$0")" && pwd)
part=${1##*_}; task=${1%_*}; id=$1; cpus=$2
case $part in joint|noop) ;; *) exit 2;; esac
R=$Q/results/$id; M=$Q/results/$task
if [ -d $R ]; then mkdir -p $Q/results_prev; mv $R $Q/results_prev/$id.$(date -u +%m%dT%H%M%S); fi
mkdir -p $R; L=$R/log.txt; : > $L
log() { echo "$*" >> $L; }
# Engine statistics intervals. On a module of over a million instructions one istats write or one update of the
# distances to uncovered code takes longer than its default interval (10 s, 30 s), and the engine then executes a few
# instructions per second. Both are raised for the PoC replay steps, where one concrete path runs and the search
# heuristic that reads the distances has no choice to make. The run step keeps the default distance updates, which its
# search heuristic uses, and only the istats interval (an output file) is raised.
# The engine's address space for program objects defaults to 100 MB; once it is full, every allocation returns null.
RF=${REPLAY_FLAGS-"--allocate-determ-size=2048 --istats-write-interval=1000000s --uncovered-update-interval=1000000s"}
UF=${RUN_FLAGS-"--allocate-determ-size=2048 --istats-write-interval=1000000s"}
eval "$(python3 -I - $task <<'PY'
import json, os, shlex, sys
v = json.load(open(os.environ["SYMRADAR_ROOT"] + "/batch/tasks.json"))[sys.argv[1]]
src = v["source_file"]
for k, x in (("IMG", v["image"]), ("FZ", v["fuzzer"]), ("F", v["function"]), ("SRCF", "/src/" + src), ("REL", src.split("/", 1)[1]),
             ("SUBJ", v["project"]), ("LABELS", " ".join(v["labels"])), ("DFLAGS", v["dflags"]), ("CMAJ", str(v.get("clang_major") or 99))):
    print("%s=%s" % (k, shlex.quote(x)))
PY
)"
a=sr_build_$id; s=sr_run_$id; X=$B/xfer/$id
PD=/root/projects/CPR/patches/arvo/$SUBJ
WD=$(docker image inspect $IMG --format '{{.Config.WorkingDir}}'); WD=${WD:-/src}
log "task=$task seq=${SR_SEQ:-0} mem=${MEM:-32g} part=$part image=$IMG clang=$CMAJ fuzzer=$FZ F=$F file=$SRCF wd=$WD labels=$LABELS replay_flags=[$RF] run_flags=[$UF] disk_cap_gb=${DISK_CAP_GB:-40} start=$(date -u +%FT%TZ)"
keep_vul() {
  for f in getbc_vul.log vul_filter.out vul_snap.out; do docker cp $s:/w/$f $R/$f >/dev/null 2>&1; done
  for d in filter snapshot-high; do docker cp $s:$PD/${task}v/poc-patched/$d/uni-klee.error $R/vul_${d}_uni-klee.error >/dev/null 2>&1; done; }
keep_tables() {  # $1 bug id
  for f in high-0/table_v3.sbsv high-0/info high-0/run.stats; do docker cp $s:$PD/$1/poc-patched/$f $R/${1}_$(basename $f) >/dev/null 2>&1; done; }
drop_subject() { docker exec $s rm -rf $PD/$1 >/dev/null 2>&1; }
done_() {
  log "stage=$1 end=$(date -u +%FT%TZ)"; echo "$1" > $R/stage
  for f in gen1.json gen2.json ids.json build_vul.log build_noop.log; do docker cp $a:/w/$f $R/$f >/dev/null 2>&1; done
  keep_vul; keep_tables ${task}j; keep_tables ${task}n
  docker rm -f $a $s >/dev/null 2>&1; rm -rf "$B/xfer/$id"; exit 0; }
start_a() {
  docker rm -f $a >/dev/null 2>&1
  docker run -d --name $a --cpuset-cpus $cpus -m 32g --entrypoint bash -v $B/llvm12:/opt/llvm12:ro -v $B/gllvm:/opt/gllvm:ro -v $B/libcxx12:/opt/libcxx12:ro $IMG -c "sleep infinity" >/dev/null || return 1
  docker exec $a mkdir -p /w/bin /w/patches /w/clang12shim
  for f in driver3.c a_build.sh gen_meta3.py; do docker cp $S/$f $a:/w/$f; done
  docker exec $a mv /w/driver3.c /w/driver.c
  docker cp $S/uk-cc-a $a:/w/bin/uk-cc; docker cp $S/uk-cxx-a $a:/w/bin/uk-cxx
  docker cp $S/clang12shim/clang $a:/w/clang12shim/clang; docker cp $S/clang12shim/clang++ $a:/w/clang12shim/clang++
  for l in $LABELS; do docker cp $Q/patches/$task/$l.patch $a:/w/patches/$l.patch; done
  docker exec $a cp $SRCF /w/F_vul
}
xfer() {  # binary and bitcode store from the build container to the SymRadar container
  mkdir -p $X; docker cp $a:/w/$1.bin $X/$1.bin && docker cp $a:/bcstore $X/ && docker cp $X/$1.bin $s:/w/$1.bin && docker cp $X/bcstore $s:/; r=$?
  rm -rf "$B/xfer/$id"; return $r; }
ea() { docker exec -e WD=$WD -e DFLAGS="$DFLAGS" -e UK_CLANG_DIR=$CLANGDIR -e UK_CLANG_MAJOR=$CMAJ -e CC_IR=$CLANGDIR/clang -e CXX_IR=$CLANGDIR/clang++ $a bash -c "$1"; }
es() { docker exec -e SR_SEQ=$SR_SEQ -e UK_FILL=$FILL -e F=$F -e SR_PRELOAD=$PL -e REPLAY_FLAGS="$RF" -e RUN_FLAGS="$UF" -e DISK_CAP_GB=${DISK_CAP_GB:-40} $s bash -ic "$1" 2>/dev/null | grep -a -v "job control\|terminal process\|opam\|OPAMSWITCH\|Running as root"; }
# First stage code that a subject run wrote after log line $1.
code_after() { tail -n +$(($1 + 1)) $L | grep -a -m1 -o -E "^(L_LOADERR|T_filter|T_snapshot|D_DISKCAP_[a-z]*|M_OOM_[a-z]*|S_NOSNAP|R_NOTABLE)"; }
save_gen() { for f in gen1.json gen2.json ids.json; do docker cp $a:/w/$f $R/$f >/dev/null 2>&1; done; }
put_spec() { echo "$spec" | docker exec -i $a sh -c "cat > /w/spec1.json"; }
# Build variant $1 (joint|noop) with /w/$2 in place of F's file: incrementally, else in a fresh build container.
build_variant() {
  ea "cp /w/$2 $SRCF && UK_XCFLAGS='-w -fno-caret-diagnostics' bash /w/a_build.sh $FZ $1" > $R/bj.out 2>&1
  # An incremental build can leave the old objects in place; the binary must contain the renamed copies of F.
  if grep -q "^B_BUILT" $R/bj.out && ! ea "grep -q -a '${F}__uk1' /w/$1.bin"; then log "$1 incremental build kept old objects"; echo "B_STALE" > $R/bj.out; fi
  if ! grep -q "^B_BUILT" $R/bj.out; then
    log "$1 incremental build failed: $(grep -a '^B_' $R/bj.out | tail -1); fresh build container"
    mkdir -p $B/xfer; docker cp $a:/w/$2 $X.$2 >/dev/null 2>&1
    start_a && put_spec && docker cp $X.$2 $a:/w/$2 && ea "cp /w/$2 $SRCF && UK_XCFLAGS='-w -fno-caret-diagnostics' bash /w/a_build.sh $FZ $1" > $R/bj.out 2>&1
    rm -f "$X.$2"
  fi
  jb=$(grep -a -E "^(build_rc|B_)" $R/bj.out); echo "$jb" >> $L; : > $R/bj.out
  echo "$jb" | grep -q "^B_BUILT"; }
start_a || { log E_CONTAINER; echo E_CONTAINER > $R/stage; exit 1; }
docker exec $a test -f $SRCF || done_ E_NOFILE
if [ "$CMAJ" -le 12 ]; then CLANGDIR=$(docker exec $a sh -c 'dirname $(command -v clang)'); else CLANGDIR=/w/clang12shim; fi
log "clangdir=$CLANGDIR"
docker rm -f $s >/dev/null 2>&1
docker run -d --name $s --cpuset-cpus $cpus -m ${MEM:-32g} --memory-swap ${SWAP:-64g} --ulimit stack=-1:-1 hsh814/symradar:2025-12-24 sleep infinity >/dev/null || done_ E_CONTAINER
docker exec $s mkdir -p /w /root/.irssi
for f in s_link.sh strip_x86.py models.c env8.c ir8.py embed.py libcxx.bc gsextra.bc; do docker cp $S/$f $s:/w/$f; done; docker cp $S/subject.sh $s:/w/subject.sh
mkdir -p $X; docker cp -L $a:/tmp/poc $X/poc && docker cp $X/poc $s:/w/poc || done_ E_POC
es "cd /w; clang -w -c -emit-llvm -g -O0 models.c -o m0.bc; clang -w -c -emit-llvm -g -O0 env8.c -o m1.bc; llvm-link m0.bc m1.bc -o models.bc" >/dev/null
case $task in arvo29769) PL=/usr/lib/x86_64-linux-gnu/libcrypto.so.1.0.0;; arvo65212) PL=/usr/lib/x86_64-linux-gnu/libcrypto.so.1.1;; *) PL="";; esac; case $task in arvo38872) FILL=fill;; *) FILL="";; esac; log "preload=$PL fill=$FILL"
# 1. vulnerable build, bitcode, patch-free filter + snapshot
ea "bash /w/a_build.sh $FZ vul" >> $L
docker cp $a:/w/build_vul.log $R/build_vul.log >/dev/null 2>&1
grep -q "^B_BUILT" $L || done_ "$(grep -a '^B_' $L | tail -1)"
# 2. meta-program in the build container (a patch that also changes code outside F is left out)
spec="{\"vul\": \"/w/F_vul\", \"rel\": \"$REL\", \"name\": \"$F\", \"out\": \"/w/meta.c\", \"ids\": \"/w/gen1.json\", \"work\": \"/w/genwork\", \"patches\": [$(for l in $LABELS; do printf '{"label": "%s", "file": "/w/patches/%s.patch"},' $l $l; done | sed 's/,$//')]}"
put_spec
ea "python3 -I /w/gen_meta3.py /w/spec1.json" > $R/gen1.out 2>&1; cat $R/gen1.out >> $L
grep -q '"status": "ok"' $R/gen1.out || done_ "$(grep -o '"status": "[A-Z0-9_]*' $R/gen1.out | head -1 | cut -d'"' -f4)"
force=""
ea "python3 -I -c \"import json,sys; s=json.load(open('/w/spec1.json')); s['force']=sys.argv[1].split(); s['ids']='/w/gen2.json'; s['work']='/w/genwork2'; json.dump(s, open('/w/spec2.json','w'))\" '$force'"
ea "python3 -I /w/gen_meta3.py /w/spec2.json" > $R/gen2.out 2>&1; cat $R/gen2.out >> $L
ea "cp /w/gen2.json /w/ids.json"
n=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("n",0))' $R/gen2.out 2>/dev/null || echo 0)
[ "$n" -gt 0 ] || done_ N_NONE_ELIGIBLE
save_gen
if [ $part = joint ]; then
# 3. joint build (incremental; else a fresh build container), bitcode, full SymRadar run
build_variant joint meta.c || done_ N2_JOINT_BUILD
xfer joint || done_ N2_JOINT_XFER
es "bash /w/s_link.sh joint" | grep -a -E "^(x86_|cxx_|B_)" >> $L
grep -q "copies=$((n+1))\b" $L || done_ N2_JOINT_BUILD
log "== joint"; nl=$(wc -l < $L)
es "bash /w/subject.sh ${task}j $SUBJ $FZ $F 2 $n joint run" >> $L
keep_tables ${task}j
c=$(code_after $nl); [ -n "$c" ] && done_ "J_$c"
drop_subject ${task}j
fi
# 4. optional noop control (unchanged copy of F as patch 1), from the pristine file
if [ $part = noop ]; then
  ea "python3 -I -c \"import json; s=json.load(open('/w/spec1.json')); s.update(patches=[], noop=True, out='/w/noop.c', ids='/w/gen_noop.json', work='/w/genwork3'); json.dump(s, open('/w/spec3.json','w'))\""
  ea "python3 -I /w/gen_meta3.py /w/spec3.json" >> $L 2>&1
  if build_variant noop noop.c && xfer noop; then
    es "bash /w/s_link.sh noop" | grep -a -E "^(x86_|B_)" >> $L
    # the control program holds the original function and one copy; more copies are the patches of an earlier build
    grep -q "copies=2\b" $L || done_ N_COPIES
    log "== noop"; nl=$(wc -l < $L)
    es "bash /w/subject.sh ${task}n $SUBJ $FZ $F 3 1 noop run" >> $L
    keep_tables ${task}n
    c=$(code_after $nl); log "noop_status=${c:-ok}"
  else
    log "noop_status=N_BUILD"
  fi
fi
done_ DONE
