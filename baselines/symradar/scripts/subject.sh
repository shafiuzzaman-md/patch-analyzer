#!/bin/bash
# Inside the SymRadar container: register a subject and run SymRadar's poc-mode steps. Prints exit codes, stage codes,
# [meta-data] lines and KLEE counts only.
# $1 bug id $2 subject $3 fuzzer $4 target $5 numeric id $6 patch count $7 tag $8 steps (filter|snapshot|run)
# REPLAY_FLAGS: extra engine flags for the two PoC replay steps (filter, snapshot). RUN_FLAGS: extra engine flags for the run step.
# DISK_CAP_GB: a step is stopped when the subject directory grows past this size (a limit of our machine, code D_DISKCAP).
bug=$1; subject=$2; fz=$3; target=$4; mid=$5; n=$6; tag=$7; steps=$8
# Environment for the program under KLEE: glib's slice allocator uses calls KLEE cannot run; G_SLICE=always-malloc routes it to malloc.
export G_SLICE=always-malloc
P=/root/projects/CPR/patches/arvo/$subject/$bug
LIMIT=43200; CAP=${DISK_CAP_GB:-40}
rm -rf $P; mkdir -p $P/poc-patched
cp /w/$tag.bin $P/poc-patched/$fz; cp /w/$tag.bc $P/poc-patched/$fz.bc; cp /w/poc $P/poc-patched/poc
conf() { printf 'binary_path:%s\ntest_input_list:$POC\npoc_path:poc\nklee_flags:--link-llvm-lib=/w/models.bc%s\n' $fz "${1:+ $1}" > $P/repair.conf; }
M=/root/projects/CPR/patches/meta-data.toml
grep -q "bug_id = \"$bug\"" $M || printf '\n[[meta_data]]\nid = %s\nbug_id = "%s"\nbenchmark = "arvo"\nsubject = "%s"\ntarget = "%s"\npoc = %s\n' $mid $bug $subject $target $n >> $M
cd /root/projects/CPR
# The engine appends one line per executed instruction to uni-klee.trace.log (about 10 GB per hour on a long replay).
# SymRadar's analysis reads data.log, trace.log and bb-trace.log, not this debug trace, so it is emptied past 1 GB.
watch_disk() {
  while sleep 60; do
    for f in $P/poc-patched/*/uni-klee.trace.log; do
      if [ -f "$f" ] && [ "$(stat -c %s "$f" 2>/dev/null || echo 0)" -gt 1073741824 ]; then : > "$f"; echo 1 >> /w/${tag}_trunc; fi
    done
    gb=$(du -s -BG $P 2>/dev/null | cut -f1 | tr -d G)
    if [ "${gb:-0}" -ge "$CAP" ]; then touch /w/${tag}_diskcap; pkill -x uni-klee; break; fi
  done; }
# $1 SymRadar step, $2 its output directory, $3 name of our output file, $4 extra SymRadar arguments.
# Returns 2 on the disk cap and 3 when the step reached SymRadar's 12-hour limit.
step() {
  rm -f /w/${tag}_diskcap
  watch_disk & wd=$!
  t0=$(date +%s); k0=$(awk '/^oom_kill /{print $2}' /sys/fs/cgroup/memory.events 2>/dev/null)
  LD_PRELOAD=$SR_PRELOAD symradar.py $1 $bug --tool=poc $4 > /w/${tag}_$3.out 2>&1; rc=$?
  kill $wd 2>/dev/null; wait $wd 2>/dev/null
  s=$(( $(date +%s) - t0 ))
  echo rc_$1=$rc ${1}_s=$s disk_gb=$(du -s -BG $P 2>/dev/null | cut -f1 | tr -d G) trace_emptied=$(cat /w/${tag}_trunc 2>/dev/null | wc -l)
  # the size of the first allocation that did not fit: a small one means the address space is full, a huge one is refused natively too
  d=$(grep -a -s "deterministic space left" $P/poc-patched/$2/warnings.txt | head -1 | grep -o "allocate [0-9]*" | cut -d" " -f2); [ -n "$d" ] && echo determ_full_$1=$d
  [ -e /w/${tag}_diskcap ] && { echo D_DISKCAP_$1; return 2; }
  if [ $s -ge $LIMIT ] || grep -a -q "^Timeout [0-9]* seconds" /w/${tag}_$3.out \
     || grep -a -q -s "HaltTimer invoked" $P/poc-patched/$2/messages.txt $P/poc-patched/$2/warnings.txt $P/poc-patched/$2/info; then
    [ $1 = run ] && echo run_halted=1 || echo T_$1
    return 3
  fi
  # an engine killed by the memory cap leaves no "KLEE: done" line and the kernel counts a kill
  k1=$(awk '/^oom_kill /{print $2}' /sys/fs/cgroup/memory.events 2>/dev/null)
  if ! grep -a -q -s "KLEE: done: explored" $P/poc-patched/$2/info; then
    [ "${k1:-0}" -gt "${k0:-0}" ] && { echo M_OOM_$1; return 4; }
    echo engine_ended_early_$1=1
  fi
  return 0; }
conf "$REPLAY_FLAGS"
# The filter and the snapshot replay run side by side: the snapshot command always uses the original function (--patch-id=0),
# writes its own directory and reads nothing of the filter step. The run step starts after both have ended.
[ -n "$SR_SEQ" ] || case $steps in filter) ;; *) ( sleep 3; step snapshot snapshot-high snap "-p high" > /w/${tag}_snap.steps; echo $? > /w/${tag}_snap.rc ) & sp=$!;; esac
step filter filter filter ""; r=$?
grep -a "\[meta-data\]" $P/poc-patched/filter/data.log 2>/dev/null | sed 's/\[time [0-9]*\]//' | cut -c1-320
bad=; grep -a -q -E "LLVM ERROR|multiply defined|unable to load symbol" /w/${tag}_filter.out && { echo L_LOADERR; bad=1; }
case $steps in filter) exit 0;; esac
[ $r != 0 ] || [ -n "$bad" ] && { pkill -x uni-klee; [ -n "$sp" ] && wait $sp; exit 0; }
[ -n "$SR_SEQ" ] && { step snapshot snapshot-high snap "-p high" > /w/${tag}_snap.steps; echo $? > /w/${tag}_snap.rc; }
[ -n "$sp" ] && wait $sp; cat /w/${tag}_snap.steps; r=$(cat /w/${tag}_snap.rc)
if [ -e $P/poc-patched/snapshot-high/snapshot-last.json ]; then echo snapshot_ok; else [ $r = 0 ] && echo S_NOSNAP; exit 0; fi
case $steps in snapshot) exit 0;; esac
conf "$RUN_FLAGS"
step run high-0 run "-p high"; r=$?
[ $r = 2 ] || [ $r = 4 ] && exit 0
grep -a "\[meta-data\]" $P/poc-patched/high-0/table_v3.sbsv 2>/dev/null || echo R_NOTABLE
grep -a -E "KLEE: done: (explored|completed) paths" $P/poc-patched/high-0/info 2>/dev/null | head -4
