#!/bin/bash
# ablate_env_queue.sh: the environment ablation over the settled patch cells with a symbolic verdict.
# Phase 1: tmp/ablate_env/ablate_list.tsv (tasks outside the selected rerun), at most 4 cells at once while the
# selected rerun runs, 8 once it has ended. Phase 2: the rerun's tasks from their own run directories, each once TASK_DONE.
A=$RUNS_ROOT; O=$A/tmp/ablate_env; LOG=$DATA_ROOT/tmp/queue/LOG.md
running() { ps -eo args | grep -E "^bash $A/tmp/ablate_env.sh " | sort -u | wc -l; }
rerun_on() { ps -eo args | grep -qE "^bash $A/tmp/(lead_pa_final.sh|run_task_fs_one_nc.sh fa[0-9][0-9] )"; }
cap() { rerun_on && echo 4 || echo 8; }
free_ok() { [ "$(df --output=avail -BG / | tail -1 | tr -d ' G')" -ge 80 ] && [ "$(df --output=avail -BG /data | tail -1 | tr -d ' G')" -ge 60 ]; }
done_cell() { awk -F'\t' -v t="$1" -v c="$2" -v b="$3" '$1==t && $2==c && $4==b {f=1} END {exit !f}' $O/results.tsv 2>/dev/null; }
one() { # batch task cand n recorded
  done_cell "$2" "$3" "$1" && return
  [ -f $O/stop ] && return
  while [ "$(running)" -ge "$(cap)" ] || ! free_ok; do sleep 30; [ -f $O/stop ] && return; done
  nohup bash $A/tmp/ablate_env.sh "$1" "$2" "$3" "$4" "$5" >> $O/queue_cells.out 2>&1 < /dev/null &
  sleep 5
}
echo "- $(date -u +%FT%TZ)  environment ablation queue started (tmp/ablate_env_queue.sh): $(wc -l < $O/ablate_list.tsv) settled patch cells judged again on H with the own harness off (VP_CANDIDATE_HARNESS=shared), each in its own tree under /data, containers *_ab, no batch record written; results tmp/ablate_env/results.tsv" >> $LOG
while IFS=$'\t' read -r b t c n rec; do [ -z "$b" ] && continue; one "$b" "$t" "$c" "$n" "$rec"; done < $O/ablate_list.tsv
# phase 2: the selected rerun's tasks, from the run directory that settled each
for i in $(seq 1 2000); do
  [ -f $O/stop ] && break
  pend=0
  for t in $(grep -v "^#" $A/tmp/final_rerun.txt | grep .); do
    p=$(grep -l "^== $t " $A/fa[0-9][0-9]/progress.txt 2>/dev/null | tail -1)
    [ -n "$p" ] && grep -q "^TASK_DONE" "$p" || { pend=$((pend+1)); continue; }
    b=$(basename $(dirname $p))
    grep -E "^$t [a-z_0-9]+: ${t}_[a-z_0-9]+_N[0-9]+: (Complete fix|Incomplete fix)" "$p" | grep -v "BOUNDED_" | grep -v "^$t noop:" | while read -r line; do
      c=$(echo "$line" | awk '{print $2}' | tr -d ':'); n=$(echo "$line" | grep -oE "_N[0-9]+:" | head -1 | tr -d '_N:')
      rec=$(echo "$line" | sed -E "s/^[^:]+: [^:]+: //; s/ (own|shared_harness|none).*//")
      one "$b" "$t" "$c" "$n" "$rec"
    done
  done
  [ "$pend" = 0 ] && ! rerun_on && break
  sleep 600
done
wait
echo "- $(date -u +%FT%TZ)  environment ablation queue finished: $(wc -l < $O/results.tsv) cells in tmp/ablate_env/results.tsv" >> $LOG
