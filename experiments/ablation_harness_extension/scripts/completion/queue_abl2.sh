#!/bin/bash
# queue_abl2.sh: the environment ablation over tmp/abl2/list.tsv, at most 6 at once, symbolic verdicts first.
A=$RUNS_ROOT; O=$A/tmp/abl2
running() { ps -eo args | grep -E "^bash $A/tmp/abl2/ablate_env_abl2.sh " | sort -u | wc -l; }
free_ok() { [ "$(df --output=avail -BG / | tail -1 | tr -d ' G')" -ge 250 ]; }
done_cell() { awk -F'\t' -v t="$1" -v c="$2" -v b="$3" '$1==t && $2==c && $4==b {f=1} END {exit !f}' $O/results.tsv 2>/dev/null; }
one() { done_cell "$2" "$3" "$1" && return; [ -f $O/stop ] && return
  while [ "$(running)" -ge 6 ] || ! free_ok; do sleep 30; [ -f $O/stop ] && return; done
  nohup bash $A/tmp/abl2/ablate_env_abl2.sh "$1" "$2" "$3" "$4" "$5" "$6" >> $O/queue_cells.out 2>&1 < /dev/null &
  sleep 5; }
for k in sym bounded; do
  while IFS=$'\t' read -r b t c n rec kind; do [ -z "$b" ] && continue; [ "$kind" = "$k" ] || continue; one "$b" "$t" "$c" "$n" "$rec" "$kind"; done < $O/list.tsv
done
wait
echo "QUEUE_DONE $(date -u +%FT%TZ) $(wc -l < $O/results.tsv) rows" >> $O/queue.out
