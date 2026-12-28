#!/bin/bash
# allwit_queue.sh: allwit_cell.sh over $W/cells.txt, at most 6 at once; stops launching when / has less than
# 100 GB free or the load is above the runner's load gate. Then allwit_wr.sh over $W/wr.txt, one at a time.
A=$RUNS_ROOT; W=$A/tmp/allwit
F=$DATA_ROOT/tmp/queue/
running() { ps -eo args | grep -E "^bash $W/allwit_cell.sh " | sort -u | wc -l; }
gate() { lg=$(cat $F/load_gate 2>/dev/null || echo 80); while :; do
  l=$(cut -d" " -f1 /proc/loadavg | cut -d. -f1); free=$(df --output=avail -BG / | tail -1 | tr -d " G")
  [ "$(running)" -lt 6 ] && [ "$l" -lt "$lg" ] && [ "$free" -ge 100 ] && return; sleep 20; done; }
while read -r t s b c n; do [ -z "$t" ] && continue
  [ -s $W/wr/${t}_${s}/run.out ] && grep -q WRJSON $W/wr/${t}_${s}/run.out && continue
  bash $W/allwit_wr.sh $t $s $b $c $n >> $W/wr.log 2>&1
done < $W/wr.txt
echo "allwit_WR_DONE $(date -Is)" >> $W/queue.log
while read -r k b t c n ws pr; do [ -z "$k" ] && continue
  grep -qP "^$k\t$b\t$t\t$c\t" $W/results.tsv 2>/dev/null && continue
  gate; nohup bash $W/allwit_cell.sh $k $b $t $c $n $ws $pr > /dev/null 2>&1 < /dev/null & sleep 8
done < $W/cells.txt
wait
echo "allwit_QUEUE_DONE $(date -Is)" >> $W/queue.log
