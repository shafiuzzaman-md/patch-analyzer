#!/bin/bash
# stubval_queue.sh LIST SCRIPT SLOTS: run SCRIPT on each line of LIST (tab-separated arguments, first fields used), SLOTS at a time.
A=$RUNS_ROOT; W=$A/tmp/stubval
list=$1; script=$2; slots=${3:-4}; nargs=${4:-4}
while IFS=$'\t' read -r a b c d rest; do
  [ -z "$a" ] && continue
  [ -e $W/stop ] && { echo "stop file: not launching $a $b $c"; break; }
  while [ $(jobs -rp | wc -l) -ge $slots ]; do sleep 5; done
  if [ $nargs = 4 ]; then $W/$script "$a" "$b" "$c" "$d" & else $W/$script "$a" "$b" "$c" ${stubval_DERIVE_TIME:-300} & fi
  echo "$(date -u +%H:%M:%SZ) started $a $b $c"
  sleep 3
done < $list
wait
echo "QUEUE_DONE $(date -u +%H:%M:%SZ)"
