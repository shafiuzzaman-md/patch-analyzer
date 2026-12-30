#!/bin/bash
# direct_all.sh: rebuild_cell.sh and then direct_cell.sh over cells.txt (TASK CAND BATCH N), one cell after another.
W=$WORK_ROOT/enum_direct; mkdir -p $W; cp -f en_direct.py $W/
while read t c b n; do bash rebuild_cell.sh $t $c $b $n < /dev/null; done < cells.txt
while read t c b n; do bash direct_cell.sh $t $c $b $n < /dev/null; done < cells.txt
