#!/bin/bash
# e3408_queue.sh: the four patches of arvo3408, one after another.
A=$RUNS_ROOT; W=$A/tmp/e3408
for c in patched claude_opus_4_6__stage4_passed gemini_3_1_pro__stage4_passed gpt_5_4_codex__stage4_passed; do
  bash $W/e3408_cell.sh BATCH arvo3408 $c 2
done
echo "e3408_QUEUE_DONE $(date -Is)" >> $W/queue.log
