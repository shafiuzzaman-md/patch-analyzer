A=$RUNS_ROOT
while read t c b n; do
  tool=$A/$b/$t/tool_$c
  W=$(ls -dt $tool/src/work/work_${t}_${c}_N${n}_zs 2>/dev/null | head -1)
  echo "$t $c $b N=$n W=$([ -n "$W" ] && echo y || echo n) poc_replay=$([ -x "$W/poc_replay/replay" ] && echo y || echo n) vul_witness=$([ -x "$W/vul_witness/replay" ] && echo y || echo n) handoff=$([ -f "$W/handoff.json" ] && echo y || echo n)"
done
