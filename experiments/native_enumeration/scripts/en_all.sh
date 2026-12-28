#!/bin/bash
O=$WORK_ROOT/enum; cd $O; unset DOCKER_API_VERSION
: > run_all.log
while read t c b n; do
  while [ "$(docker ps --format '{{.Names}}' | grep -c '^vp_bl2_')" -ge 6 ]; do sleep 3; done
  [ "$(df --output=avail -BG /data | tail -1 | tr -d ' G')" -lt 60 ] && { echo "STOP: /data below 60 GB" >> run_all.log; break; }
  bash en_host.sh $t $c $b $n >> run_all.log 2>&1 &
  sleep 1
done < cells.txt
wait; echo ALLDONE >> run_all.log
