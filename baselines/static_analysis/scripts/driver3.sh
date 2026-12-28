#!/bin/bash
# driver3.sh JOBLIST [P]: every job of JOBLIST inside the container, P at a time
D=$(cd "$(dirname "$0")" && pwd)
L=$1; P=${2:-8}
xargs -a "$L" -P "$P" -L 1 sh -c 'python3 '"$D"'/run_unit.py "$0" "$1" "$2" 2>&1 | tail -n 1' >> "$L.done"
echo ALLDONE >> "$L.done"
