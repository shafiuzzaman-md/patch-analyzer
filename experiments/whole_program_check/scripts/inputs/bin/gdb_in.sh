#!/bin/bash
# gdb_in.sh FUZZER INSUB TAG BP: run /out/FUZZER on each input of /wp_inputs/$TID/INSUB under gdb with the breakpoint
# commands of /wp_inputs/$TID/BP; output /wp_inputs/$TID/gdb/INSUB/<file>.TAG.txt; prints the ENTRY lines.
FZ=$1; IN=$2; TAG=$3; BP=$4; R=/wp_inputs/$TID/gdb/$IN; mkdir -p $R
command -v gdb >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gdb) >/dev/null 2>&1
export ASAN_OPTIONS=detect_leaks=0:symbolize=0:allocator_may_return_null=1:abort_on_error=0
for f in /wp_inputs/$TID/$IN/*; do n=$(basename $f)
  { echo "set pagination off"; echo "set confirm off"; echo "set print elements 0"; cat /wp_inputs/$TID/$BP; echo "run $f"; } > /tmp/c.gdb
  ( cd /tmp && timeout 600 gdb -q -batch -x /tmp/c.gdb /out/$FZ > $R/$n.$TAG.txt 2>&1 )
  echo "$n $TAG entries=$(grep -c ^ENTRY $R/$n.$TAG.txt) $(grep ^ENTRY $R/$n.$TAG.txt | sort | uniq -c | sort -rn | head -4 | tr -s " " | tr "\n" ";" | cut -c1-300)"
done
chown -R $HOSTUID /wp_inputs/$TID/gdb 2>/dev/null
