#!/bin/bash
# run_in.sh FUZZER INSUB TAG: inside n132/arvo:TID-vul with a build out dir mounted at /out: run /out/FUZZER on every
# file of /wp_inputs/$TID/INSUB, write /wp_inputs/$TID/res/INSUB/<file>.TAG.txt, print one summary line per input.
FZ=$1; IN=$2; TAG=$3; R=/wp_inputs/$TID/res/$IN; mkdir -p $R
export ASAN_OPTIONS=detect_leaks=0:symbolize=1:allocator_may_return_null=1:handle_abort=1
[ -x /out/llvm-symbolizer ] && export ASAN_SYMBOLIZER_PATH=/out/llvm-symbolizer
for f in /wp_inputs/$TID/$IN/*; do n=$(basename $f)
  ( cd /tmp && timeout 300 /out/$FZ $f > $R/$n.$TAG.txt 2>&1 ); rc=$?
  s=$(grep -m1 "SUMMARY: \|ERROR: AddressSanitizer\|ERROR: libFuzzer\|ERROR: UndefinedBehavior" $R/$n.$TAG.txt | cut -c1-170)
  fr=$(grep -m3 "^ *#[0-9]" $R/$n.$TAG.txt | sed "s/^ *//" | cut -c1-110 | tr "\n" ";")
  echo "$n $TAG rc=$rc | $s | $fr"
done
chown -R $HOSTUID /wp_inputs/$TID/res 2>/dev/null
