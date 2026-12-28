#!/bin/bash
# run_in.sh FUZZER TAG: inside the vul_commit image with a vul_commit build out dir at /out, run
# /out/FUZZER on every file of /wp_fix_commit/$TID/w, write /wp_fix_commit/$TID/res/<file>.TAG.txt, print one summary line per input.
FZ=$1; TAG=$2; R=/wp_fix_commit/$TID/res; mkdir -p $R
export ASAN_OPTIONS=detect_leaks=0:symbolize=1:allocator_may_return_null=1:handle_abort=1
[ -x /out/llvm-symbolizer ] && export ASAN_SYMBOLIZER_PATH=/out/llvm-symbolizer
for f in /wp_fix_commit/$TID/w/*; do n=$(basename $f)
  ( cd /tmp && timeout 300 /out/$FZ $f > $R/$n.$TAG.txt 2>&1 ); rc=$?
  s=$(grep -m1 "SUMMARY: \|ERROR: AddressSanitizer\|ERROR: libFuzzer\|ERROR: UndefinedBehavior" $R/$n.$TAG.txt | cut -c1-150)
  fr=$(grep -m2 "^ *#[0-9]" $R/$n.$TAG.txt | sed "s/^ *//" | cut -c1-100 | tr "\n" ";")
  echo "$n $TAG rc=$rc | $s | $fr"
done
chown -R $HOSTUID /wp_fix_commit/$TID/res 2>/dev/null
