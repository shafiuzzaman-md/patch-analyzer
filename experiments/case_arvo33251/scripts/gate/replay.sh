#!/bin/bash
# c33251: replay the recorded crashing input and a domain variant of the PoC on the fuzzing-check builds of arvo33251
unset DOCKER_API_VERSION
B=$BASELINES_ROOT/fuzz
S=$WORK_ROOT/c33251
mkdir -p $S/in
cp $B/xcheck/arvo33251_dev/in/input $S/in/crash_input
cp $B/work/arvo33251/vul/build/poc $S/in/poc 2>/dev/null || cp $B/work/arvo33251/vul/build/poc/* $S/in/ 2>/dev/null
python3 - <<PY
import os
S="$S"
p=open(S+"/in/poc","rb").read()
print("poc bytes", len(p), p[:8].hex(), p[91:103].hex(), p[165:173].hex())
q=bytearray(p); q[1:5]=bytes([0x7f,0xff,0xff,0xff])
open(S+"/in/poc_len7fffffff","wb").write(bytes(q))
q=bytearray(p); q[1:5]=bytes([0x00,0x00,0x00,0x05])
open(S+"/in/poc_len5","wb").write(bytes(q))
PY
for c in vul dev claude gpt; do
  R=$S/res_$c; mkdir -p $R/in; cp $S/in/* $R/in/
  docker run --rm --name vp_c33251_replay_$c --cpuset-cpus 40 -e HOSTUID=$(id -u) \
    -v $B/work/arvo33251/$c/build/out:/out:ro -v $R:/r -v $B/bin:/fzbin:ro n132/arvo:33251-vul \
    bash /fzbin/replay_in.sh decompress_frame_fuzzer libf >/dev/null 2>&1
  for f in crash_input poc poc_len7fffffff poc_len5; do
    echo "$c $f rc=$(cat $R/res/$f.rc 2>/dev/null) $(grep -m1 "ERROR: AddressSanitizer\|ERROR: libFuzzer" $R/res/$f.txt | cut -c1-110) | $(grep -m1 "#1 " $R/res/$f.txt | sed "s/^ *//" | cut -c1-90)"
  done
done
