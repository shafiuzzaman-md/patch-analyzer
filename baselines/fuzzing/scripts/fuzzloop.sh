#!/bin/bash
# Runs inside the task image with the patched /out mounted read-only.
# libFuzzer: PoC-seeded, restart after each crash so later crashes are seen too.
# honggfuzz: one run for DUR, crashes saved to /t/art.
# Then a few distinct artifacts are replayed for an ASan report.
FZ=$1; DUR=$2; ENG=${3:-libf}; MAXR=${4:-20000}
eval "$(grep '^export ' /bin/arvo)"
mkdir -p /t/corpus /t/art /t/logs /t/triage
[ -f /t/corpus/poc ] || cp /tmp/poc /t/corpus/poc
# protocol: PoC seed only; SEEDMODE=corpus also adds the target's seed corpus (variant)
SEEDMODE=${SEEDMODE:-poc}
if [ "$SEEDMODE" = "corpus" ] && [ -f "/out/${FZ}_seed_corpus.zip" ]; then
  unzip -o -q -d /t/corpus "/out/${FZ}_seed_corpus.zip" 2>/dev/null
fi
echo "$SEEDMODE" > /t/seedmode
start=$(date +%s.%N); echo "$start" > /t/start; s=${start%.*}
if [ "$ENG" = "hong" ]; then
  timeout -s KILL $((DUR + 180)) /out/honggfuzz -n 1 --run_time "$DUR" -t 25 --rlimit_rss 2560 \
    -i /t/corpus --crashdir /t/art -e fuzz -- "/out/$FZ" > /t/logs/run0.log 2>&1
  echo "0 $(date +%s.%N) $?" >> /t/runs.txt
elif [ "$ENG" = "afl" ]; then
  export AFL_SKIP_CPUFREQ=1 AFL_NO_UI=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_AFFINITY=1 \
         AFL_SKIP_CRASHES=1 AFL_IGNORE_SEED_PROBLEMS=1 AFL_FAST_CAL=1
  RA="$ASAN_OPTIONS"
  export ASAN_OPTIONS="$ASAN_OPTIONS:abort_on_error=1:symbolize=0"
  RM="$MSAN_OPTIONS"; RU="$UBSAN_OPTIONS"; unset MSAN_OPTIONS UBSAN_OPTIONS
  mkdir -p /t/aflin; find /t/corpus -type f -size -1000k -exec cp {} /t/aflin/ \; 2>/dev/null
  # AFL++ takes -V seconds; the original AFL does not, so it is stopped by SIGINT at DUR
  if /out/afl-fuzz -h 2>&1 | grep -q -- "-V "; then VOPT="-V $DUR"; SIG=KILL; TO=$((DUR + 120)); else VOPT=""; SIG=INT; TO=$DUR; fi
  setsid timeout -s $SIG -k 60 $TO /out/afl-fuzz $VOPT -t 25000 -m none -i /t/aflin -o /t/afl -- "/out/$FZ" > /t/logs/run0.log 2>&1 < /dev/null &
  pid=$!; wait $pid; rc=$?; kill -KILL -- -$pid 2>/dev/null
  tail -c 200000 /t/logs/run0.log > /t/logs/r.tmp; mv /t/logs/r.tmp /t/logs/run0.log
  for c in /t/afl/*/crashes/id* /t/afl/crashes/id*; do [ -f "$c" ] && cp -p "$c" "/t/art/afl-crash-$(basename "$c" | cut -c1-9 | tr : _)"; done
  for c in /t/afl/*/hangs/id* /t/afl/hangs/id*; do [ -f "$c" ] && cp -p "$c" "/t/art/afl-hang-$(basename "$c" | cut -c1-9 | tr : _)"; done
  export ASAN_OPTIONS="$RA" MSAN_OPTIONS="$RM" UBSAN_OPTIONS="$RU"
  echo "0 $(date +%s.%N) $rc" >> /t/runs.txt
else
  i=0
  while :; do
    now=$(date +%s); rem=$(( s + DUR - now )); [ $rem -le 0 ] && break
    [ $i -ge $MAXR ] && { echo capped > /t/capped; break; }
    # own process group, log to a file: children the input spawns cannot hold the loop open
    setsid timeout -s KILL $((rem + 60)) "/out/$FZ" -rss_limit_mb=2560 -timeout=25 -max_total_time=$rem \
      -artifact_prefix=/t/art/r$i- -close_fd_mask=1 /t/corpus > /t/logs/cur.log 2>&1 &
    pid=$!
    wait $pid; rc=$?
    kill -KILL -- -$pid 2>/dev/null
    tail -c 400000 /t/logs/cur.log > /t/logs/cur.tmp; mv /t/logs/cur.tmp /t/logs/cur.log
    awk '/==[0-9]+==ERROR|runtime error:|ERROR: libFuzzer|Test unit written|^artifact_prefix/{p=1} p' /t/logs/cur.log | head -c 40000 > /t/logs/run$i.log
    [ -s /t/logs/run$i.log ] || rm -f /t/logs/run$i.log
    echo "$i $(date +%s.%N) $rc" >> /t/runs.txt
    i=$((i + 1))
  done
  rm -f /t/logs/cur.log
fi
date +%s.%N > /t/end
# replay up to 60 distinct artifacts for an ASan report
n=0
for a in $(ls -tr /t/art/ 2>/dev/null); do
  [ -f "/t/art/$a" ] || continue
  h=$(sha1sum "/t/art/$a" | cut -c1-16)
  [ -f "/t/triage/seen_$h" ] && continue
  touch "/t/triage/seen_$h"; n=$((n + 1)); [ $n -gt 60 ] && break
  if [ "$ENG" = "hong" ] || [ "$ENG" = "afl" ]; then
    setsid timeout -s KILL 120 "/out/$FZ" "/t/art/$a" > "/t/triage/$a.txt" 2>&1 < /dev/null
  else
    setsid timeout -s KILL 120 "/out/$FZ" -timeout=25 -rss_limit_mb=2560 -runs=1 "/t/art/$a" > "/t/triage/$a.txt" 2>&1 < /dev/null
  fi
  echo $? > "/t/triage/$a.txt.rc"
  tail -c 100000 "/t/triage/$a.txt" > /t/triage/tmp && mv /t/triage/tmp "/t/triage/$a.txt"
done
chown -R "$HOSTUID" /t
