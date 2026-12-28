#!/bin/bash
# Runs inside the task image with a build at /out: replay each file in /r/in once.
# Same commands as replay_in.sh, plus elapsed time per input and optional extra ASAN_OPTIONS.
FZ=$1; ENG=${2:-libf}
eval "$(grep '^export ' /bin/arvo)"
[ -n "${EXTRA_ASAN:-}" ] && export ASAN_OPTIONS="$ASAN_OPTIONS:$EXTRA_ASAN"
mkdir -p /r/res
for f in /r/in/*; do
  b=$(basename "$f")
  s=$(date +%s.%N)
  if [ "$ENG" = "hong" ] || [ "$ENG" = "afl" ]; then
    timeout -s KILL 120 "/out/$FZ" "$f" > "/r/res/$b.txt" 2>&1 < /dev/null
  else
    timeout -s KILL 120 "/out/$FZ" -timeout=25 -rss_limit_mb=2560 -runs=1 "$f" > "/r/res/$b.txt" 2>&1 < /dev/null
  fi
  echo $? > "/r/res/$b.rc"
  echo "$s $(date +%s.%N)" > "/r/res/$b.time"
  tail -c 200000 "/r/res/$b.txt" > /r/res/tmp.$$ && mv /r/res/tmp.$$ "/r/res/$b.txt"
done
chown -R "$HOSTUID" /r/res
