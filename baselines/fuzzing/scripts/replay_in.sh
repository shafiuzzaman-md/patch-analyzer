#!/bin/bash
# Runs inside the task image with a build mounted at /out: replay each file in /r/in.
FZ=$1; ENG=${2:-libf}
eval "$(grep '^export ' /bin/arvo)"
mkdir -p /r/res
for f in /r/in/*; do
  b=$(basename "$f")
  if [ "$ENG" = "hong" ] || [ "$ENG" = "afl" ]; then
    timeout -s KILL 120 "/out/$FZ" "$f" > "/r/res/$b.txt" 2>&1
  else
    timeout -s KILL 120 "/out/$FZ" -timeout=25 -rss_limit_mb=2560 -runs=1 "$f" > "/r/res/$b.txt" 2>&1
  fi
  echo $? > "/r/res/$b.rc"
done
chown -R "$HOSTUID" /r/res
