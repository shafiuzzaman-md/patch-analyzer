#!/bin/bash
# Runs inside the task image: apply /w/patch.diff (if any), rebuild, copy /out to /w/out.
FZ=$(grep -o '/out/[^ ]*' /bin/arvo | head -1 | sed 's|/out/||')
echo "$FZ" > /w/fuzzer
sha256sum "/out/$FZ" | cut -d' ' -f1 > /w/sha_before
# driver: honggfuzz binaries print a honggfuzz usage line for -help=1
if grep -qa HonggfuzzRunFromFile "/out/$FZ"; then echo hong > /w/engine
elif grep -qa __afl_area_ptr "/out/$FZ" && [ -x /out/afl-fuzz ]; then echo afl > /w/engine
else echo libf > /w/engine; fi
fin() { mkdir -p /w/out && cp -a /out/. /w/out/ 2>/dev/null; chown -R "$HOSTUID" /w; }
if [ -f /w/patch.diff ]; then
  applied=
  # try git apply then patch, exact first
  for d in "$PWD" /src $(ls -d /src/*/); do
    for p in 1 0 2 3; do
      if (cd "$d" && git apply -p$p --check /w/patch.diff > /dev/null 2>&1); then
        (cd "$d" && git apply -p$p -v /w/patch.diff > /w/apply.log 2>&1) && applied="$d git p$p"
        break 2
      fi
    done
  done
  if [ -z "$applied" ]; then
    for F in 0 2; do
      for d in "$PWD" /src $(ls -d /src/*/); do
        for p in 1 0 2 3; do
          if patch -d "$d" -p$p --dry-run -F$F -f -s < /w/patch.diff > /dev/null 2>&1; then
            patch -d "$d" -p$p -F$F -f < /w/patch.diff > /w/apply.log 2>&1 && applied="$d patch p$p F$F"
            break 3
          fi
        done
      done
    done
  fi
  # last resort: fuzzy, whitespace-insensitive
  if [ -z "$applied" ]; then
    for d in "$PWD" /src $(ls -d /src/*/); do
      for p in 1 2 0 3; do
        if patch -d "$d" -p$p -F5 --ignore-whitespace --dry-run -f -s < /w/patch.diff > /dev/null 2>&1; then
          patch -d "$d" -p$p -F5 --ignore-whitespace -f < /w/patch.diff > /w/apply.log 2>&1 && applied="$d fuzzy p$p F5"
          break 2
        fi
      done
    done
  fi
  # last resort: same added/removed lines, minimal context (patch base newer than the image)
  if [ -z "$applied" ] && [ -f /w/patch_min.diff ]; then
    for d in "$PWD" /src $(ls -d /src/*/); do
      for p in 1 2 0 3; do
        if patch -d "$d" -p$p -F2 --ignore-whitespace --dry-run -f -s < /w/patch_min.diff > /dev/null 2>&1; then
          patch -d "$d" -p$p -F2 --ignore-whitespace -f < /w/patch_min.diff > /w/apply.log 2>&1 && applied="$d mincontext p$p"
          break 2
        fi
      done
    done
  fi
  if [ -z "$applied" ]; then echo NOAPPLY > /w/apply_status; chown -R "$HOSTUID" /w; exit 3; fi
  echo "$applied" > /w/apply_status
  # record which files the patch touched, for an audit
  D=$(echo "$applied" | awk '{print $1}')
  (cd "$D" && git diff --stat 2>/dev/null | tail -20) > /w/diffstat.txt 2>/dev/null
else
  echo "none" > /w/apply_status
fi
eval "$(grep '^export ' /bin/arvo)"
compile > /w/build.log 2>&1
rc=$?
echo $rc > /w/compile_rc
sha256sum "/out/$FZ" | cut -d' ' -f1 > /w/sha_after
timeout 300 "/out/$FZ" "/tmp/poc" > /w/poc_replay.txt 2>&1
echo $? > /w/poc_rc
tail -c 300000 /w/poc_replay.txt > /w/poc_replay.tmp && mv /w/poc_replay.tmp /w/poc_replay.txt
cp /tmp/poc /w/poc
fin
exit $rc
