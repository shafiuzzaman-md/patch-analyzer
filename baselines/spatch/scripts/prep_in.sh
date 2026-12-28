#!/bin/bash
# Runs inside the task image. $1 = project dir (git repo root, e.g. /src/libssh).
# Makes one commit per candidate patch on top of a "base" commit of the vulnerable tree,
# then builds the base once with a logging compiler wrapper to produce SPatch's makelog.
P=$1
W0=$PWD  # image WORKDIR; build.sh expects to start here
cd "$P" || { echo "NO_PROJECT_DIR" > /w/prep_status; exit 2; }
git config --global user.email spatch@local; git config --global user.name spatch
git config --global --add safe.directory '*'
git add -A . > /dev/null 2>&1
git commit -q --allow-empty --no-verify -m spatch_base || { echo "BASE_COMMIT_FAIL" > /w/prep_status; exit 2; }
git tag -f spatch_base > /dev/null
: > /w/apply_status.txt
try_apply() { # $1 diff file; echoes how it applied
  local f=$1 d p F
  for d in "$P" /src $(ls -d /src/*/); do for p in 1 0 2 3; do
    if (cd "$d" && git apply -p$p --check "$f" > /dev/null 2>&1); then (cd "$d" && git apply -p$p "$f") && { echo "$d git p$p"; return 0; }; fi
  done; done
  for F in 0 2; do for d in "$P" /src $(ls -d /src/*/); do for p in 1 0 2 3; do
    if patch -d "$d" -p$p --dry-run -F$F -f -s < "$f" > /dev/null 2>&1; then patch -d "$d" -p$p -F$F -f --no-backup-if-mismatch -s < "$f" > /dev/null 2>&1 && { echo "$d patch p$p F$F"; return 0; }; fi
  done; done; done
  for d in "$P" /src $(ls -d /src/*/); do for p in 1 2 0 3; do
    if patch -d "$d" -p$p -F5 --ignore-whitespace --dry-run -f -s < "$f" > /dev/null 2>&1; then patch -d "$d" -p$p -F5 --ignore-whitespace -f --no-backup-if-mismatch -s < "$f" > /dev/null 2>&1 && { echo "$d fuzzy p$p F5"; return 0; }; fi
  done; done
  return 1
}
for c in dev claude gemini gpt; do
  git checkout -qf spatch_base
  if [ ! -f /w/patches/$c.diff ]; then echo "$c NOPATCH" >> /w/apply_status.txt; continue; fi
  how=$(try_apply /w/patches/$c.diff)
  if [ -z "$how" ] && [ -f /w/patches/${c}_min.diff ]; then how=$(try_apply /w/patches/${c}_min.diff) && how="$how mincontext"; fi
  if [ -z "$how" ]; then echo "$c NOAPPLY" >> /w/apply_status.txt; git checkout -qf spatch_base; continue; fi
  find "$P" -name '*.rej' -newer /w/patches/$c.diff -delete 2>/dev/null
  git add -A . > /dev/null 2>&1
  if git diff --cached --quiet; then echo "$c EMPTY_IN_REPO $how" >> /w/apply_status.txt; git checkout -qf spatch_base; continue; fi
  git commit -q --no-verify -m spatch_$c && git tag -f spatch_$c > /dev/null
  echo "$c OK $how" >> /w/apply_status.txt
done
git checkout -qf spatch_base
# build base once; the task's clang/clang++ are wrapped in place so CC/CXX (and CMake caches, AFL/honggfuzz
# compiler drivers) stay exactly as in the image
eval "$(grep '^export ' /bin/arvo 2>/dev/null)"
RC=$(readlink -f /usr/local/bin/clang); RCXX=$(readlink -f /usr/local/bin/clang++)
for b in clang clang++; do
  r=$RC; [ $b = clang++ ] && r=$RCXX
  if [ -n "$r" ] && [ ! -e /usr/local/bin/$b.spatch_orig ]; then
    mv /usr/local/bin/$b /usr/local/bin/$b.spatch_orig
    sed "s|@ME@|$b|g; s|@REAL@|$r|g" /sp/bin/clangwrap > /usr/local/bin/$b && chmod +x /usr/local/bin/$b
  fi
done
export SPATCH_LOG=/w/makelog.raw
: > $SPATCH_LOG
cd "$W0"
compile > /w/build.log 2>&1
echo $? > /w/compile_rc
unset SPATCH_LOG
echo /usr/local/bin/clang > /w/real_cc
chmod -R a+rwX /w 2>/dev/null
echo DONE > /w/prep_status
