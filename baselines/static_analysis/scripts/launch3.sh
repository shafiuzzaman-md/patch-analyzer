#!/bin/bash
# launch3.sh TAG [P]: run the missing results detached, P jobs at a time
unset DOCKER_API_VERSION DOCKER_CONTEXT
S=${CODEQL_ROOT:?}
S3=${STATIC_ROOT:?}
D=$(cd "$(dirname "$0")" && pwd)
tag=$1; P=${2:-8}
docker ps --format '{{.Names}}' | grep -q '^static_baselines_' && { echo "REFUSED: a static run is live"; exit 1; }
STATIC_ROOT=$S3 python3 $D/mkjobs3.py $S3/jobs_$tag.txt
docker run -d --rm --name static_baselines_$tag ${BASELINE_CPUS:+--cpuset-cpus $BASELINE_CPUS} --memory 48g -u "$(id -u):$(id -g)" -e HOME=/tmp \
  -e STATIC_ROOT=$S3 -e CODEQL_ROOT=$S ${STATIC_PREV_ROOT:+-v $STATIC_PREV_ROOT:$STATIC_PREV_ROOT:ro} \
  -v $S:$S:ro -v $D:$D:ro -v $S3:$S3 ${STATIC_IMAGE:-static-baselines} \
  bash $D/driver3.sh $S3/jobs_$tag.txt $P | cut -c1-12
