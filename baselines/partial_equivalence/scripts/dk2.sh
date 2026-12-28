#!/bin/bash
# run a command inside the tool's image, the data and run directories read-only and PE_ROOT writable
unset DOCKER_API_VERSION DOCKER_CONTEXT
X=${PE_ROOT:?}
D=$(cd "$(dirname "$0")" && pwd)
exec docker run --rm --network none ${BASELINE_CPUS:+--cpuset-cpus=$BASELINE_CPUS} --memory 32g --name pe_build --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e PE_ROOT=$X -e STATIC_ROOT -e TOOL_SRC -e RUNS_ROOT -e RUNS_LIST \
  -v "${DATA_ROOT:?}:$DATA_ROOT:ro" -v "${RUNS_ROOT:?}:$RUNS_ROOT:ro" -v $D:$D:ro \
  -v $X:$X -w $X --entrypoint "$1" ${TOOL_IMAGE:-patch-analyzer} "${@:2}"
