#!/bin/bash
# getpoc.sh TID: copy the image PoC to $W/TID/poc.bin
unset DOCKER_API_VERSION
W=$RUNS_ROOT/tmp/rep/wp; TID=$1; mkdir -p $W/$TID/in0
docker run --rm --name vp_rep_poc_${TID}_$$ --cpuset-cpus ${VP_CPUS} -v $W:/wp n132/arvo:${TID}-vul bash -c "cp /tmp/poc /wp/$TID/poc.bin; cp /tmp/poc /wp/$TID/in0/poc; chown -R $(id -u):$(id -g) /wp/$TID"
