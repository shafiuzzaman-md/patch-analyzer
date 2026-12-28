#!/bin/bash
# getpoc.sh TID: copy the image PoC to $W/TID/poc.bin
unset DOCKER_API_VERSION
W=$RUNS_ROOT/tmp/wp_inputs; TID=$1; mkdir -p $W/$TID/in0
docker run --rm --name vp_wp_poc_${TID}_$$ --cpuset-cpus ${VP_CPUS} -v $W:/wp_inputs n132/arvo:${TID}-vul bash -c "cp /tmp/poc /wp_inputs/$TID/poc.bin; cp /tmp/poc /wp_inputs/$TID/in0/poc; chown -R $(id -u):$(id -g) /wp_inputs/$TID"
