#!/bin/sh
# Native round-trip test for the undo log. mut.c instrumented; runtime+harness not.
set -e
cd "$(dirname "$0")"
cp ../vp_undolog.h .
clang-14 -O0 -g -fsanitize-coverage=func,trace-pc,trace-stores -I. -c mut.c -o mut.o
clang-14 -O0 -g -DVP_LOG_CAP=512 -I. -c ../vp_undolog.c -o vp_undolog.o
clang-14 -O0 -g -I. -c test_undolog.c -o test_undolog.o
clang-14 mut.o vp_undolog.o test_undolog.o -o run_test
./run_test

echo
clang-14 -O0 -g -I. -c test_obs.c -o test_obs.o
clang-14 -O0 -g -DVP_LOG_CAP=4096 -I. -c ../vp_undolog.c -o vp_undolog_obs.o   # room for a 20000-byte write
clang-14 vp_undolog_obs.o test_obs.o -o run_obs
./run_obs

echo
clang-14 -O0 -g -DVP_SINK_OBJECT=1 -I. -c ../vp_probes.c -o vp_probes_sink.o
clang-14 -O0 -g -I. -c test_sink.c -o test_sink.o
clang-14 vp_probes_sink.o vp_undolog.o test_sink.o -o run_sink
./run_sink
