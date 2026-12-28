#!/bin/sh
# The native twin's object snapshot (test_snap.c): with and without the vp_native_twin hook.
set -e
cd "$(dirname "$0")"
cp ../vp_undolog.h .
clang-14 -O1 -g -fsanitize-coverage=func,trace-pc,trace-stores -I. -c mut_snap.c -o mut_snap.o
clang-14 -O0 -g -DVP_UNDER_KLEE -DVP_LOG_CAP=64 -I. -c ../vp_undolog.c -o vp_undolog_snap.o
clang-14 -O0 -g -I. -c test_snap.c -o test_snap.o
clang-14 -O0 -g -DNO_TWIN -I. -c test_snap.c -o test_snap_nt.o
clang-14 mut_snap.o vp_undolog_snap.o test_snap.o -o run_snap
clang-14 mut_snap.o vp_undolog_snap.o test_snap_nt.o -o run_snap_nt
./run_snap && ./run_snap_nt
