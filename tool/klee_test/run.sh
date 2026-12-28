#!/bin/sh
# Reading KLEE's output: the per-path witness and record, and whether the run exploration_completed.
cd "$(dirname "$0")"
python3 test_ktest.py || exit 1
echo
python3 test_kleefacts.py || exit 1
