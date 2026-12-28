#!/bin/sh
# Region-diff tests: (1) synthetic same-shape-added-guard, (2) real git__strntol64.
cd "$(dirname "$0")"
echo "== synthetic: same-shape added guard =="
python3 test_synthetic.py || exit 1
echo
echo "== real libgit2 git__strntol64 =="
python3 test_real.py || exit 1
echo
echo "== a change of which local a block reads =="
python3 test_swapargs.py || exit 1
echo
echo "== an inverted condition =="
python3 test_invert.py || exit 1
