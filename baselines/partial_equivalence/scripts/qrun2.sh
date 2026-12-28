#!/bin/bash
# qrun2.sh <task> <label> <bits> <LB> <runs dir>: the analysis on one candidate against the vulnerable
# version, EqChecker then EnsembleRangeSearch, the two together limited to 20 minutes.
# PEA_HOME is the checkout of PatchImpactAnalysis. A run of the same binaries is kept.
t=$1; c=$2; bits=$3; lb=$4; R=$5
X=${PE_ROOT:?}
P=${PEA_HOME:?}
D=$X/$R/$t/$c
Q=$X/work/$t/$c/qpe
sig=$(cat $Q/qpe_vul $Q/qpe_cand | sha256sum | cut -c1-16)
if [ -e $D ]; then
  [ "$(cat $D/sig 2>/dev/null)" = "$sig" ] && [ -e $D/status ] && { echo "kept $D"; exit 0; }
  mkdir -p $X/${R}_aside/$t; mv $D $X/${R}_aside/$t/$c.$(date +%s)
fi
mkdir -p $D
cp $Q/qpe_vul $D/oldV
cp $Q/qpe_cand $D/newV
echo "$bits $lb" > $D/args
echo $sig > $D/sig
cd $P
s0=$(date +%s.%N)
timeout -k 30 1200 bash -c "
  ../venv/bin/python EqChecker.py --b1 oldV --b2 newV --fn qpe_entry --r int --LB $lb --home $D/ > $D/eqchecker.log 2>&1
  echo eqchecker_exit \$? > $D/eq_exit
  if [ -f $D/Resultqpe_entryNEQ.smt2 ] && [ -f $D/Resultqpe_entryEQ.smt2 ]; then
    ../venv/bin/python EnsembleRangeSearch.py $D/Resultqpe_entryNEQ.smt2 $D/Resultqpe_entryEQ.smt2 $bits $D/ > $D/range.log 2>&1
    echo range_exit \$? > $D/range_exit
  fi
"
rc=$?
s1=$(date +%s.%N)
echo "$rc $s0 $s1" > $D/status
