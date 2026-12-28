#!/bin/bash
# pub_run.sh <task> <label> <function> <LB>: the implementation as published on the function itself, angr's own symbolic registers, no harness
t=$1; c=$2; fn=$3; lb=$4
P=${PEA_HOME:?}
D=${PE_PUB_ROOT:?}/runs_lb$lb/$t/$c
[ -e $D/status ] && exit 0
mkdir -p $D
cp ${STATIC_ROOT:?}/units/$t/vul/out/pub.so $D/oldV && cp $STATIC_ROOT/units/$t/$c/out/pub.so $D/newV || { echo "nobuild 0 0" > $D/status; exit 0; }
cd $P; ulimit -v 33554432
s0=$(date +%s.%N)
timeout -k 30 600 bash -c "
  ../venv/bin/python EqChecker.py --b1 oldV --b2 newV --fn $fn --r int --LB $lb --home $D/ > $D/eqchecker.log 2>&1
  echo eqchecker_exit \$? > $D/eq_exit
  if [ -f $D/Result${fn}NEQ.smt2 ] && [ -f $D/Result${fn}EQ.smt2 ]; then
    ../venv/bin/python EnsembleRangeSearch.py $D/Result${fn}NEQ.smt2 $D/Result${fn}EQ.smt2 unsigned_32 $D/ > $D/range.log 2>&1
    echo range_exit \$? > $D/range_exit
  fi
"
echo "$? $s0 $(date +%s.%N)" > $D/status
