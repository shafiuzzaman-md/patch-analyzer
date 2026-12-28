#!/bin/bash
# Runs inside the task container after prep_in.sh. $1 project dir, $2 program name.
P=$1; PROG=$2
export JAVA_HOME=/sp/tools/jdk-11.0.32.1+1
export PATH=/sp/bin:$JAVA_HOME/bin:/sp/tools/joern-v1.1.1298:$PATH
export SPATCH_REAL_CC=$(cat /w/real_cc)
export _JAVA_OPTIONS="-Xmx6g -XX:ActiveProcessorCount=4"
rm -rf /w/main && cp -r /sp/SPatch/main /w/main && rm -rf /w/main/workspace /w/main/DSE_juxta
cp /sp/spatch_hook.py /w/main/
/sp/tools/python/bin/python3 /sp/patch_split.py /w/main/split/split.py
sed -i 's|/home/anonym/safeport/main/cpg.bin|$PWD/cpg.bin|g' /w/main/split/dataflow.sh
mkdir -p /data/spatch/$PROG/{cpgs,corpus,old,new,generated,dataflow}
# makelog: keep lines naming a C file (the wrapper already logs "cd <dir> && cc ...")
cp /w/makelog.raw /w/makelog
cands=$(awk '$2=="OK"{print $1}' /w/apply_status.txt)
cd /w/main && /sp/tools/python/bin/python3 /sp/driver.py "$P" "$PROG" $cands
chmod -R a+rwX /w 2>/dev/null
