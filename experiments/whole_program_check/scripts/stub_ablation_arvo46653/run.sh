#!/bin/bash
# run.sh BIN TAG: each /w/in/* through BIN under gdb, printing the path argument at the entry of the function
(apt-get update -qq && apt-get install -y -qq gdb) >/dev/null 2>&1
B=$1; T=$2; mkdir -p /w/res
export ASAN_OPTIONS=detect_leaks=0:symbolize=1
for f in /w/in/*; do n=$(basename $f)
cat > /tmp/c.gdb <<G
set pagination off
set confirm off
break *sc_pkcs15init_delete_by_path
commands
silent
printf "ENTRY len=%lu index=%d type=%d\n", *(unsigned long*)(\$rdx+16), *(int*)(\$rdx+24), *(int*)(\$rdx+32)
continue
end
run $f
G
timeout 300 gdb -q -batch -x /tmp/c.gdb $B > /w/res/${n}.$T.txt 2>&1
echo "$n $T entries=$(grep -c ^ENTRY /w/res/${n}.$T.txt) lens=$(grep ^ENTRY /w/res/${n}.$T.txt | sed "s/.*len=\([0-9]*\).*/\1/" | sort -u | tr "\n" ,) $(grep -m1 SUMMARY /w/res/${n}.$T.txt | cut -c1-150)"
done
chown -R $HOSTUID /w/res
