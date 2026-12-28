set -x
(apt-get update -qq && apt-get install -y -qq gdb) >/w/apt.log 2>&1; which gdb
ls -la /tmp/poc; xxd /tmp/poc | head -40 > /w/poc.xxd; cp /tmp/poc /w/poc.bin
cat > /w/cmds.gdb <<"G"
set pagination off
set confirm off
break sc_pkcs15init_delete_by_path
run /tmp/poc
bt 12
p *file_path
p file_path->len
p/x file_path->value
continue
bt 6
p *file_path
continue
G
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0
timeout 120 gdb -q -batch -x /w/cmds.gdb /out/fuzz_pkcs15init > /w/gdb1.txt 2>&1
grep -n "sc_select_file" -A25 /src/opensc/src/libopensc/card.c | grep -n "len\|SC_MAX_PATH" | head
