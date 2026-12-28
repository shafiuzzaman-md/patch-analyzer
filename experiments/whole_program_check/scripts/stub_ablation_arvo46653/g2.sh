(apt-get update -qq && apt-get install -y -qq gdb) >/w/apt.log 2>&1
sed -n 3425,3475p /src/opensc/src/pkcs15init/pkcs15-lib.c > /w/store_data.c
sed -n 3520,3545p /src/opensc/src/pkcs15init/pkcs15-lib.c >> /w/store_data.c
cat > /w/cmds2.gdb <<"G"
set pagination off
set confirm off
break *sc_pkcs15init_delete_by_path
run /tmp/poc
x/8gx $rdx
p/x *(unsigned long*)($rdx+16)
x/16xb $rdx
continue
G
export ASAN_OPTIONS=detect_leaks=0
timeout 120 gdb -q -batch -x /w/cmds2.gdb /out/fuzz_pkcs15init > /w/gdb2.txt 2>&1
