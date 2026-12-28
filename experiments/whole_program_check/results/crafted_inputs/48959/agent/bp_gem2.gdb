set pagination off
set confirm off
break upng-gzip.c:253
commands
silent
printf "ENTRY hit line253\n"
info args
info locals
printf "ENTRY try nc="
print tree->numcodes
printf "ENTRY bitlen256="
print bitlen[256]
printf "ENTRY bitlen0_5=%d %d %d %d %d %d\n", bitlen[0],bitlen[1],bitlen[2],bitlen[3],bitlen[4],bitlen[5]
continue
end
run /in/cand.bin
printf "ENTRY program_exited\n"
quit
