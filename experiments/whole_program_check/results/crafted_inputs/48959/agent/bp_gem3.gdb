set pagination off
set confirm off
break upng-gzip.c:253
commands
silent
printf "ENTRY line253 numcodes=%d maxbitlen=%d sizeof_blcount=%d sizeof_nextcode=%d\n", tree->numcodes, tree->maxbitlen, sizeof(blcount), sizeof(nextcode)
continue
end
run /in/cand.bin
printf "ENTRY program_exited_cleanly\n"
quit
