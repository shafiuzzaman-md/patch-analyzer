break upng-gzip.c:253 if tree->numcodes > 19
commands
silent
set $mx=0
set $mi=0
set $k=0
while $k < tree->numcodes
  if bitlen[$k] > $mx
    set $mx = bitlen[$k]
    set $mi = $k
  end
  set $k=$k+1
end
printf "ENTRY numcodes=%d maxbitlen=%d maxval=%d at_idx=%d first6=%d,%d,%d,%d,%d,%d\n", tree->numcodes, tree->maxbitlen, $mx, $mi, bitlen[0],bitlen[1],bitlen[2],bitlen[3],bitlen[4],bitlen[5]
continue
end
