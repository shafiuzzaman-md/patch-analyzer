#!/bin/bash
# Inside the SymRadar container: whole-program bitcode from the gllvm-built binary; functions with x86 intrinsics reduced to declarations. $1 tag. Needs F.
tag=$1
export WLLVM_BC_STORE=/bcstore
get-bc -o /w/$tag.raw.bc /w/$tag.bin > /w/getbc_$tag.log 2>&1 || { echo B_EXTRACT; exit 5; }
llvm-dis /w/$tag.raw.bc -o /w/$tag.raw.ll || { echo B_DIS; exit 5; }
bad=$(python3 -I /w/strip_x86.py /w/$tag.raw.ll $F)
if [ -n "$bad" ]; then
  a=""; for f in $bad; do a="$a --func=$f"; done
  llvm-extract --delete $a /w/$tag.raw.bc -o /w/$tag.bc || { echo B_STRIP; exit 6; }
  echo x86_stripped=$(echo $bad | wc -w)
else
  cp /w/$tag.raw.bc /w/$tag.bc; echo x86_stripped=0
fi
if llvm-nm --undefined-only /w/$tag.bc | grep -q " _ZN*K*St3__1\| _ZT.NSt3__1\| __cxa_"; then llvm-link --only-needed /w/$tag.bc /w/libcxx.bc -o /w/$tag.c.bc && mv /w/$tag.c.bc /w/$tag.bc && echo libcxx_linked=1; fi
# Ghostscript links CUPS and zlib as shared libraries: add the real raster writer and zlib 1.2.11 (gs_extra.sh).
if [ -s /w/gsextra.bc ] && llvm-nm --undefined-only /w/$tag.bc | grep -q " cupsRasterOpen$"; then llvm-link --only-needed /w/$tag.bc /w/gsextra.bc -o /w/$tag.c.bc && mv /w/$tag.c.bc /w/$tag.bc && echo gsextra_linked=1; fi
llvm-dis /w/$tag.bc -o /w/$tag.ll
python3 -I /w/ir8.py /w/$tag.ll $UK_FILL && llvm-as /w/$tag.ll -o /w/$tag.bc || { echo B_REWRITE; exit 6; }
n=$(python3 -I /w/embed.py /w/$tag.bin /w/$tag.ll /w/$tag.emb.ll) || { echo B_EMBED; exit 6; }
if [ "$n" != 0 ]; then llvm-link /w/$tag.bc /w/$tag.emb.ll -o /w/$tag.c.bc && mv /w/$tag.c.bc /w/$tag.bc || { echo B_EMBED; exit 6; }; rm -f /w/$tag.emb.ll; echo embedded_files=$n; fi
echo x86_left=$(grep -c "call [^@]*@llvm\.x86\." /w/$tag.ll) defs=$(grep -c "^define " /w/$tag.ll) target_defs=$(grep -c "^define [^@]*@$F(" /w/$tag.ll) copies=$(grep -c "^define [^@]*@${F}__uk[0-9]*(" /w/$tag.ll)
echo cxx_mangled=$(grep -c "^define [^@]*@_Z" /w/$tag.ll)
: > /w/$tag.raw.ll
echo B_OK
