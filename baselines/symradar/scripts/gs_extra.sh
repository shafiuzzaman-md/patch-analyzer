#!/bin/bash
# Inside the ghostscript task's build container: bitcode of the real CUPS raster writer and zlib 1.2.11 (the image's version), for s_link.sh.
C=/w/clang12shim/clang
rm -rf /w/zl /w/ex; mkdir -p /w/zl /w/ex && tar -xzf /w/zlib-1.2.11.tar.gz -C /w/zl --strip-components=1 || exit 1
cd /w/zl; n=0
for c in adler32 compress crc32 deflate infback inffast inflate inftrees trees uncompr zutil; do $C -O0 -g -fno-builtin -fno-discard-value-names -emit-llvm -c $c.c -o /w/ex/z_$c.bc && n=$((n+1)); done; echo zlib=$n
cd /src/cups; I="-I. -D_CUPS_SOURCE -DHAVE_CONFIG_H"
for c in filter/raster filter/error cups/string; do $C -O0 -g -fno-builtin -fno-discard-value-names -w $I -emit-llvm -c $c.c -o /w/ex/c_$(basename $c).bc && echo ok $c; done
ls -la /w/ex | wc -l
LD_LIBRARY_PATH=/opt/llvm12/extra:/opt/llvm12/lib:/opt/llvm12/build/lib /opt/llvm12/bin/llvm-link /w/ex/*.bc -o /w/gsextra.bc && ls -la /w/gsextra.bc
