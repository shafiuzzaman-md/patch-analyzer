#!/bin/bash
# Inside the task's OSS-Fuzz image: build the fuzzer through gllvm. $1 fuzzer, $2 tag. Needs WD, DFLAGS, UK_CLANG_DIR.
fz=$1; tag=$2
export CC=/w/bin/uk-cc CXX=/w/bin/uk-cxx CCC=/w/bin/uk-cxx
export CFLAGS="-fno-builtin -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION" CXXFLAGS="-fno-builtin -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION $CXXFLAGS_EXTRA"
export LIB_FUZZING_ENGINE=/w/driver.o FUZZING_ENGINE=libfuzzer SANITIZER=address ARCHITECTURE=x86_64 SANITIZER_FLAGS= COVERAGE_FLAGS=
mkdir -p /out /work /bcstore
if [ ! -f /w/driver.o ]; then
  WLLVM_BC_STORE=/bcstore LLVM_COMPILER_PATH=$UK_CLANG_DIR /opt/gllvm/gclang -O0 -g $DFLAGS -c /w/driver.c -o /w/driver.o || { echo B_DRIVER; exit 3; }
  ar rcs /w/libFuzzingEngine.a /w/driver.o && cp -f /w/libFuzzingEngine.a /usr/lib/libFuzzingEngine.a
fi
if [ ! -f /w/.cleaned ]; then
  # Start from a clean tree, as a fresh OSS-Fuzz build does: the image may keep sanitizer-built objects and compiler caches.
  find /src /work -xdev \( -name '*.o' -o -name '*.lo' -o -name '*.a' -o -name '*.la' -o -name 'CMakeCache.txt' \) -type f -delete 2>/dev/null
  find /src /work -xdev \( -name 'CMakeFiles' -o -name '.libs' \) -type d -prune -exec rm -rf {} + 2>/dev/null
  # Meson build directories record the image's compiler; remove them so build.sh configures them again with our wrapper.
  for m in $(find /src /work -xdev -type d -name meson-private 2>/dev/null); do b=$(dirname "$m"); case "$b" in /src|/work|/) ;; *) rm -rf "$b"; echo meson_builddir_removed=$b;; esac; done
  echo cleaned=1; touch /w/.cleaned
fi
# sleuthkit compiles one harness source once per file system; the bitcode store keeps one module per source, so build only ours.
[ "$fz" = sleuthkit_fls_ext_fuzzer ] && sed -i '/\["\(fat\|hfs\|ntfs\|iso9660\)"\]=/d' /src/build.sh
# Ghostscript: no SSE, so that no routine with x86 intrinsics has to be removed from the bitcode; the C versions of the same routines run.
case "$fz" in gstoraster_fuzzer|gs_*) gsf=1;; *) gsf=;; esac
if [ -n "$gsf" ]; then
  grep -q -- --disable-sse2 /src/build.sh || sed -i 's|--enable-freetype|--disable-sse2 --enable-freetype|' /src/build.sh
  export UK_XCFLAGS="$UK_XCFLAGS -U__SSE2__ -U__SSE__"
fi
[ -f "/out/$fz" ] && mv -f "/out/$fz" "/out/.$fz.prev"
p=$(ls /usr/lib/x86_64-linux-gnu/libperl.so.5.* 2>/dev/null | head -1); [ -n "$p" ] && [ ! -e /usr/lib/x86_64-linux-gnu/libperl.so ] && ln -s $p /usr/lib/x86_64-linux-gnu/libperl.so
t0=$(date +%s)
cd ${WD:-/src} && timeout 7200 bash -x /src/build.sh > /w/build_$tag.log 2>&1; echo build_rc=$? build_s=$(( $(date +%s) - t0 ))
[ -f "/out/$fz" ] || { echo B_NOBIN; exit 4; }
cp "/out/$fz" /w/$tag.bin
echo B_BUILT
