#!/bin/bash
# build_libcxx.sh: libc++ and libc++abi 12.0.0 (LLVM release sources) as one bitcode module, scripts/libcxx.bc, for the C++ projects.
# Threads and exceptions support are off in the module's own code, since the engine runs one thread and does not unwind.
# Needs $SYMRADAR_ROOT/libcxx12/include (README.md). BASELINE_CPUS sets the container's CPU set.
B=${SYMRADAR_ROOT:?}; V=$(cd "$(dirname "$0")" && pwd); mkdir -p $B/libcxx_src; cd $B/libcxx_src || exit 1
U=https://github.com/llvm/llvm-project/releases/download/llvmorg-12.0.0
for x in libcxx libcxxabi; do [ -d $x-12.0.0.src ] || { curl -sL $U/$x-12.0.0.src.tar.xz -o $x.txz && tar xf $x.txz; }; done
c=sr_libcxx; docker rm -f $c >/dev/null 2>&1
docker run -d --name $c ${BASELINE_CPUS:+--cpuset-cpus $BASELINE_CPUS} -m 16g hsh814/symradar:2025-12-24 sleep infinity >/dev/null
docker cp -q $B/libcxx_src $c:/s; docker cp -q $B/libcxx12/include $c:/inc
cat > b.sh <<'X'
cd /s; ln -sfn /s/libcxx-12.0.0.src libcxx; mkdir -p o; clang --version | head -1
F="-w -std=c++17 -O0 -g -nostdinc++ -isystem /inc/c++/v1 -emit-llvm -c -fno-discard-value-names -D_LIBCPP_BUILDING_LIBRARY -D_LIBCXXABI_HAS_NO_THREADS -DLIBCXX_BUILDING_LIBCXXABI -D_LIBCXXABI_BUILDING_LIBRARY -I libcxxabi-12.0.0.src/include -I libcxx-12.0.0.src/src -I libcxxabi-12.0.0.src/src -I libcxx-12.0.0.src/src/support"
{ ls libcxx-12.0.0.src/src/*.cpp; for f in cxa_aux_runtime cxa_default_handlers cxa_demangle cxa_exception_storage cxa_guard cxa_handlers cxa_vector cxa_virtual fallback_malloc abort_message stdlib_exception stdlib_new_delete stdlib_stdexcept stdlib_typeinfo private_typeinfo cxa_exception; do echo libcxxabi-12.0.0.src/src/$f.cpp; done; } | grep -v "/debug.cpp\|/barrier\|experimental" > list
xargs -P 4 -I{} sh -c 'o=o/$(echo {} | tr "/" "_").bc; clang++ '"$F"' {} -o $o 2>o/$(basename {}).err || echo FAIL {}' < list
llvm-link o/*.bc -o libcxx.bc 2>&1 | head -5; ls -la libcxx.bc
X
docker cp -q b.sh $c:/s/b.sh; docker exec $c bash -ic "bash /s/b.sh" 2>&1 | grep -v "job control\|terminal\|opam\|OPAM\|root" > $B/libcxx_src/build.log
docker exec $c sh -c 'for f in /s/o/*.err; do [ -s $f ] && { echo $f; grep -m2 error $f; }; done' | cut -c1-200 >> $B/libcxx_src/build.log
docker cp -q $c:/s/libcxx.bc $V/libcxx.bc; docker rm -f $c >/dev/null
