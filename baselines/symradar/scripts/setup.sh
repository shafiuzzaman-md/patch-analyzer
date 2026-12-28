#!/bin/bash
# setup.sh: LLVM 12 and gllvm from SymRadar's image, and the libc++ 12 headers and archives of an OSS-Fuzz image that uses clang 12, into
# $SYMRADAR_ROOT/{llvm12,gllvm,libcxx12}. Then build_libcxx.sh builds libc++ as bitcode.
B=${SYMRADAR_ROOT:?}; mkdir -p $B/llvm12/extra $B/gllvm $B/libcxx12/include $B/libcxx12/lib $B/batch; cd $B || exit 1
c=sr_setup; docker rm -f $c >/dev/null 2>&1; docker create --name $c hsh814/symradar:2025-12-24 true >/dev/null || exit 1
docker cp $c:/usr/lib/llvm-12/. llvm12/
for l in libLLVM-12.so.1 libclang-cpp.so.12 libedit.so.2 libffi.so.6 libtinfo.so.5 libbsd.so.0; do
  docker cp -L $c:/usr/lib/x86_64-linux-gnu/$l llvm12/extra/ 2>/dev/null || docker cp -L $c:/lib/x86_64-linux-gnu/$l llvm12/extra/; done
for g in gclang gclang++ get-bc; do docker cp $c:/root/go/bin/$g gllvm/; done
docker rm $c >/dev/null
docker create --name $c n132/arvo:29769-vul true >/dev/null || exit 1
docker cp $c:/usr/local/include/c++ libcxx12/include/
for l in libc++.a libc++abi.a libc++experimental.a; do docker cp $c:/usr/local/lib/$l libcxx12/lib/; done
docker rm $c >/dev/null
bash "$(cd "$(dirname "$0")" && pwd)/build_libcxx.sh"
