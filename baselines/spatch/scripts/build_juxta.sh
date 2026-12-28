#!/bin/bash
# Runs inside ubuntu:16.04: builds the Juxta-modified clang (LLVM 3.6 era) used by SPatch DSE.
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq build-essential cmake python2.7 python > /dev/null
cd /b && cmake /j/llvm -DLLVM_TARGETS_TO_BUILD=X86 -DCMAKE_BUILD_TYPE=Release -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_EXAMPLES=OFF
nice -n 10 make -j8 clang
/b/bin/clang -v
chown -R $HOSTUID /b
