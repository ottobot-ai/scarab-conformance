#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Compile the adapter against a TurboCardano checkout at /turbo; output in /out.
set -e
T=/turbo
mkdir -p /out/obj
for c in convert verify keypair prove ed25519_ref10; do
  gcc -O2 -c -w -I$T/3rdparty/vrf03 $T/3rdparty/vrf03/$c.c -o /out/obj/vrf03-$c.o
done
g++ -std=c++23 -O2 -w -I$T/lib -I$T/3rdparty -o /out/crypto-conformance-turbocardano \
  /src/adapter.cpp $T/lib/turbo/crypto/ed25519.cpp $T/lib/turbo/crypto/blake2b.cpp $T/lib/turbo/cardano/vrf.cpp \
  $T/lib/turbo/common/error.cpp $T/lib/turbo/common/logger.cpp $T/lib/turbo/common/bytes.cpp $T/lib/turbo/common/file.cpp \
  /out/obj/*.o $(pkg-config --cflags --libs libsodium fmt spdlog) -lboost_json -lzstd
