#!/bin/sh
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# QSAVE: build and run the zero-proof refusal measurement
# (zero_proof_refusal.cpp) against the libraries of an existing build. One thread.
# usage: contrib/qsave/integration/zero_proof_refusal.sh [build-dir] [repetitions]
set -e
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
BUILD="${1:-$ROOT/build}"
REPS="${2:-3}"
OUT="$BUILD/zero_proof_refusal"
c++ -std=c++20 -O2 -DNDEBUG -I "$BUILD/src" -I "$ROOT/src" \
    "$ROOT/contrib/qsave/integration/zero_proof_refusal.cpp" \
    "$BUILD/lib/libbitcoin_consensus.a" "$BUILD/lib/libbitcoin_crypto.a" "$BUILD/src/secp256k1/lib/libsecp256k1.a" \
    -o "$OUT"
uptime
for family in 2 0 1 3; do "$OUT" "$family" "$REPS"; done
