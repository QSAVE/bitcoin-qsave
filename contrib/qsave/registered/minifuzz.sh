#!/usr/bin/env bash
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# QSAVE: build and run the registered-route coverage-guided mutation driver
# (src/wallet/test/fuzz/qsave_registered_minifuzz.cpp) under AddressSanitizer
# and UndefinedBehaviorSanitizer. For machines with no libFuzzer. Where
# libFuzzer exists, build the ordinary fuzz binary instead and run the targets
# qsave_registered_record, qsave_registered_registry and qsave_registered_factor.
#
# Usage: minifuzz.sh <build-dir> <out-dir> <seconds-per-target> [jobs]
set -u
BUILD="$1"; OUT="$2"; SECS="$3"; JOBS="${4:-6}"
SRC="$(cd "$(dirname "$0")/../../.." && pwd)"
FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-coverage=trace-pc-guard -fno-omit-frame-pointer -g1"
cmake -S "$SRC" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$FLAGS" -DCMAKE_CXX_FLAGS="$FLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" -DBUILD_QSAVE_MINIFUZZ=ON -DENABLE_WALLET=ON \
  -DBUILD_GUI=OFF -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF -DENABLE_IPC=OFF > "$BUILD.configure.log" 2>&1 || { echo "configure failed"; exit 1; }
nice -n 10 cmake --build "$BUILD" -j"$JOBS" --target qsave_registered_minifuzz > "$BUILD.build.log" 2>&1 || { echo "build failed"; exit 1; }
mkdir -p "$OUT"
export ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:handle_abort=1" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
pids=""
for t in record registry factor; do
  uptime > "$OUT/$t.load-before"
  nice -n 10 "$BUILD/bin/qsave_registered_minifuzz" "$t" "$OUT/corpus-$t" "$SECS" 20261208 > "$OUT/$t.log" 2>&1 &
  pids="$pids $!"
done
rc=0
for p in $pids; do wait "$p" || rc=1; done
for t in record registry factor; do uptime > "$OUT/$t.load-after"; tail -1 "$OUT/$t.log"; ls "$OUT/corpus-$t" | wc -l; done
ls "$OUT"/crash-* 2>/dev/null
exit $rc
