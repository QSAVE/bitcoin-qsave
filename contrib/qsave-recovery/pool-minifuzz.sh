#!/usr/bin/env bash
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# QSAVE: build and run the recovery-pool coverage-guided mutation driver
# (src/test/fuzz/qsave_pool_minifuzz.cpp) under AddressSanitizer and
# UndefinedBehaviorSanitizer. For machines with no libFuzzer. It is not
# libFuzzer: one process a target, edge coverage, byte-level mutations, no
# value profile, no comparison tracing, no dictionary, no minimisation.
#
# Usage: pool-minifuzz.sh <build-dir> <out-dir> <seconds-per-target> [jobs] [targets...]
set -u
BUILD="$1"; OUT="$2"; SECS="$3"; JOBS="${4:-4}"
shift 4 2>/dev/null || shift $#
TARGETS=("$@")
[ ${#TARGETS[@]} -eq 0 ] && TARGETS=(control auth records template poolstate pooltx pooltxpair)
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-coverage=trace-pc-guard -fno-omit-frame-pointer -g1"
if [ ! -x "$BUILD/bin/qsave_pool_minifuzz" ] || [ "${REBUILD:-0}" = 1 ]; then
  cmake -S "$SRC" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$FLAGS" -DCMAKE_CXX_FLAGS="$FLAGS" \
    -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" -DBUILD_QSAVE_POOL_MINIFUZZ=ON -DENABLE_WALLET=ON \
    -DBUILD_GUI=OFF -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF -DENABLE_IPC=OFF > "$BUILD.configure.log" 2>&1 || { echo "configure failed"; exit 1; }
  nice -n 10 cmake --build "$BUILD" -j"$JOBS" --target qsave_pool_minifuzz > "$BUILD.build.log" 2>&1 || { echo "build failed"; exit 1; }
fi
[ "$SECS" = 0 ] && { echo "built"; exit 0; }
mkdir -p "$OUT"
export ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:handle_abort=1" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
rc=0
# At most JOBS targets at a time.
running=0
pids=()
for t in "${TARGETS[@]}"; do
  uptime > "$OUT/$t.load-before"
  nice -n 10 "$BUILD/bin/qsave_pool_minifuzz" "$t" "$OUT/corpus-$t" "$SECS" 20261208 > "$OUT/$t.log" 2>&1 &
  pids+=("$!")
  running=$((running + 1))
  if [ "$running" -ge "$JOBS" ]; then
    for p in "${pids[@]}"; do wait "$p" || rc=1; done
    pids=(); running=0
  fi
done
for p in "${pids[@]}"; do wait "$p" || rc=1; done
for t in "${TARGETS[@]}"; do uptime > "$OUT/$t.load-after"; tail -1 "$OUT/$t.log"; ls "$OUT/corpus-$t" | wc -l; done
ls "$OUT"/crash-* 2>/dev/null
exit $rc
