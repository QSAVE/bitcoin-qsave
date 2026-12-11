#!/usr/bin/env bash
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# QSAVE: run the anchor-table measurements (src/test/qsave_registered_anchor_measure.cpp)
# and record the load average before and after.
# Usage: measure_anchor.sh <path-to-test_bitcoin> <output-file> [records]
set -u
BIN="$1"; OUT="$2"; N="${3:-1000000}"
{
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "machine=$(uname -m) $(sysctl -n machdep.cpu.brand_string 2>/dev/null) cores=$(sysctl -n hw.ncpu 2>/dev/null)"
  echo "load_before=$(uptime | sed 's/.*load averages*: //')"
} > "$OUT.env"
QSAVE_ANCHOR_MEASURE="$OUT" QSAVE_ANCHOR_MEASURE_RECORDS="$N" "$BIN" --run_test=qsave_registered_anchor_measure > "$OUT.log" 2>&1
rc=$?
echo "load_after=$(uptime | sed 's/.*load averages*: //')" >> "$OUT.env"
echo "exit_code=$rc" >> "$OUT.env"
cat "$OUT.env" >> "$OUT"
exit $rc
