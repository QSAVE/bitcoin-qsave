#!/usr/bin/env bash
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# QSAVE: run slhdsa_measure once per SHA-2 parameter set, recording the load
# average before and after each run.
#
# Usage: measure.sh <path-to-slhdsa_measure> <output-dir> [sign-iterations] [verify-messages]
set -euo pipefail
BIN="${1:?usage: measure.sh <slhdsa_measure> <output-dir> [sign-iterations] [verify-messages]}"
OUT="${2:?output dir}"
SIGN_ITERS="${3:-10}"
VERIFY_MSGS="${4:-30}"
mkdir -p "${OUT}"
for PS in SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f; do
  F="${OUT}/${PS}.txt"
  {
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "machine=$(uname -m) $(sysctl -n machdep.cpu.brand_string 2>/dev/null || true)"
    echo "load_before=$(uptime | sed 's/.*load averages*: //')"
    "${BIN}" "${PS}" "${SIGN_ITERS}" "${VERIFY_MSGS}"
    echo "exit_code=$?"
    echo "load_after=$(uptime | sed 's/.*load averages*: //')"
  } > "${F}"
  echo "wrote ${F}"
done
