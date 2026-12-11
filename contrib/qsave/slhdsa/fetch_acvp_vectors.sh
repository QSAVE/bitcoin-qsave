#!/usr/bin/env bash
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# QSAVE: fetch the official NIST ACVP SLH-DSA (FIPS 205) vector files into a
# directory and check each against a pinned SHA-256.
#
# Source: https://github.com/usnistgov/ACVP-Server, gen-val/json-files, at the
# pinned commit below (public; no credentials, nothing sent but the request).
#
# Usage: fetch_acvp_vectors.sh <output-dir>
set -euo pipefail

OUT="${1:?usage: fetch_acvp_vectors.sh <output-dir>}"
COMMIT="c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE="https://raw.githubusercontent.com/usnistgov/ACVP-Server/${COMMIT}/gen-val/json-files"

PINS="
d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092  SLH-DSA-keyGen-FIPS205/expectedResults.json
37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592  SLH-DSA-keyGen-FIPS205/internalProjection.json
20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6  SLH-DSA-keyGen-FIPS205/prompt.json
4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf  SLH-DSA-sigGen-FIPS205/expectedResults.json
88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347  SLH-DSA-sigGen-FIPS205/internalProjection.json
b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a  SLH-DSA-sigGen-FIPS205/prompt.json
f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe  SLH-DSA-sigVer-FIPS205/expectedResults.json
fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0  SLH-DSA-sigVer-FIPS205/internalProjection.json
42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad  SLH-DSA-sigVer-FIPS205/prompt.json
"

mkdir -p "${OUT}"
echo "${PINS}" | while read -r want rel; do
  [ -z "${want}" ] && continue
  mkdir -p "${OUT}/$(dirname "${rel}")"
  if [ ! -f "${OUT}/${rel}" ]; then
    curl -sS -L --fail --max-time 600 -o "${OUT}/${rel}" "${BASE}/${rel}"
  fi
  got="$(shasum -a 256 "${OUT}/${rel}" | awk '{print $1}')"
  if [ "${got}" != "${want}" ]; then
    echo "SHA-256 mismatch: ${rel}: got ${got}, want ${want}" >&2
    exit 1
  fi
  echo "ok ${rel}"
done
