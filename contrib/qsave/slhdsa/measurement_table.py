#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: turn the output of measure.sh into the parameter-set comparison table,
adding the weight of a one-input spend under each carrier and the block figures.

Everything under "Weights" is arithmetic on stated byte counts, not a measured
transaction: no carrier for Profile S is built, and the carrier is not decided.

Byte counts used (each is stated in the output):
  BASE      a one-input, one-output P2WPKH spend with a 72-byte signature:
            non-witness 82 bytes, witness 110 bytes, weight 4*82 + 110 = 438.
  OPENING   what the spend carries besides the SLH-DSA key and signature, in
            the factor layout of src/consensus/qsave/registered/spend_verifier.h
            (PROVISIONAL: no carrier or bundle encoding is fixed yet):
            1 + record (68 or 80) + 32 blind + 2 + source proof + 2 + 4 of
            length fields, that is 121 + source proof with an 80-byte record
            and 109 + source proof with a 68-byte one. MEASURED on built
            factors (80-byte record): P2WPKH 291 or 292 (the ECDSA proof is
            170 or 171 bytes), P2PKH 288 or 289, P2SH-P2WPKH 314 or 315, P2TR
            250. The table uses 291. A batch record (68 bytes) adds 194: leaf
            index, path count and six hashes.
  PAYLOAD   signature + public key + OPENING.

Carriers:
  A  the existing OP_RETURN chunk carrier (src/consensus/qsave/carrier.cpp):
     80 payload bytes per carrier output; one carrier output is 217 bytes
     (8 value + 1 script length + OP_RETURN + OP_PUSHDATA1 + length + a
     205-byte chunk: 17 magic, 2 version, 32 bundle id, 2 index, 2 count,
     1 role, 32 + 32 header hashes, 4 payload length, 1 + 80 payload), all
     non-witness: 868 weight units per 80 bytes.
  B  one OP_RETURN output holding the whole payload in one push (not a format
     that exists in the tree; the floor for any carrier in non-witness bytes):
     4 * (PAYLOAD + 13).
  C  witness data at one weight unit per byte, in a paired "proof
     transaction" (a design that is not built and not
     fixed): the spend gains one zero-value carrier output (43 bytes, 172
     units) and the proof transaction costs about 65 non-witness bytes (260
     units) plus 6 bytes of witness framing plus PAYLOAD.

Usage: measurement_table.py <measure-output-dir>
"""
import math
import sys

SETS = ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f"]
BASE = 438
OPENING = 291
MAX_BLOCK_WEIGHT = 4_000_000
# FIPS 205 Table 2, "security category" column.
CATEGORY = {"128": 1, "192": 3, "256": 5}


def load(path):
    d = {}
    for line in open(path):
        if "=" in line:
            k, v = line.rstrip("\n").split("=", 1)
            d[k] = v
    return d


def main():
    out_dir = sys.argv[1]
    rows = [load(f"{out_dir}/{s}.txt") for s in SETS]
    def row(label, f):
        print("| " + label + " | " + " | ".join(f(r) for r in rows) + " |")
    print("| | " + " | ".join(s.replace("SLH-DSA-SHA2-", "") for s in SETS) + " |")
    print("|---|" + "---|" * len(SETS))
    row("FIPS 205 security category", lambda r: str(CATEGORY[r["parameter_set"][-4:-1]]))
    row("Public key = authority commitment, bytes", lambda r: r["public_key_bytes"])
    row("Secret key, bytes", lambda r: r["secret_key_bytes"])
    row("Signature, bytes", lambda r: r["signature_bytes"])
    row("Key generation, ms (CPU, min)", lambda r: f'{float(r["keygen_cpu_ms_min"]):.2f}')
    row("Key generation, ms (wall, median)", lambda r: f'{float(r["keygen_wall_ms_median"]):.2f}')
    row("Signing incl. self-check, ms (CPU, min)", lambda r: f'{float(r["sign_including_self_check_cpu_ms_min"]):.2f}')
    row("Signing incl. self-check, ms (wall, median)", lambda r: f'{float(r["sign_including_self_check_wall_ms_median"]):.2f}')
    row("Signing, compression calls", lambda r: str(int(r["sign_sha256_blocks"]) + int(r["sign_sha512_blocks"])))
    row("Peak resident memory after signing, MiB", lambda r: f'{int(r["peak_rss_bytes_after_sign"]) / 1048576:.2f}')
    row("Verification, ms (CPU, min)", lambda r: f'{float(r["verify_cpu_ms_min"]):.4f}')
    row("Verification, ms (wall, median)", lambda r: f'{float(r["verify_wall_ms_median"]):.4f}')
    row("Verification, tweakable-hash calls, mean", lambda r: f'{float(r["verify_tweakable_hash_calls_mean"]):.0f}')
    row("Verification, tweakable-hash calls, worst case", lambda r: r["verify_tweakable_hash_calls_worst_case"])
    row("Verification, compression calls, mean", lambda r: f'{float(r["verify_compressions_mean"]):.0f}')
    row("Verification, compression calls, worst case", lambda r: r["verify_compressions_worst_case"])
    def worst_ms(r):
        # CPU-time minimum, scaled by worst-case over mean compression calls.
        # The wall-clock median is not used: on a loaded machine it measures the load.
        return float(r["verify_cpu_ms_min"]) * int(r["verify_compressions_worst_case"]) / float(r["verify_compressions_mean"])
    row("Verification worst case, ms (CPU min scaled by compressions)", lambda r: f"{worst_ms(r):.4f}")
    def payload(r):
        return int(r["signature_bytes"]) + int(r["public_key_bytes"]) + OPENING
    row(f"Spend payload (signature + key + {OPENING}-byte opening, measured), bytes", lambda r: str(payload(r)))
    def wa(r):
        return BASE + 868 * math.ceil(payload(r) / 80) + 8
    def wb(r):
        return BASE + 4 * (payload(r) + 13)
    def wc(r):
        return BASE + 172 + 260 + 6 + payload(r)
    for label, w in (("A: existing 80-byte OP_RETURN chunks", wa), ("B: one large OP_RETURN", wb), ("C: witness data, paired proof transaction", wc)):
        row(f"Weight of a one-input spend, carrier {label}", lambda r, w=w: str(w(r)))
        row(f"Such spends per 4,000,000-unit block, carrier {label}", lambda r, w=w: str(MAX_BLOCK_WEIGHT // w(r)))
        row(f"Verify time for a block full of them, s, one thread, worst case, carrier {label}",
            lambda r, w=w: f"{(MAX_BLOCK_WEIGHT // w(r)) * worst_ms(r) / 1000:.3f}")
    print()
    print(f"Ordinary one-input one-output P2WPKH spend: {BASE} weight units; {MAX_BLOCK_WEIGHT // BASE} per block.")
    for r in rows:
        print(f'{r["parameter_set"]}: load before {r["load_before"]}; after {r["load_after"]}; {r["sha256_implementation"]}; exit {r["exit_code"]}; {r["date"]}; {r["machine"]}')


if __name__ == "__main__":
    main()
