#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: write the pre-hash digests PH(M) for the HashSLH-DSA groups of the
NIST ACVP SLH-DSA sigGen and sigVer files, using Python's hashlib.

The node has SHA-256, SHA-512 and SHA3-256 only. The ACVP HashSLH-DSA groups
use twelve pre-hash functions. This script supplies PH(M) for all of them so
that test_slhdsa_acvp can run those groups; where the node has the function,
the runner checks that its own digest equals the one written here.

Output lines: "<mode> <tcId> <hex digest>". Digest lengths follow FIPS 205
section 10.2.2: SHAKE-128 is used with 256 bits of output, SHAKE-256 with 512.

Usage: acvp_prehash_digests.py <vector-dir> > digests.txt
"""
import hashlib
import json
import sys


def ph(alg, m):
    if alg == "SHAKE-128":
        return hashlib.shake_128(m).digest(32)
    if alg == "SHAKE-256":
        return hashlib.shake_256(m).digest(64)
    name = {
        "SHA2-224": "sha224", "SHA2-256": "sha256", "SHA2-384": "sha384", "SHA2-512": "sha512",
        "SHA2-512/224": "sha512_224", "SHA2-512/256": "sha512_256",
        "SHA3-224": "sha3_224", "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512",
    }[alg]
    return hashlib.new(name, m).digest()


def main():
    d = sys.argv[1]
    for mode in ("sigGen", "sigVer"):
        with open(f"{d}/SLH-DSA-{mode}-FIPS205/internalProjection.json") as f:
            j = json.load(f)
        for g in j["testGroups"]:
            if g.get("preHash") != "preHash" or "SHA2" not in g["parameterSet"]:
                continue
            for t in g["tests"]:
                print(mode, t["tcId"], ph(t["hashAlg"], bytes.fromhex(t["message"])).hex())


if __name__ == "__main__":
    main()
