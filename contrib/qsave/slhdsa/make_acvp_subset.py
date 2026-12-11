#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: extract a small, committed subset of the official NIST ACVP SLH-DSA
(FIPS 205) vectors for the in-tree unit test (src/test/slhdsa_tests.cpp).

The full files are about 140 MB and are run by test_slhdsa_acvp. This subset
keeps the unit test self-contained:

  keyGen  every SHA-2 case (60), verbatim.
  sigGen  for each SHA-2 parameter set, the case with the shortest message from
          each of three groups: internal deterministic, external pure
          deterministic, external pure hedged. The official signature is
          replaced by its SHA-256 ("signatureSha256"), computed here with
          hashlib; the unit test signs and compares the hash. Nothing else is
          derived.
  sigVer  the complete external pure group for SLH-DSA-SHA2-128s (14 cases,
          signatures verbatim), which holds every NIST reason class.

Usage: make_acvp_subset.py <vector-dir> > test/data/qsave/slhdsa_acvp_subset.json
"""
import hashlib
import json
import sys


def load(d, mode):
    with open(f"{d}/SLH-DSA-{mode}-FIPS205/internalProjection.json") as f:
        return json.load(f)


def main():
    d = sys.argv[1]
    out = {
        "source": "usnistgov/ACVP-Server gen-val/json-files SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205 internalProjection.json "
                  "at commit c719d09ba78c58c8a2083f0967c23fafb2e088bc",
        "keyGen": [], "sigGen": [], "sigVer": [],
    }
    for g in load(d, "keyGen")["testGroups"]:
        if "SHA2" not in g["parameterSet"]:
            continue
        for t in g["tests"]:
            out["keyGen"].append({"parameterSet": g["parameterSet"], "tcId": t["tcId"], "skSeed": t["skSeed"],
                                  "skPrf": t["skPrf"], "pkSeed": t["pkSeed"], "sk": t["sk"], "pk": t["pk"]})
    for g in load(d, "sigGen")["testGroups"]:
        if "SHA2" not in g["parameterSet"]:
            continue
        key = (g["signatureInterface"], g["preHash"], g["deterministic"])
        if key not in (("internal", "none", True), ("external", "pure", True), ("external", "pure", False)):
            continue
        t = min(g["tests"], key=lambda t: (len(t["message"]), t["tcId"]))
        out["sigGen"].append({
            "parameterSet": g["parameterSet"], "tcId": t["tcId"], "signatureInterface": g["signatureInterface"],
            "deterministic": g["deterministic"], "sk": t["sk"], "pk": t["pk"], "message": t["message"],
            "context": t.get("context", ""), "additionalRandomness": t.get("additionalRandomness", ""),
            "signatureSha256": hashlib.sha256(bytes.fromhex(t["signature"])).hexdigest().upper(),
        })
    for g in load(d, "sigVer")["testGroups"]:
        if g["parameterSet"] != "SLH-DSA-SHA2-128s" or g["signatureInterface"] != "external" or g["preHash"] != "pure":
            continue
        for t in g["tests"]:
            out["sigVer"].append({"parameterSet": g["parameterSet"], "tcId": t["tcId"], "pk": t["pk"],
                                  "message": t["message"], "context": t["context"], "signature": t["signature"],
                                  "testPassed": t["testPassed"], "reason": t["reason"]})
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
