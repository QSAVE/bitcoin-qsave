#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: independent cross-check of test/data/qsave/qd5_profile_s_vectors_v1.json.

Recomputes, with no code from this repository:
  - the QD4 record format derivations (qd4_root, authority_secret,
    commitment_blind, scan tag) with Python's hmac/hashlib;
  - the key generation seeds of the QD5 signature-authority profile with Python's hmac/hashlib;
  - the SLH-DSA public key from those seeds with the OpenSSL command line
    ("openssl genpkey -pkeyopt hexseed:");
  - the deterministic SLH-DSA signature over authorization_message (pure mode,
    empty context) with the OpenSSL command line, compared by SHA-256;
  - authority_hash, source_control_proof_hash, leaf_body_hash, leaf_hash, the
    checksum, the address tag and the assembled record.

Taken as given from the file (NOT rechecked here): script_pub_key (BIP32 and
address derivation), asset_descriptor_cbor, claim_context_hash,
registration_message's inputs other than authority_hash, and the BIP322
signature bytes.

Usage: crosscheck_profile_s_vectors.py <vectors.json> [openssl-binary]
Needs OpenSSL 3.5 or later (SLH-DSA). Exit code 0 only if every check passes.
"""
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile


def th(tag, x):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + x).digest()


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk, info, length):
    t, out, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        out += t
        i += 1
    return out[:length]


def cbor_uint(x):
    if x < 24:
        return bytes([x])
    if x < 256:
        return bytes([0x18, x])
    if x < 65536:
        return bytes([0x19]) + x.to_bytes(2, "big")
    if x < 2**32:
        return bytes([0x1a]) + x.to_bytes(4, "big")
    return bytes([0x1b]) + x.to_bytes(8, "big")


def cbor_bstr(b):
    n = len(b)
    if n < 24:
        return bytes([0x40 + n]) + b
    if n < 256:
        return bytes([0x58, n]) + b
    return bytes([0x59, n >> 8, n & 0xFF]) + b


def main():
    path = sys.argv[1]
    openssl = sys.argv[2] if len(sys.argv) > 2 else "openssl"
    print(subprocess.run([openssl, "version"], capture_output=True, text=True).stdout.strip())
    v = json.load(open(path))
    seed = bytes.fromhex(v["wallet_seed"])
    failures = 0
    checks = 0

    def check(name, got, want, case):
        nonlocal failures, checks
        checks += 1
        if got != want:
            failures += 1
            print(f"MISMATCH case {case} {name}: got {got.hex()} want {want.hex()}")

    qd4_root = hkdf_extract(b"QD4/v1/root", seed)
    scan_key = hkdf_expand(qd4_root, b"QD4/v1/scan-key", 32)
    with tempfile.TemporaryDirectory() as tmp:
        for idx, c in enumerate(v["cases"]):
            i, o = c["inputs"], {k: (bytes.fromhex(x) if isinstance(x, str) else x) for k, x in c["outputs"].items()}
            name = i["parameter_set"]
            n = {"128": 16, "192": 24, "256": 32}[name.split("-")[-1][:3]]
            prof = bytes([i["authority_profile"]])
            hc = o["header_core"]
            check("leaf_context", th("QD4/v1/leaf-context", hc + (0).to_bytes(4, "big") + o["asset_hash"]), o["leaf_context"], idx)
            check("asset_hash", th("QD4/v1/asset", o["asset_descriptor_cbor"]), o["asset_hash"], idx)
            auth = hkdf_expand(qd4_root, b"QD4/v1/authority-secret" + o["leaf_context"], 32)
            check("authority_secret", auth, o["authority_secret"], idx)
            check("commitment_blind", hkdf_expand(qd4_root, b"QD4/v1/commitment-blind" + o["leaf_context"], 32), o["commitment_blind"], idx)
            ks = hkdf_expand(hkdf_extract(b"QD5/v1/slh-dsa-keygen", auth), prof, 3 * n)
            check("keygen seeds", ks, o["slh_dsa_sk_seed"] + o["slh_dsa_sk_prf"] + o["slh_dsa_pk_seed"], idx)
            # OpenSSL: key generation from the seed, then a deterministic signature.
            key = os.path.join(tmp, f"k{idx}.pem")
            subprocess.run([openssl, "genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + ks.hex(), "-out", key], check=True, capture_output=True)
            text = subprocess.run([openssl, "pkey", "-in", key, "-text", "-noout"], check=True, capture_output=True, text=True).stdout
            pub_hex = "".join(text.split("pub:")[1].split()).replace(":", "")
            check("public key (OpenSSL)", bytes.fromhex(pub_hex), o["slh_dsa_public_key"], idx)
            msg = os.path.join(tmp, f"m{idx}.bin")
            sig = os.path.join(tmp, f"s{idx}.bin")
            open(msg, "wb").write(o["authorization_message"])
            subprocess.run([openssl, "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msg, "-out", sig,
                            "-pkeyopt", "deterministic:1"], check=True, capture_output=True)
            s = open(sig, "rb").read()
            check("signature length (OpenSSL)", len(s).to_bytes(4, "big"), o["deterministic_signature_bytes"].to_bytes(4, "big"), idx)
            check("deterministic signature SHA-256 (OpenSSL)", hashlib.sha256(s).digest(), o["deterministic_signature_sha256"], idx)
            # Record layer.
            ah = th("QD4/v1/authority", prof + o["slh_dsa_public_key"])
            check("authority_hash", ah, o["authority_hash"], idx)
            reg = th("QD4/v1/registration", hc + (0).to_bytes(4, "big") + o["asset_hash"] + ah + o["claim_context_hash"])
            check("registration_message", reg, o["registration_message"], idx)
            scp = b"\xa2\x00\x01\x01" + cbor_bstr(o["bip322_full_signature"])
            check("source_control_proof_cbor", scp, o["source_control_proof_cbor"], idx)
            scph = th("QD4/v1/source-control-proof", scp)
            check("source_control_proof_hash", scph, o["source_control_proof_hash"], idx)
            body = th("QD4/v1/leaf-body", hc + (0).to_bytes(4, "big") + o["asset_hash"] + ah + o["claim_context_hash"] + scph)
            check("leaf_body_hash", body, o["leaf_body_hash"], idx)
            leaf = th("QD4/v1/leaf", o["commitment_blind"] + body)
            check("leaf_hash", leaf, o["leaf_hash"], idx)
            rec = hc + leaf
            tag = hmac.new(scan_key, b"QD4/v1/scan" + rec, hashlib.sha256).digest()[:16]
            check("scan_tag", tag, o["scan_tag"], idx)
            rec += tag
            rec += th("QD4/v1/checksum", rec)[:4]
            if i["format_id"] == 0x43:
                rec += th("QD4/v1/address-tag", bytes([i["network_id"]]) + o["script_pub_key"])[:12]
            check("record", rec, o["record"], idx)
            print(f"case {idx} {name} format 0x{i['format_id']:02x} index {i['address_index']} network {i['network_id']}: done")
        # Batch records (QD4 format 0x42).
        for bidx, c in enumerate(v.get("batch_cases", [])):
            i, o = c["inputs"], c["outputs"]
            case = f"batch {bidx}"
            name = i["parameter_set"]
            n = {"128": 16, "192": 24, "256": 32}[name.split("-")[-1][:3]]
            prof = bytes([i["authority_profile"]])
            hc = bytes.fromhex(o["header_core"])
            locator = (i["source_family"] << 56) | (i["account"] << 40) | (i["change"] << 39) | (i["batch_index"] << 8) | i["revision"]
            check("header_core", b"QD4" + bytes([1, i["format_id"], i["network_id"], i["authority_profile"], 1]) + locator.to_bytes(8, "big"), hc, case)
            leaf_hashes = [bytes.fromhex(x) for x in o["leaf_hashes"]]
            check("leaf count", len(leaf_hashes).to_bytes(1, "big"), (64).to_bytes(1, "big"), case)
            level = leaf_hashes
            while len(level) > 1:
                level = [th("QD4/v1/merkle-node", level[k] + level[k + 1]) for k in range(0, len(level), 2)]
            root = bytes.fromhex(o["commitment_root"])
            check("merkle root over the 64 leaf hashes", level[0], root, case)
            rec = hc + root
            tag = hmac.new(scan_key, b"QD4/v1/scan" + rec, hashlib.sha256).digest()[:16]
            check("scan_tag", tag, bytes.fromhex(o["scan_tag"]), case)
            rec += tag
            rec += th("QD4/v1/checksum", rec)[:4]
            check("record", rec, bytes.fromhex(o["record"]), case)
            for leaf in o["leaves"]:
                li = leaf["leaf_index"]
                lc = f"{case} leaf {li}"
                L = {k: (bytes.fromhex(x) if isinstance(x, str) else x) for k, x in leaf.items()}
                addr_index = i["batch_index"] * 64 + li
                check("address_index", addr_index.to_bytes(8, "big"), L["address_index"].to_bytes(8, "big"), lc)
                check("script is the one listed for the leaf", L["script_pub_key"], bytes.fromhex(o["script_pub_keys"][li]), lc)
                # The asset descriptor, encoded here from the fields (deterministic CBOR, as in the QD4 record format).
                ad = b"\xa8" + b"\x00" + b"\x67bitcoin" + b"\x01" + cbor_uint(i["network_id"]) + b"\x02" + cbor_uint(i["source_family"])
                ad += b"\x03" + cbor_uint(i["account"]) + b"\x04" + cbor_uint(i["change"]) + b"\x05" + cbor_uint(addr_index)
                ad += b"\x06" + cbor_bstr(L["script_pub_key"]) + b"\x07" + cbor_uint(0)
                check("asset_descriptor_cbor (address index = batch index * 64 + leaf index)", ad, L["asset_descriptor_cbor"], lc)
                check("asset_hash", th("QD4/v1/asset", ad), L["asset_hash"], lc)
                ctx = th("QD4/v1/leaf-context", hc + li.to_bytes(4, "big") + L["asset_hash"])
                check("leaf_context", ctx, L["leaf_context"], lc)
                auth = hkdf_expand(qd4_root, b"QD4/v1/authority-secret" + ctx, 32)
                check("authority_secret", auth, L["authority_secret"], lc)
                blind = hkdf_expand(qd4_root, b"QD4/v1/commitment-blind" + ctx, 32)
                check("commitment_blind", blind, L["commitment_blind"], lc)
                ks = hkdf_expand(hkdf_extract(b"QD5/v1/slh-dsa-keygen", auth), prof, 3 * n)
                key = os.path.join(tmp, f"b{bidx}_{li}.pem")
                subprocess.run([openssl, "genpkey", "-algorithm", name, "-pkeyopt", "hexseed:" + ks.hex(), "-out", key], check=True, capture_output=True)
                text = subprocess.run([openssl, "pkey", "-in", key, "-text", "-noout"], check=True, capture_output=True, text=True).stdout
                pub = bytes.fromhex("".join(text.split("pub:")[1].split()).replace(":", ""))
                check("public key (OpenSSL)", pub, L["slh_dsa_public_key"], lc)
                check("public key is the one listed for the leaf", pub, bytes.fromhex(o["slh_dsa_public_keys"][li]), lc)
                ah = th("QD4/v1/authority", prof + pub)
                check("authority_hash", ah, L["authority_hash"], lc)
                reg = th("QD4/v1/registration", hc + li.to_bytes(4, "big") + L["asset_hash"] + ah + L["claim_context_hash"])
                check("registration_message", reg, L["registration_message"], lc)
                scph = th("QD4/v1/source-control-proof", b"\xa2\x00\x01\x01" + cbor_bstr(L["bip322_full_signature"]))
                check("source_control_proof_hash", scph, L["source_control_proof_hash"], lc)
                body = th("QD4/v1/leaf-body", hc + li.to_bytes(4, "big") + L["asset_hash"] + ah + L["claim_context_hash"] + scph)
                check("leaf_body_hash", body, L["leaf_body_hash"], lc)
                lh = th("QD4/v1/leaf", blind + body)
                check("leaf_hash", lh, L["leaf_hash"], lc)
                check("leaf_hash is the one listed for the leaf", lh, leaf_hashes[li], lc)
                node, path = lh, L["merkle_path"]
                check("merkle path length", len(path).to_bytes(2, "big"), (192).to_bytes(2, "big"), lc)
                for step in range(6):
                    sib = path[32 * step:32 * step + 32]
                    node = th("QD4/v1/merkle-node", sib + node) if (li >> step) & 1 else th("QD4/v1/merkle-node", node + sib)
                check("merkle path reaches the root", node, root, lc)
            print(f"{case} {name} batch index {i['batch_index']}: done")
    print(f"checks={checks} failures={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
