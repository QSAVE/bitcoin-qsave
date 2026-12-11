#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# QSAVE protective recovery: deterministic QD4 regtest vector generator.
#
# Generates test/data/qsave/recovery/qd4_regtest_vector.v1.json — the vendored
# fixture the regtest mock QD4 adapters verify against. Depends
# only on hashlib/hmac/json/struct. Byte-for-byte deterministic: no clock, no
# randomness, no environment reads.
#
# PROVENANCE / CONFORMANCE BOUNDARY (QD4 record format, pin
# ffd6ff75f62c79838678c0a80873ba87d8cc66db7852b68473955df2984a3abb):
#   Format-faithful (computed exactly as the QD4 record format states):
#     - TH tagged hashing, deterministic CBOR (RFC 8949, uint-keyed maps)
#     - asset descriptor CBOR and asset_hash
#     - 68-byte record layout (format 0x41, network_id 0x03 regtest),
#       header_core = bytes 0..15, scan_tag, checksum, and
#       record_hash = TH("QD4/v1/record", record_bytes)
#     - leaf_context and HKDF-Expand-SHA512 derivation of authority_secret,
#       commitment_blind, source_aux; scan_key
#     - leaf opening: leaf_body_hash / leaf_hash / commitment_root chain
#     - use_context CBOR and use_authorization_message
#   Regtest-mock (pinned by the regtest authority profile; these differ from
#   the QD4 record format and are NOT the production QD4-POK-v1 constructions):
#     - qd4_root, locator, destination script, nonce, policy_id: fixed test
#       constants derived by tagged hash of the labels below
#     - authority_commitment: TH("QSAVE/recovery/mock/qd4-commit/v1",
#       authority_secret || commitment_blind) — stands in for the
#       arithmetization-friendly POK-profile commitment
#     - authority_hash, claim_context_hash, source_control_proof_hash: pinned
#       mock constants (real BIP322 source-control proofs require secp256k1
#       signing and are exercised at the C++ level)
#     - use_authorization: TH("QSAVE/recovery/mock/qd4-pok/v1",
#       authority_secret || authority_commitment || use_authorization_message)
#       — the mock POK payload the fixture-conformant verifier recomputes.
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def th(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def hkdf_expand_sha512(prk: bytes, info: bytes, length: int = 32) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        out += t
        counter += 1
    return out[:length]


# --- deterministic CBOR (RFC 8949 core deterministic encoding; the subset QD4 uses) ---
def cbor_uint(n: int) -> bytes:
    assert n >= 0
    if n < 24:
        return bytes([n])
    if n < 0x100:
        return bytes([24, n])
    if n < 0x10000:
        return bytes([25]) + struct.pack(">H", n)
    if n < 0x100000000:
        return bytes([26]) + struct.pack(">I", n)
    return bytes([27]) + struct.pack(">Q", n)


def _major(major: int, head: bytes) -> bytes:
    return bytes([head[0] | (major << 5)]) + head[1:]


def cbor_bytes(b: bytes) -> bytes:
    return _major(2, cbor_uint(len(b))) + b


def cbor_text(s: str) -> bytes:
    e = s.encode()
    return _major(3, cbor_uint(len(e))) + e


def cbor_map(entries: dict) -> bytes:
    out = _major(5, cbor_uint(len(entries)))
    for k in sorted(entries):
        out += cbor_uint(k) + entries[k]
    return out


def main() -> None:
    # --- pinned test constants (regtest-mock) ---
    qd4_root = hashlib.sha512(b"QSAVE/recovery/test/qd4-root/v1").digest()
    locator = struct.pack(">Q", 1)
    protected_spk = bytes([0x00, 0x14]) + th("QSAVE/recovery/test/protected-spk/v1", b"")[:20]
    destination_spk = bytes([0x00, 0x14]) + th("QSAVE/recovery/test/destination-spk/v1", b"")[:20]
    nonce = th("QSAVE/recovery/test/qd4-nonce/v1", b"")
    policy_id = th("QSAVE/recovery/test/policy-id/v1", b"")
    authority_hash_mock = th("QSAVE/recovery/mock/qd4-authority-hash/v1", b"")
    claim_context_hash_mock = th("QSAVE/recovery/mock/qd4-claim-context-hash/v1", b"")
    source_control_proof_hash_mock = th("QSAVE/recovery/mock/qd4-source-proof-hash/v1", b"")

    # --- asset descriptor (single HD, script scope) ---
    asset_descriptor = cbor_map({
        0: cbor_text("bitcoin"),
        1: cbor_uint(3),            # network_id: regtest
        2: cbor_uint(2),            # source_family (opaque to the mock)
        3: cbor_uint(0),            # account
        4: cbor_uint(0),            # change
        5: cbor_uint(0),            # address_index
        6: cbor_bytes(protected_spk),
        7: cbor_uint(0),            # scope: script
    })
    asset_hash = th("QD4/v1/asset", asset_descriptor)

    # --- record: format 0x41 single HD on regtest ---
    header_core = b"QD4" + bytes([0x01, 0x41, 0x03, 0x01, 0x01]) + locator
    assert len(header_core) == 16

    # --- per-leaf derivation (leaf_index 0) ---
    leaf_index = 0
    leaf_context = th("QD4/v1/leaf-context", header_core + struct.pack(">I", leaf_index) + asset_hash)
    authority_secret = hkdf_expand_sha512(qd4_root, b"QD4/v1/authority-secret" + leaf_context)
    commitment_blind = hkdf_expand_sha512(qd4_root, b"QD4/v1/commitment-blind" + leaf_context)
    source_aux = hkdf_expand_sha512(qd4_root, b"QD4/v1/source-proof-aux" + leaf_context)
    scan_key = hkdf_expand_sha512(qd4_root, b"QD4/v1/scan-key")

    # --- mock authority commitment (regtest authority profile) ---
    authority_commitment = th("QSAVE/recovery/mock/qd4-commit/v1", authority_secret + commitment_blind)

    # --- leaf opening chain ---
    leaf_body_hash = th(
        "QD4/v1/leaf-body",
        header_core + struct.pack(">I", leaf_index) + asset_hash
        + authority_hash_mock + claim_context_hash_mock + source_control_proof_hash_mock,
    )
    leaf_hash = th("QD4/v1/leaf", commitment_blind + leaf_body_hash)
    commitment_root = leaf_hash  # format 0x41: single leaf

    # --- scan tag / checksum / record hash ---
    bytes_0_47 = header_core + commitment_root
    scan_tag = hmac.new(scan_key, b"QD4/v1/scan" + bytes_0_47, hashlib.sha256).digest()[:16]
    bytes_0_63 = bytes_0_47 + scan_tag
    checksum = th("QD4/v1/checksum", bytes_0_63)[:4]
    record_bytes = bytes_0_63 + checksum
    assert len(record_bytes) == 68
    record_hash = th("QD4/v1/record", record_bytes)

    # --- use authorization (action 0 = recovery) ---
    use_context = cbor_map({
        0: cbor_uint(0),
        1: cbor_bytes(record_hash),
        2: cbor_bytes(asset_hash),
        3: cbor_bytes(destination_spk),
        4: cbor_bytes(nonce),
        5: cbor_bytes(policy_id),
    })
    use_authorization_message = th("QD4/v1/use-authorization", use_context)
    use_authorization = th(
        "QSAVE/recovery/mock/qd4-pok/v1",
        authority_secret + authority_commitment + use_authorization_message,
    )

    h = lambda b: b.hex()
    vector = {
        "description": "Deterministic QD4 regtest vector for the protective-recovery mock adapters. See gen_qd4_vector.py for the spec-faithful vs regtest-mock boundary.",
        "generator": "contrib/qsave-recovery/gen_qd4_vector.py",
        "qd4_spec_pin": "ffd6ff75f62c79838678c0a80873ba87d8cc66db7852b68473955df2984a3abb",
        "spec_faithful": {
            "asset_descriptor_cbor": h(asset_descriptor),
            "asset_hash": h(asset_hash),
            "header_core": h(header_core),
            "leaf_index": leaf_index,
            "leaf_context": h(leaf_context),
            "authority_secret": h(authority_secret),
            "commitment_blind": h(commitment_blind),
            "source_aux": h(source_aux),
            "scan_key": h(scan_key),
            "leaf_body_hash": h(leaf_body_hash),
            "leaf_hash": h(leaf_hash),
            "commitment_root": h(commitment_root),
            "scan_tag": h(scan_tag),
            "checksum": h(checksum),
            "record_bytes": h(record_bytes),
            "record_hash": h(record_hash),
            "use_context_cbor": h(use_context),
            "use_authorization_message": h(use_authorization_message),
        },
        "regtest_mock": {
            "qd4_root": h(qd4_root),
            "locator_be": h(locator),
            "protected_script_pub_key": h(protected_spk),
            "destination_script_pub_key": h(destination_spk),
            "nonce": h(nonce),
            "policy_id": h(policy_id),
            "authority_hash": h(authority_hash_mock),
            "claim_context_hash": h(claim_context_hash_mock),
            "source_control_proof_hash": h(source_control_proof_hash_mock),
            "authority_commitment": h(authority_commitment),
            "use_authorization": h(use_authorization),
        },
    }
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        __file__).resolve().parents[2] / "test/data/qsave/recovery/qd4_regtest_vector.v1.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(vector, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()
