#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers for the QSAVE registered-route functional tests.

An independent Python encoding of the registry artifact
(src/consensus/qsave/registered/registry.cpp EncodeRegistry) and of a
structurally valid QD4 record. The records made here open to nothing: they are
for tests of the anchor index, which checks structure only.
"""
import hashlib
import struct

from .messages import CTxOut
from .script import CScript, OP_RETURN

SLH_DSA_SHA2_128S = 20
SLH_DSA_SHA2_128F = 21
_SIZES = {SLH_DSA_SHA2_128S: (32, 7856), SLH_DSA_SHA2_128F: (32, 17088)}


def tagged_hash(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def make_registry(cutoff_height, *, network_id=3, parameter_set=SLH_DSA_SHA2_128S, cutoff_rule=1, gap=6, verify_cost=10_000_000,
                  source_profiles=(0x01,), record_formats=0x01 | 0x04):
    """The artifact bytes of a regtest registry with one Profile S entry (profile byte 0x03)."""
    pk_bytes, sig_bytes = _SIZES[parameter_set]
    factor_id = b"QD4-SIG-SLHDSA-v1"
    entry = bytes([1, 0x03, 1, parameter_set]) + struct.pack("<H", 1) + bytes([1, 1, record_formats])  # 0x01 single (0x41), 0x02 batch (0x42), 0x04 checkable (0x43)
    entry += bytes([len(source_profiles)]) + bytes(source_profiles)  # 0x01 single key; 0x02 multisignature signer
    entry += bytes([len(factor_id)]) + factor_id + struct.pack("<I", 1)
    entry += bytes([0])  # no context
    # The cost must be at least the worst case; any larger value loads.
    entry += struct.pack("<HII", pk_bytes, sig_bytes, verify_cost)
    art = b"QSRG" + bytes([1, network_id]) + struct.pack("<I", cutoff_height)
    art += bytes([cutoff_rule, 1, 1, 1]) + struct.pack("<I", gap) + bytes([1])
    art += struct.pack("<H", len(entry)) + entry
    return art


def registry_hash_hex(artifact):
    """The registry hash as the node prints and parses it (uint256 hex)."""
    return tagged_hash("QSAVE/registry/v1", artifact)[::-1].hex()


def write_registry(path, artifact):
    with open(path, "wb") as f:
        f.write(artifact)
    return ["-qsaveregistry=" + str(path), "-qsaveregistryhash=" + registry_hash_hex(artifact)]


def filler_record(format_id, salt, *, network_id=3, authority_profile=0x03, source_profile=0x01):
    r = bytearray(b"QD4" + bytes([0x01, format_id, network_id, authority_profile, source_profile,
                                  0x02, 0, 0, 0, 0, 0, salt, 0]))
    r += bytes((salt ^ (i * 7 + 1)) & 0xff for i in range(32))
    r += bytes((salt + i) & 0xff for i in range(16))
    r += tagged_hash("QD4/v1/checksum", bytes(r))[:4]
    if format_id == 0x43:
        r += bytes([0xc0 + (salt % 4)] * 12)
    assert len(r) == (80 if format_id == 0x43 else 68)
    return bytes(r)


def record_output(record):
    return CTxOut(0, CScript([OP_RETURN, record]))
