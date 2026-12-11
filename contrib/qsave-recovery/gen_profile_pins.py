#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# QSAVE protective recovery: deterministic profile-pin ledger generator.
#
# Independent (second-implementation) derivation of every identifier and
# content hash of the UNIT-TEST profile: the regtest test profile's
# identifiers (regtest-recovery-v01) with the registered route as its one
# proof system, for a fixed test registry of one SLH-DSA-SHA2-128s entry.
# hashlib-only tagged hashes plus a minimal pure-Python secp256k1
# (deterministic, generator-only point multiplication) for the ten classical
# group keys. The C++ (src/test/util/qsave_recovery_doubles.h
# qsave_test::BuildRecoveryProfile, built on the consensus library's
# BuildRegtestBaseProfileForTest, registered::ApplyLane and
# recovery::BuildRegtestRecoveryProfile) MUST reproduce every value here
# byte-for-byte; qsave_recovery_profile_cost_tests and
# qsave_deployment_profile_tests assert it against the generated-header copy
# of this ledger.
#
# TaggedHash(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)  (wire order)
# Every registry, policy, cost-table and profile identifier is a hash of
# CONTENT. This file reimplements, independently of the C++
# (consensus/qsave/deployment.cpp, profile.cpp, registered/registry.cpp,
# registered/lane.cpp), the canonical encodings of the registry artifact, the
# cost table, the automatic-factor registry, the mandatory-factor policy, the
# native-path registry, the recovery profile and the deployment profile.
# build_ledger() is importable: the functional tests call it with their own
# heights, registry, carrier format id and route verifier ids, and compare the
# result with what the node reports in getqsaveinfo.
#
# The seed-proof lanes (proof systems 9 to 12 of regtest-qsave-default-v01 and
# regtest-qsave-lanes-v01) are described too: build_ledger(seed_lanes=True)
# adds the unified verifier's id, the four shape ids and the four cost rows
# (seed_lane_proof_systems, seed_lane_cost_rows), so the factor-registry hash,
# the mandatory-factor-policy hash and the cost table id of such a profile are
# derived here and not taken from a node. So are the carrier format id of the
# paired proof transaction (pair_carrier_format_id) and the verifier id of
# release route 2 (seed_release_verifier_id).
#
# network_id / activation_id reproduce the base profile derivations
# (profile.cpp RegtestId(tag) = SHA256("QSAVE/regtest/" + tag), single bare
# SHA256 of the ASCII tag; activation tag carries the "-<profile_name>"
# suffix) so the recovery profile binds the same identifiers as the base
# profile instance it extends.
import hashlib
import json
import struct
import sys
from pathlib import Path

PROFILE_NAME = "regtest-recovery-v01"
# The profiles that take the fixed (shipping) values: the regtest default, the
# profile on the real lanes only, and the development network's.
FIXED_VALUE_PROFILE_NAMES = ("regtest-qsave-default-v01", "regtest-qsave-lanes-v01", "signet-qsave-devnet-v02")


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def th(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)


# --- minimal secp256k1 (deterministic test keys only; NOT production crypto) ---
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _inv(a: int) -> int:
    return pow(a, P - 2, P)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def _mul(k: int, point=G):
    acc = None
    while k:
        if k & 1:
            acc = _add(acc, point)
        point = _add(point, point)
        k >>= 1
    return acc


def pubkey33(priv: int) -> bytes:
    x, y = _mul(priv)
    return bytes([0x02 + (y & 1)]) + x.to_bytes(32, "big")


def derive_group_key(pool: str, index: int):
    # Deterministic scalar: TaggedHash("QSAVE/recovery/test-key/<pool>/v1",
    # uint32_le(index) || uint32_le(attempt)), attempt incremented until the
    # scalar is a valid non-zero secp256k1 secret (attempt 0 suffices with
    # overwhelming probability; the loop is the documented recipe).
    attempt = 0
    while True:
        scalar = int.from_bytes(
            th(f"QSAVE/recovery/test-key/{pool}/v1", struct.pack("<II", index, attempt)), "big")
        if 0 < scalar < N:
            return attempt, scalar
        attempt += 1


# Profile S key hashes of the ten regtest keyholders: TH("QD4/v1/authority",
# 0x03 || SLH-DSA-SHA2-128s public key). There is no SLH-DSA implementation in
# this script, so these are INPUTS here, taken from the C++ test
# qsave_pool_control_tests/pinned_key_hashes_are_the_test_keys, which derives
# each key from a public string (src/test/util/qsave_pool.h) and prints its
# hash. The parameter set is a test choice and is not fixed. What this script
# reimplements independently is the encoding and the hashes built over them.
POOL_PQ_KEY_HASHES = {
    "recovery-pool": [
        "2b86f634fdbe8934e32960f4fd9b9902889b94a7d08b4c1bc3ba5a058d562d01",
        "9af208a119bd6d9d64b721da1781cfd28052a2a25a1e92721af8f01c5e90f550",
        "825d463f6254f1fc12e7876730e739b82ba1a6b425b96c10b8a22f6d281ec069",
        "fc6f0142d4dbef2281a15eacd893a0d37c7517098d5c71c93f4e2383f24697ee",
        "6f1b1c9e3b126b9565a176de6cce2c30e2746d902b2556ffc1a0fd79e7ab1662",
    ],
    "supervisor-pool": [
        "651abb53c1052ad59f6d9755850c7043db2e0ee32a0f203d4f06bd6e26494ffe",
        "5b47397853772db1a9e8036d208f782519797d77f4445daf1c7cad685ce331a1",
        "dd43ba7e3f91fe70fb82a09426af5e3283a9c492919b0b23cfc801ac68aa1bf9",
        "2f8e6c27650e143d3f63de2a449ab20260b8fd112b9d13f3c53e79c7c461ea17",
        "0c149cea9ff74dc8baa596793d21a20bb824f210a8313c4f13368e37d3cbe5bf",
    ],
}

# The Profile S entry the pool's holders sign under (registry entry encoding,
# src/consensus/qsave/registered/registry.h). SLH-DSA-SHA2-128s: a test choice.
POOL_PQ_ENTRY = {
    "entry_version": 1,
    "authority_profile": 0x03,
    "kind": 1,                 # signature authority
    "parameter_set": 20,       # SLH-DSA-SHA2-128s
    "verifier": 1,             # SLH-DSA pure
    "message_layout": 1,       # QD4 authorization
    "status": 2,               # mandatory
    "record_formats": 0x01,
    "source_profiles": [0x01],
    "factor_id": b"QSAVE-POOL-SLHDSA-v1",
    "factor_version": 1,
    "context": b"",
    "public_key_bytes": 32,
    "signature_bytes": 7856,
    "verify_cost": 3894,       # worst-case SHA-2 compressions of one verification
}


def encode_registry_entry(e: dict) -> bytes:
    return b"".join([
        bytes([e["entry_version"], e["authority_profile"], e["kind"], e["parameter_set"]]),
        struct.pack("<H", e["verifier"]),
        bytes([e["message_layout"], e["status"], e["record_formats"]]),
        bytes([len(e["source_profiles"])]) + bytes(e["source_profiles"]),
        bytes([len(e["factor_id"])]) + e["factor_id"],
        struct.pack("<I", e["factor_version"]),
        bytes([len(e["context"])]) + e["context"],
        struct.pack("<H", e["public_key_bytes"]),
        struct.pack("<I", e["signature_bytes"]),
        struct.pack("<I", e["verify_cost"]),
    ])


def encode_pool_control(control: dict) -> bytes:
    """src/consensus/qsave/recovery/pool.h PoolControl::Encode, field for field."""
    entry = encode_registry_entry(control["pq_entry"])
    out = [b"QSPC", bytes([1]), struct.pack("<H", len(entry)), entry]
    out.append(bytes([len(control["groups"])]))
    for g in control["groups"]:
        out.append(bytes([g["threshold"], len(g["members"])]))
        for m in g["members"]:
            out.append(bytes.fromhex(m["classical"]) + bytes.fromhex(m["pq_key_hash"]))
    out.append(bytes([len(control["levels"])]))
    for lv in control["levels"]:
        out.append(bytes([len(lv["groups"])]) + bytes(lv["groups"]) + struct.pack("<I", lv["delay_blocks"]))
    out.append(bytes([len(control["veto_holders"])]))
    for m in control["veto_holders"]:
        out.append(bytes.fromhex(m["classical"]) + bytes.fromhex(m["pq_key_hash"]))
    out.append(bytes([control["veto_fix"]]) + struct.pack("<I", control["veto_confirm_blocks"])
               + bytes([control["min_veto_holders"]]) + struct.pack("<I", control["removal_effect_delay_blocks"]))
    out.append(bytes([control["owner_beats_pending"]]))
    out.append(bytes([control["profile_change_enabled"], len(control["profile_change_groups"])])
               + bytes(control["profile_change_groups"]) + struct.pack("<I", control["profile_change_delay_blocks"]))
    out.append(struct.pack("<q", control["rate_limit_sats"]) + struct.pack("<I", control["rate_window_blocks"]))
    return b"".join(out)


def regtest_id(tag: str) -> bytes:
    return sha256(("QSAVE/regtest/" + tag).encode())


def u8(v):
    return struct.pack("<B", v)


def u16(v):
    return struct.pack("<H", v)


def u32(v):
    return struct.pack("<I", v)


def i32(v):
    return struct.pack("<i", v)


def i64(v):
    return struct.pack("<q", v)


# --- the registry of the registered route --------------------------------
# registered/registry.cpp EncodeRegistry, field for field. The unit tests put
# this registry in force (src/test/util/qsave_recovery_doubles.h TestRegistry:
# qsave_registered_test::MakeRegistry(SHA2_128S, TEST_REGISTRY_CUTOFF)).
TEST_REGISTRY_CUTOFF = 50

# The one entry of the test registry (registry entry encoding,
# src/consensus/qsave/registered/registry.h). verify_cost is the worst-case
# count of SHA-2 compressions of one SLH-DSA-SHA2-128s verification of a
# 32-byte message with no context; it is an INPUT here (there is no SLH-DSA
# implementation in this script), the same number as POOL_PQ_ENTRY's.
TEST_REGISTRY_ENTRY = {
    "entry_version": 1,
    "authority_profile": 0x03,
    "kind": 1,                 # signature authority
    "parameter_set": 20,       # SLH-DSA-SHA2-128s
    "verifier": 1,             # SLH-DSA pure
    "message_layout": 1,       # QD4 authorization
    "status": 1,               # optional
    "record_formats": 0x01 | 0x04,  # QD4 formats 0x41 (single) and 0x43 (checkable)
    "source_profiles": [0x01],
    "factor_id": b"QD4-SIG-SLHDSA-v1",
    "factor_version": 1,
    "context": b"",
    "public_key_bytes": 32,
    "signature_bytes": 7856,
    "verify_cost": 3894,
}


def encode_registry(entries: list, cutoff_height: int, network_id: int = 3, cutoff_rule: int = 1,
                    min_cutoff_to_enforcement_gap: int = 6) -> bytes:
    """The registry artifact. network 3 = regtest; cutoff_rule 1 = inclusive;
    successor rule 1 (none), duplicate rule 1 (each accepted), release rule 1
    (single source): the only values a registry can state."""
    out = b"QSRG" + bytes([1, network_id]) + struct.pack("<I", cutoff_height)
    out += bytes([cutoff_rule, 1, 1, 1]) + struct.pack("<I", min_cutoff_to_enforcement_gap)
    out += bytes([len(entries)])
    for e in entries:
        enc = encode_registry_entry(e)
        out += struct.pack("<H", len(enc)) + enc
    return out


def test_registry_artifact(cutoff_height: int = TEST_REGISTRY_CUTOFF) -> bytes:
    return encode_registry([TEST_REGISTRY_ENTRY], cutoff_height)


def registry_artifact_hash(artifact: bytes) -> bytes:
    return th("QSAVE/registry/v1", artifact)


def describe_registry(artifact: bytes) -> dict:
    """What the profile takes from a registry artifact: its hash, the height
    at which advance registration ends and the lane's per-claim cost (the largest verify_cost of its entries,
    registered/lane.cpp LanePerClaimCost). Reads the artifact layout; it does
    not validate the artifact (the node does)."""
    if artifact[:4] != b"QSRG" or artifact[4] != 1:
        raise ValueError("not a version-1 registry artifact")
    cutoff = struct.unpack_from("<I", artifact, 6)[0]
    count = artifact[18]
    pos = 19
    per_claim_cost = 0
    for _ in range(count):
        length = struct.unpack_from("<H", artifact, pos)[0]
        entry = artifact[pos + 2:pos + 2 + length]
        if len(entry) != length or length < 4:
            raise ValueError("truncated registry artifact")
        per_claim_cost = max(per_claim_cost, struct.unpack_from("<I", entry, length - 4)[0])
        pos += 2 + length
    if pos != len(artifact):
        raise ValueError("trailing bytes in registry artifact")
    return {"hash": registry_artifact_hash(artifact), "cutoff": cutoff, "per_claim_cost": per_claim_cost}


def lane_release_verifier_id(registry_hash_bytes: bytes) -> bytes:
    """registered/lane.cpp LaneReleaseVerifierId: the release verifier of the
    registered route, pinned for recovery route 1 by the node's loader when a
    registry is in force."""
    return th("QSAVE/v1/registered-route/release-verifier-id", registry_hash_bytes)


def lane_release_guard_verifier_id() -> bytes:
    """registered/lane.cpp LaneReleaseGuardVerifierId: the release verifier
    that refuses every release."""
    return th("QSAVE/v1/registered-route/release-verifier-id/no-registry", bytes(32))


# --- the base (conditional-spending) profile content ---------------------
# The regtest test profile with the registered route as its one proof system:
# what profile.cpp BuildRegtestBaseProfileForTest builds (the regtest
# identifiers, limits and envelopes, then registered/lane.cpp ApplyLane for
# the registry in force). Stated here independently.

# Script classes (PrevoutScriptType) and auth modes (AuthMode) by number.
UNIVERSAL_SCOPE = [0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12]  # all but PROVABLY_UNSPENDABLE (8)
HD_WALLET_ROOT, ACCOUNT_ROOT, SCRIPT_POLICY_ROOT = 0, 1, 2
# Script Type Authorization Table: class -> auth modes permitted for it.
AUTH_TABLE = {
    0: set(),                                                # P2PK: no automatic factor
    1: {HD_WALLET_ROOT, ACCOUNT_ROOT},                       # P2PKH
    2: {SCRIPT_POLICY_ROOT},                                 # P2SH legacy script
    3: {HD_WALLET_ROOT, ACCOUNT_ROOT},                       # P2WPKH
    4: {SCRIPT_POLICY_ROOT},                                 # P2WSH
    5: {HD_WALLET_ROOT, ACCOUNT_ROOT, SCRIPT_POLICY_ROOT},   # P2TR
    6: set(), 7: set(), 9: set(), 10: set(),                 # bare multisig, bare script, unknown
    11: {HD_WALLET_ROOT, ACCOUNT_ROOT},                      # P2SH-P2WPKH
    12: {SCRIPT_POLICY_ROOT},                                # P2SH-P2WSH
}

REGISTERED_LANE_PROOF_SYSTEM_ID = 8
MAX_INPUTS_PER_TX = 100


def base_profile(profile_name: str, optional_height: int, enforcement_height: int, registry: dict = None) -> dict:
    """`registry` is {"hash", "cutoff", "per_claim_cost"} (describe_registry);
    the default is the unit tests' registry."""
    if registry is None:
        registry = describe_registry(test_registry_artifact())
    suffix = "-" + profile_name
    rh = registry["hash"]
    lane_verifier_id = th("QSAVE/v1/registered-route/verifier-id", rh)
    lane_proof_shape_id = th("QSAVE/v1/registered-route/proof-shape", rh)
    aggregation_modes = [0, 1]                         # PER_TRANSACTION, PER_AUTH_GROUP
    return {
        "profile_version": 1,
        "network_id": regtest_id("network"),
        "activation_id": regtest_id("activation" + suffix),
        "optional_height": optional_height,
        "enforcement_height": enforcement_height,
        # The height at which advance registration ends: no record mined
        # after it is a factor.
        "watermark_cutoff_height": registry["cutoff"],
        "canonical_encoding_id": sha256(b"QSAVE/v1/canonical-encoding"),
        "carrier_format_id": regtest_id("carrier-format" + suffix),
        "test_vector_suite_id": regtest_id("test-vectors" + suffix),
        "proof_systems": [{
            "proof_system_id": REGISTERED_LANE_PROOF_SYSTEM_ID,
            "verifier_id": lane_verifier_id,
            "verifier_program_hash": th("QSAVE/v1/registered-route/verifier-program", rh),
            "proof_shape_id": lane_proof_shape_id,
            "proof_public_input_layout_hash": th("QSAVE/v1/registered-route/public-input-layout", rh),
            "activation_mode": 0,                      # OPTIONAL
            "auth_modes": [HD_WALLET_ROOT],
            "aggregation_modes": aggregation_modes,
            "production_aggregation_required": False,
        }],
        "layout_hd_wallet_root_id": th("QSAVE/v1/registered-route/layout-hd-wallet-root", rh),
        # One row for each aggregation mode of the lane: no fixed cost, the
        # registry's worst-case verification cost for each claim.
        "cost_table": [{
            "verifier_id": lane_verifier_id,
            "proof_shape_id": lane_proof_shape_id,
            "aggregation_mode": mode,
            "fixed_cost": 0,
            "per_claim_cost": registry["per_claim_cost"],
            "ranges": [(1, MAX_INPUTS_PER_TX, 0)],     # [1, max_inputs_per_tx], surcharge 0
        } for mode in aggregation_modes],
        "max_verify_cost_per_tx": 4000000,
        "max_verify_cost_per_block": 80000000,
    }


# --- the seed-proof lanes -------------------------------------------------
# profile.cpp ApplySeedProofLane and seedproof/seedproof_adapter.cpp, stated
# independently. One verifier, four proof systems: one for each source family
# the seed proof has a circuit for. The proof format byte is the last byte of
# the proof's magic ("QSP" then this byte); it is part of the verifier id and
# of every shape id, so a change of the constraint system changes them all.
SEED_PROOF_FORMAT_BYTE = 9
# (proof system id, family name, rows suffix of the shape name, cost of one proof)
SEED_LANES = [
    (9, "p2wpkh", "-n16", 50_000_000),
    (10, "p2pkh", "-n16", 50_000_000),
    (11, "p2sh-p2wpkh", "-n16", 50_000_000),
    (12, "p2tr", "-n17", 100_000_000),      # Taproot key path: a trace of 2^17 rows.
]
SEED_LANE_MAX_BLOCK_COST = 400_000_000


def seed_verifier_id() -> bytes:
    """QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId."""
    return th(f"QSAVE/v1/stark-verifier-id/qsp{SEED_PROOF_FORMAT_BYTE}-p2wpkh-seedproof-v1", b"")


def seed_shape_id(family_name: str, rows: str) -> bytes:
    """QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShape*."""
    return th(f"QSAVE/v1/seedproof-shape/qsp{SEED_PROOF_FORMAT_BYTE}-{family_name}{rows}", b"")


def seed_release_verifier_id() -> bytes:
    """recovery/routes/seed_release.cpp SeedReleaseVerifierId: what a profile
    with the seed lanes pins for release route 2."""
    return th("QSAVE/v1/seed-lane/release-verifier-id", seed_verifier_id())


def seed_lane_proof_systems() -> list:
    return [{
        "proof_system_id": ps_id,
        "verifier_id": seed_verifier_id(),
        "verifier_program_hash": sha256(f"QSAVE/v1/seed-lane/verifier-program/{name}".encode()),
        "proof_shape_id": seed_shape_id(name, rows),
        "proof_public_input_layout_hash": sha256(f"QSAVE/v1/seed-lane/public-input-layout/{name}".encode()),
        "activation_mode": 0,                      # OPTIONAL
        "auth_modes": [HD_WALLET_ROOT],
        "aggregation_modes": [0],                  # PER_TRANSACTION: one proof, one claim
        "production_aggregation_required": False,
    } for (ps_id, name, rows, _cost) in SEED_LANES]


def seed_lane_cost_rows() -> list:
    return [{
        "verifier_id": seed_verifier_id(),
        "proof_shape_id": seed_shape_id(name, rows),
        "aggregation_mode": 0,
        "fixed_cost": 0,
        "per_claim_cost": cost,
        "ranges": [(1, MAX_INPUTS_PER_TX, 0)],
    } for (_ps_id, name, rows, cost) in SEED_LANES]


def apply_seed_lanes(base: dict) -> None:
    """Add the seed lanes to a base profile, after the registered lane."""
    base["proof_systems"] += seed_lane_proof_systems()
    base["cost_table"] += seed_lane_cost_rows()
    most = max(cost for (_i, _n, _r, cost) in SEED_LANES)
    base["max_verify_cost_per_tx"] = max(base["max_verify_cost_per_tx"], most)
    base["max_verify_cost_per_block"] = SEED_LANE_MAX_BLOCK_COST


# --- the paired proof transaction as carrier ------------------------------
PAIR_CARRIER_WITNESS_VERSION = 14        # profile.h REGTEST_PAIR_CARRIER_WITNESS_VERSION
PAIR_PLACEMENT_IMMEDIATELY_AFTER = 0     # pair.h PairPlacement


def pair_carrier_format_id(profile_name: str, witness_version: int = PAIR_CARRIER_WITNESS_VERSION,
                           placement: int = PAIR_PLACEMENT_IMMEDIATELY_AFTER) -> bytes:
    """pair.cpp ComputePairCarrierFormatId over the profile's base carrier
    format id (profile.cpp ApplyPairCarrier)."""
    base_format = regtest_id("carrier-format-" + profile_name)
    return th("QSAVE/v1/carrier-format/paired-proof-tx", base_format + u8(witness_version) + u8(placement))


# The script classes of the four single-key source families (QD4 record format:
# P2PKH, P2SH-P2WPKH, P2WPKH, Taproot key path), the only ones a verifier of
# these profiles takes: the registered lane's spend verifier, and one seed lane
# for each. P2PK is not a family, and the Script Type Authorization Table
# above permits no auth mode for a P2PK claim, so
# the mandatory-factor-policy hash commits no pair for P2PK. The table says
# which auth mode a claim may name; this set says which classes have a factor.
SINGLE_KEY_FAMILY_CLASSES = {1, 11, 3, 5}
REGISTERED_LANE_AND_SEED_LANE_IDS = {8, 9, 10, 11, 12}


def classes_without_factor_path(base: dict) -> list:
    """Universal-scope script classes of which no verifier of the profile
    takes any script (profile.cpp ScriptTypesWithoutFactorPath). Under a
    registry that admits multisignature signer records, an m-of-n
    script of classes 2 and 4 has a factor as well; no registry made here
    admits them."""
    has_lane = any(ps["proof_system_id"] in REGISTERED_LANE_AND_SEED_LANE_IDS for ps in base["proof_systems"])
    with_path = SINGLE_KEY_FAMILY_CLASSES if has_lane else set()
    return [cls for cls in UNIVERSAL_SCOPE if cls not in with_path]


def encode_cost_table(base: dict) -> bytes:
    out = u32(len(base["cost_table"]))
    for row in base["cost_table"]:
        out += row["verifier_id"] + row["proof_shape_id"] + u8(row["aggregation_mode"])
        out += i64(row["fixed_cost"]) + i64(row["per_claim_cost"])
        out += u32(len(row["ranges"]))
        for (first, last, surcharge) in row["ranges"]:
            out += u32(first) + u32(last) + i64(surcharge)
    out += i64(base["max_verify_cost_per_tx"]) + i64(base["max_verify_cost_per_block"])
    return out


def encode_factor_registry(base: dict) -> bytes:
    out = u32(len(base["proof_systems"]))
    for ps in base["proof_systems"]:
        out += u16(ps["proof_system_id"]) + ps["verifier_id"] + ps["verifier_program_hash"]
        out += ps["proof_shape_id"] + ps["proof_public_input_layout_hash"]
        out += u8(ps["activation_mode"])
        out += u8(len(ps["auth_modes"])) + bytes(ps["auth_modes"])
        out += u8(len(ps["aggregation_modes"])) + bytes(ps["aggregation_modes"])
        out += u8(1 if ps["production_aggregation_required"] else 0)
    return out


def encode_mandatory_policy(base: dict) -> bytes:
    out = u8(len(UNIVERSAL_SCOPE))
    for cls in UNIVERSAL_SCOPE:
        pairs = b""
        count = 0
        for ps in base["proof_systems"]:
            for mode in ps["auth_modes"]:
                if mode in AUTH_TABLE[cls]:
                    pairs += u16(ps["proof_system_id"]) + u8(mode)
                    count += 1
        out += u8(cls) + u8(count) + pairs + u8(1)   # consequence 1 = PROTECTIVE_RECOVERY
    return out


NATIVE_ENTRY_FIELDS = [
    "native_path_id", "native_path_version", "output_and_executed_path_rule_hash",
    "authorization_statement_hash", "verifier_id", "verifier_program_hash",
    "transaction_message_id", "canonical_encoding_id", "cost_table_id",
    "test_vector_suite_id", "activation_id",
]


def encode_native_registry(entries: list) -> bytes:
    out = u32(len(entries))
    for e in entries:
        for field in NATIVE_ENTRY_FIELDS:
            out += u16(e[field]) if field == "native_path_version" else e[field]
    return out


# --- the unit tests' doubles (src/test/util/qsave_recovery_doubles.cpp) -----
# A native-path entry for one fixed witness-v2 program (classification tests
# only; its spend-side verifier refuses every proof), and the verifier ids the
# unit-test profile pins for recovery routes 1 and 2. None of these is known
# to the node.
def native_double_spk() -> bytes:
    return bytes([0x52, 0x20]) + th("QSAVE/test/native-double/spk/v1", b"")


NATIVE_DOUBLE_LEAF = b"QSAVE unit-test native leaf v1"


def native_double_entry(base: dict) -> dict:
    rule_hash = th("QSAVE/test/native-double/rule/v1", native_double_spk() + sha256(NATIVE_DOUBLE_LEAF))
    return {
        "native_path_id": th("QSAVE/test/native-double/id/v1", b""),
        "native_path_version": 1,
        "output_and_executed_path_rule_hash": rule_hash,
        "authorization_statement_hash": th("QSAVE/test/native-double/statement/v1", b""),
        "verifier_id": th("QSAVE/test/native-double/verifier/v1", b""),
        "verifier_program_hash": th("QSAVE/test/native-double/program/v1", b""),
        "transaction_message_id": th("QSAVE/test/native-double/message/v1", b""),
        "canonical_encoding_id": base["canonical_encoding_id"],
        "cost_table_id": th("QSAVE/test/native-double/cost-table/v1", b""),
        "test_vector_suite_id": th("QSAVE/test/native-double/vectors/v1", b""),
        "activation_id": base["activation_id"],
    }


def route_double_verifier_id(route_number: int) -> bytes:
    return th(f"QSAVE/test/route{route_number}-double/verifier/v1", b"")


def build_ledger(optional_height: int = 1, enforcement_height: int = 100,
                 with_mock_native: bool = False, profile_name: str = PROFILE_NAME,
                 pool_control_override: dict = None, carrier_format_id_override: bytes = None, *,
                 with_native: bool = None,
                 registry_artifact: bytes = None, registry_hash: bytes = None,
                 registry_cutoff: int = None, registry_per_claim_cost: int = None,
                 carrier_format_id: bytes = None,
                 route1_verifier_id: bytes = None, route2_verifier_id: bytes = None,
                 automatic_factor_registry_hash: bytes = None,
                 mandatory_factor_policy_hash: bytes = None,
                 cost_table_id: bytes = None,
                 seed_lanes: bool = False) -> dict:
    """The ledger of a profile built as the unit-test profile is.

    The registry in force: `registry_artifact` (its bytes; hash, the height
    at which advance registration ends and per-claim cost are read from it), or `registry_hash` with
    `registry_cutoff` and `registry_per_claim_cost`. A value given beside the
    artifact replaces the one read from it. Default: the unit tests' registry.

    `profile_name`: the name the base identifiers derive from (activation id,
    carrier format id, test vector suite id).
    `carrier_format_id`: the format id of another carrier (the paired proof
    transaction); everything built on it is recomputed.
    `route1_verifier_id`, `route2_verifier_id`: the verifier ids the profile
    pins for recovery routes 1 and 2. Default: the unit tests' route doubles.
    The node's loader pins lane_release_verifier_id(registry hash) for route 1
    when a registry is in force.
    `seed_lanes`: the profile has the seed-proof lanes (proof systems 9 to
    12) after the registered lane; the factor-registry hash, the
    mandatory-factor-policy hash and the cost table id are computed with them.
    `automatic_factor_registry_hash`, `mandatory_factor_policy_hash`,
    `cost_table_id`: for a profile with proof systems this file does not
    describe, the three hashes those change, as inputs.
    `with_native`: the native registry holds the unit tests' native-path
    double. `with_mock_native` and `carrier_format_id_override` are the former
    names of `with_native` and `carrier_format_id`."""
    if with_native is None:
        with_native = with_mock_native
    if carrier_format_id is None:
        carrier_format_id = carrier_format_id_override

    registry = None
    if registry_artifact is not None:
        registry = describe_registry(registry_artifact)
    elif registry_hash is not None:
        if registry_cutoff is None or registry_per_claim_cost is None:
            raise ValueError("registry_hash needs registry_cutoff and registry_per_claim_cost")
        registry = {}
    elif registry_cutoff is not None or registry_per_claim_cost is not None:
        registry = describe_registry(test_registry_artifact(
            TEST_REGISTRY_CUTOFF if registry_cutoff is None else registry_cutoff))
    if registry is not None:
        if registry_hash is not None:
            registry["hash"] = registry_hash
        if registry_cutoff is not None:
            registry["cutoff"] = registry_cutoff
        if registry_per_claim_cost is not None:
            registry["per_claim_cost"] = registry_per_claim_cost

    base = base_profile(profile_name, optional_height, enforcement_height, registry=registry)
    if seed_lanes:
        apply_seed_lanes(base)
    if carrier_format_id is not None:
        base["carrier_format_id"] = carrier_format_id
    network_id = base["network_id"]
    activation_id = base["activation_id"]

    recovery_profile_id = th("QSAVE/recovery/profile-id/v1", PROFILE_NAME.encode())
    recovery_policy_id = th("QSAVE/recovery/policy-id/v1", PROFILE_NAME.encode())
    recovery_magic = th("QSAVE/recovery/magic/v1",
                        network_id + activation_id + recovery_profile_id)[:16]

    pools = {}
    for pool in ("recovery-pool", "supervisor-pool"):
        keys = []
        for i in range(5):
            attempt, scalar = derive_group_key(pool, i)
            keys.append({
                "index": i,
                "attempt": attempt,
                "scalar": scalar.to_bytes(32, "big").hex(),
                "pubkey33": pubkey33(scalar).hex(),
            })
        pools[pool] = keys

    # The control structure of the pool, as data: the protective-recovery
    # draft's two groups of five with three from each, both required; one
    # level, no delay, no veto holder; every switch off. None of these values
    # is fixed.
    pool_control = {
        "pq_entry": POOL_PQ_ENTRY,
        "groups": [
            {"threshold": 3,
             "members": [{"classical": k["pubkey33"], "pq_key_hash": POOL_PQ_KEY_HASHES[pool][k["index"]]}
                         for k in pools[pool]]}
            for pool in ("recovery-pool", "supervisor-pool")],
        "levels": [{"groups": [0, 1], "delay_blocks": 0}],
        "veto_holders": [],
        "veto_fix": 0, "veto_confirm_blocks": 0, "min_veto_holders": 0, "removal_effect_delay_blocks": 0,
        # On in the fixed-value (shipping) profiles; the test profiles keep
        # it off.
        "owner_beats_pending": 1 if profile_name in FIXED_VALUE_PROFILE_NAMES else 0,
        "profile_change_enabled": 0, "profile_change_groups": [], "profile_change_delay_blocks": 0,
        "rate_limit_sats": 0, "rate_window_blocks": 0,
    }
    if pool_control_override is not None:
        # Another control structure (regtest -qsavepoolcontrol): same encoding,
        # other values.
        pool_control = pool_control_override
    pool_control_enc = encode_pool_control(pool_control)
    pool_control_hash = th("QSAVE/recovery/pool-control/v1", pool_control_enc)

    # Two routes: 1 pre-committed, 2 release-proved.
    route_rule_ids = {str(r): th("QSAVE/recovery/route-rule/v2", bytes([r])).hex()
                      for r in (1, 2)}
    route_verifier_ids = {
        "1": (route_double_verifier_id(1) if route1_verifier_id is None else route1_verifier_id).hex(),
        "2": (route_double_verifier_id(2) if route2_verifier_id is None else route2_verifier_id).hex(),
    }
    # The SLH-DSA pool-authorization verifier (pool.h).
    pq_quorum_verifier_id = th("QSAVE/recovery/pool-auth-verifier/slh-dsa/v1", b"").hex()
    routes = [
        {"route_number": r, "route_rule_id": route_rule_ids[str(r)],
         "verifier_id": route_verifier_ids[str(r)], "enabled": True}
        for r in (1, 2)]

    # Native registry: EMPTY in every node-loadable profile.
    # The unit-test variant holds the one native-path double.
    native_entries = [native_double_entry(base)] if with_native else []

    # --- content hashes ---
    if cost_table_id is None:
        cost_table_id = th("QSAVE/cost-table/v1", encode_cost_table(base))
    if automatic_factor_registry_hash is None:
        automatic_factor_registry_hash = th("QSAVE/registry/automatic-factor/v1", encode_factor_registry(base))
    if mandatory_factor_policy_hash is None:
        mandatory_factor_policy_hash = th("QSAVE/policy/mandatory-factor/v1", encode_mandatory_policy(base))
    post_quantum_native_registry_hash = th("QSAVE/registry/pq-native/v1", encode_native_registry(native_entries))

    # --- canonical recovery-profile encoding + hash ---
    # (class, provisional bps, reserve bps, challenge blocks, reserve blocks)
    policy_rows = [
        (0, 0, 10000, 144, 288), (1, 2500, 7500, 72, 144), (2, 7500, 2500, 36, 72), (3, 9000, 1000, 18, 36)]
    maximum_recovery_absolute_fee = 100000
    maximum_recovery_fee_rate = 2000
    enc = b"".join([
        network_id, activation_id, recovery_profile_id, recovery_policy_id,
        automatic_factor_registry_hash,
        mandatory_factor_policy_hash,
        post_quantum_native_registry_hash,
        recovery_magic,
        bytes([1]),                       # scope_mode: UNIVERSAL_UNMIGRATED = 1
        struct.pack("<I", 0),             # rapid_recovery_delay_blocks
        struct.pack("<q", maximum_recovery_absolute_fee),
        struct.pack("<q", maximum_recovery_fee_rate),
        struct.pack("<q", 500),           # entry_record_cost
        struct.pack("<q", 2000),          # release_proof_cost_per_item
        struct.pack("<q", 4000),          # governance_release_cost
        struct.pack("<I", 32),            # max_release_items_per_tx
        pool_control_hash,                # the whole control structure
        bytes([len(routes)]),
        b"".join(bytes([r["route_number"]]) + bytes.fromhex(r["route_rule_id"])
                 + bytes.fromhex(r["verifier_id"]) + bytes([1 if r["enabled"] else 0])
                 for r in routes),
        bytes([len(policy_rows)]),
        b"".join(bytes([c]) + struct.pack("<H", p) + struct.pack("<H", rv)
                 + struct.pack("<I", ch) + struct.pack("<I", rb) for (c, p, rv, ch, rb) in policy_rows),
        bytes.fromhex(pq_quorum_verifier_id),
    ])
    recovery_profile_hash = th("QSAVE/recovery/profile-hash/v3", enc)

    # --- deployment profile: the BIP's sixteen fields, in its order ---
    deployment_enc = b"".join([
        u16(base["profile_version"]),
        network_id,
        activation_id,
        i32(base["optional_height"]),
        i32(base["enforcement_height"]),
        i32(base["watermark_cutoff_height"]),
        u8(1),                            # scope_mode = UNIVERSAL_UNMIGRATED
        post_quantum_native_registry_hash,
        automatic_factor_registry_hash,
        mandatory_factor_policy_hash,
        recovery_profile_hash,
        base["carrier_format_id"],
        i64(maximum_recovery_fee_rate),
        i64(maximum_recovery_absolute_fee),
        cost_table_id,
        base["test_vector_suite_id"],
    ])
    deployment_profile_hash = th("QSAVE/deployment-profile/v1", deployment_enc)

    lane = base["proof_systems"][0]
    registry_of_base = registry if registry is not None else describe_registry(test_registry_artifact())

    registry_hashes = {
        # The record field `conditional_profile_hash` is the deployment-profile hash.
        "conditional_profile_hash": deployment_profile_hash.hex(),
        "automatic_factor_registry_hash": automatic_factor_registry_hash.hex(),
        "post_quantum_native_registry_hash": post_quantum_native_registry_hash.hex(),
    }

    return {
        "profile_name": profile_name,
        "recovery_profile_hash": recovery_profile_hash.hex(),
        "canonical_encoding_length": len(enc),
        "registry_hashes": registry_hashes,
        "deployment_profile": {
            "profile_version": base["profile_version"],
            "optional_height": base["optional_height"],
            "enforcement_height": base["enforcement_height"],
            "watermark_cutoff_height": base["watermark_cutoff_height"],
            "scope_mode": "UNIVERSAL_UNMIGRATED",
            "deployment_profile_hash": deployment_profile_hash.hex(),
            "canonical_encoding_length": len(deployment_enc),
            "post_quantum_native_registry_hash": post_quantum_native_registry_hash.hex(),
            "post_quantum_native_registry_entries": len(native_entries),
            "automatic_factor_registry_hash": automatic_factor_registry_hash.hex(),
            "mandatory_factor_policy_hash": mandatory_factor_policy_hash.hex(),
            "recovery_profile_hash": recovery_profile_hash.hex(),
            "carrier_format_id": base["carrier_format_id"].hex(),
            "maximum_recovery_fee_rate": maximum_recovery_fee_rate,
            "maximum_recovery_absolute_fee": maximum_recovery_absolute_fee,
            "consensus_cost_table_id": cost_table_id.hex(),
            "test_vector_suite_id": base["test_vector_suite_id"].hex(),
        },
        "native_registry": [
            {f: (e[f] if f == "native_path_version" else e[f].hex()) for f in NATIVE_ENTRY_FIELDS}
            for e in native_entries],
        "native_double": {
            "script_pub_key": native_double_spk().hex(),
            "leaf": NATIVE_DOUBLE_LEAF.hex(),
        },
        "registered_lane": {
            "registry_hash": registry_of_base["hash"].hex(),
            "per_claim_cost": registry_of_base["per_claim_cost"],
            "proof_system_id": lane["proof_system_id"],
            "verifier_id": lane["verifier_id"].hex(),
            "verifier_program_hash": lane["verifier_program_hash"].hex(),
            "proof_shape_id": lane["proof_shape_id"].hex(),
            "proof_public_input_layout_hash": lane["proof_public_input_layout_hash"].hex(),
            "auth_modes": lane["auth_modes"],
            "aggregation_modes": lane["aggregation_modes"],
            "layout_hd_wallet_root_id": base["layout_hd_wallet_root_id"].hex(),
        },
        "cost_table": {
            "rows": [{"verifier_id": row["verifier_id"].hex(), "proof_shape_id": row["proof_shape_id"].hex(),
                      "aggregation_mode": row["aggregation_mode"], "fixed_cost": row["fixed_cost"],
                      "per_claim_cost": row["per_claim_cost"],
                      "ranges": [{"first_claim_count": f, "last_claim_count": l, "surcharge": sc}
                                 for (f, l, sc) in row["ranges"]]}
                     for row in base["cost_table"]],
            "max_verify_cost_per_tx": base["max_verify_cost_per_tx"],
            "max_verify_cost_per_block": base["max_verify_cost_per_block"],
        },
        "script_classes_without_factor_path": classes_without_factor_path(base),
        "routes": routes,
        "pq_quorum_verifier_id": pq_quorum_verifier_id,
        "generator": "contrib/qsave-recovery/gen_profile_pins.py",
        "derivation_note": "TaggedHash(tag,msg)=SHA256(SHA256(tag)||SHA256(tag)||msg), wire order; group-key recipe in derive_group_key(); every value below is regtest-only and TBD in the BIPs (not mainnet-ready).",
        "network_id": network_id.hex(),
        "activation_id": activation_id.hex(),
        "recovery_profile_id": recovery_profile_id.hex(),
        "recovery_policy_id": recovery_policy_id.hex(),
        "recovery_magic": recovery_magic.hex(),
        "classical_groups": {
            "threshold_per_group": 3,
            "keys": pools,
        },
        "pool_control": {
            "note": "The pool's control structure as profile data (src/consensus/qsave/recovery/pool.h). Every value is a test value. SLH-DSA-SHA2-128s is a test choice.",
            "pq_key_hashes": POOL_PQ_KEY_HASHES,
            "pq_entry_encoding": encode_registry_entry(POOL_PQ_ENTRY).hex(),
            "levels": pool_control["levels"],
            "veto_holders": 0,
            "encoding": pool_control_enc.hex(),
            "pool_control_hash": pool_control_hash.hex(),
        },
        "route_rule_ids": route_rule_ids,
        "route_verifier_ids": route_verifier_ids,
        "rapid_recovery_delay_blocks": 0,
        "rapid_recovery_delay_blocks_test_variant": 3,
        "maximum_recovery_absolute_fee_sats": maximum_recovery_absolute_fee,
        "maximum_recovery_fee_rate_sats_per_kwu": maximum_recovery_fee_rate,
        "entry_record_cost": 500,
        "release_proof_cost_per_item": 2000,
        "governance_release_cost": 4000,
        "max_release_items_per_tx": 32,
        "policy_table": [
            {"evidence_class": 0, "provisional_release_bps": 0,
             "reserve_bps": 10000, "challenge_blocks": 144,
             "reserve_blocks": 288},
            {"evidence_class": 1, "provisional_release_bps": 2500,
             "reserve_bps": 7500, "challenge_blocks": 72,
             "reserve_blocks": 144},
            {"evidence_class": 2, "provisional_release_bps": 7500,
             "reserve_bps": 2500, "challenge_blocks": 36,
             "reserve_blocks": 72},
            {"evidence_class": 3, "provisional_release_bps": 9000,
             "reserve_bps": 1000, "challenge_blocks": 18,
             "reserve_blocks": 36},
        ],
        "policy_table_note": "Example regtest values; the BIP's actuarial schedule is TBD (bip-qsave-protective-recovery §Actuarial recovery schedule). basis points: provisional+reserve+cost margin sum to 10000 per class.",
    }


def main() -> None:
    # The committed ledger pins the unit-test profile: heights optional 1 and
    # enforcement 100, the unit tests' registry, the route doubles and the
    # EMPTY native registry. It records the registry artifact it was made for,
    # and beside it the hashes of the variant whose native registry holds the
    # native-path double.
    artifact = test_registry_artifact()
    ledger = build_ledger(optional_height=1, enforcement_height=100, registry_artifact=artifact)
    variant = build_ledger(optional_height=1, enforcement_height=100, registry_artifact=artifact, with_native=True)
    ledger["registry"] = {
        "artifact": artifact.hex(),
        "entry_encoding": encode_registry_entry(TEST_REGISTRY_ENTRY).hex(),
        "registry_hash": registry_artifact_hash(artifact).hex(),
        "watermark_cutoff_height": TEST_REGISTRY_CUTOFF,
    }
    ledger["native_variant"] = {
        "recovery_profile_hash": variant["recovery_profile_hash"],
        "deployment_profile": variant["deployment_profile"],
        "native_registry": variant["native_registry"],
    }
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        __file__).resolve().parent / "profile_pins.v1.json"
    out.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
