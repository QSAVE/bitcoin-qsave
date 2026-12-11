#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# QSAVE: byte-exact reference computation of the P2WPKH HD-root worked
# example. This script is a SECOND, independent
# reimplementation of the consensus hash/encoding constructions. It exists
# to (a) generate test/data/qsave/p2wpkh_hd_root.json and (b) prove that an
# external reimplementation can reproduce the C++ values from raw bytes
# It depends
# only on hashlib + struct. This generator matches
# the C++ layout, where qsave_tx_view_hash excludes
# carrier outputs and qsave_message does not absorb hash_qsave_carrier_headers.
#
# Canonical encoding:
#   - unsigned ints: little-endian fixed-width
#   - byte strings / vectors: CompactSize length prefix + raw element bytes
#   - uint256: 32 raw bytes, NATURAL SHA256 output order (no display reversal)
#   - enums (AuthMode/AggregationMode/PrevoutScriptType/ChunkRole): single byte
#
# TaggedHash(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)
# Hash(msg)            = SHA256(msg)        (bare Hash)
#
# IMPORTANT: every uint256 here is held in NATURAL (wire) byte order, the same
# order the C++ `uint256` `m_data` holds after `CSHA256().Finalize(begin())`.
# We only reverse to hex-for-display at the very end via hexd() if a value is
# meant to be shown the way Core's uint256::ToString() prints it. The JSON
# fixture stores BOTH wire-order ("*_wire") and display-order where useful, but
# all consensus hashing uses wire order.

import hashlib
import json
import struct
import sys


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tagged(tag: str, msg: bytes) -> bytes:
    th = sha256(tag.encode("ascii"))
    return sha256(th + th + msg)


def le16(x: int) -> bytes:
    return struct.pack("<H", x)


def le32(x: int) -> bytes:
    return struct.pack("<I", x)


def le64(x: int) -> bytes:
    return struct.pack("<q", x)  # int64 little-endian (matches ser_writedata64 of int64_t)


def u8(x: int) -> bytes:
    return struct.pack("<B", x)


def compact_size(n: int) -> bytes:
    # Mirrors WriteCompactSize (src/serialize.h). n < 0xfd is a single byte.
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def byte_string(b: bytes) -> bytes:
    # CompactSize length prefix + raw bytes (byte-string / Core prevector & CScript).
    return compact_size(len(b)) + b


def hexd(wire: bytes) -> str:
    # Display order, the way uint256::ToString() prints (reverse of wire bytes).
    return wire[::-1].hex()


# ---------------------------------------------------------------------------
# Regtest profile ids (mirror src/consensus/qsave/profile.cpp BuildRegtestProfile).
#   canonical_encoding_id = SHA256("QSAVE/v1/canonical-encoding")
#   <id> = SHA256("QSAVE/regtest/<tag>")  (RegtestId)
# All returned in NATURAL (wire) order — same as C++ uint256 m_data.
# ---------------------------------------------------------------------------

def canonical_encoding_id() -> bytes:
    return sha256(b"QSAVE/v1/canonical-encoding")


def regtest_id(tag: str) -> bytes:
    return sha256(("QSAVE/regtest/" + tag).encode("ascii"))


NETWORK_ID = regtest_id("network")
PROFILE_SUFFIX = "-fake-v1"
ACTIVATION_ID = regtest_id("activation" + PROFILE_SUFFIX)
CARRIER_FORMAT_ID = regtest_id("carrier-format" + PROFILE_SUFFIX)
COST_TABLE_ID = regtest_id("cost-table" + PROFILE_SUFFIX)
CANONICAL_ENCODING_ID = canonical_encoding_id()
# verifier_id of the worked example:
#   TaggedHash("QSAVE/v1/regtest-fake-verifier-id") finalized with GetSHA256()
#   over an EMPTY message == SHA256(SHA256(tag) || SHA256(tag)).
VERIFIER_ID = tagged("QSAVE/v1/regtest-fake-verifier-id", b"")
PROOF_SHAPE_ID = regtest_id("proof-shape" + PROFILE_SUFFIX)

# The worked example's expected_proof_length: 64 base + 1 per claim.
FAKE_PROOF_BASE_BYTES = 64
FAKE_PROOF_PER_CLAIM_BYTES = 1

PROOF_SYSTEM_ID = 1
BUNDLE_VERSION = 1
AGG_PER_TRANSACTION = 0  # AggregationMode::PER_TRANSACTION
AUTH_HD_WALLET_ROOT = 0  # AuthMode::HD_WALLET_ROOT
PST_P2WPKH = 3           # PrevoutScriptType::P2WPKH
CHUNK_BINDING_DATA = 1
CHUNK_PROOF_PAYLOAD = 2

QSAVE_SPEND_MAGIC_BYTES = 16


# ---------------------------------------------------------------------------
# Domain constants
# ---------------------------------------------------------------------------

def consensus_domain() -> bytes:
    msg = NETWORK_ID + ACTIVATION_ID + CANONICAL_ENCODING_ID + CARRIER_FORMAT_ID + COST_TABLE_ID
    return tagged("QSAVE/v1/consensus-domain", msg)


def compute_spend_magic() -> bytes:
    full = tagged("QSAVE/v1/spend-magic", NETWORK_ID + ACTIVATION_ID + CARRIER_FORMAT_ID)
    return full[:QSAVE_SPEND_MAGIC_BYTES]


# ---------------------------------------------------------------------------
# Claim canonical encoding (mirror SERIALIZE_METHODS(QSAVEClaim)):
#   input_index(LE32) || prevout.hash(32) || prevout.n(LE32) ||
#   prevout_script_type(u8) || auth_mode(u8) || commitment_id(32) ||
#   policy_id(32) || proof_descriptor_index(LE32) ||
#   aggregate_claim_index(LE32) || claim_metadata_hash(32) ||
#   script_matching(presence-gated ScriptMatchingAssertion)
# ---------------------------------------------------------------------------

def encode_script_matching(sm) -> bytes:
    if not sm or not sm.get("present", False):
        return b"\x00"
    return (
        b"\x01"
        + sm["script_hash"]
        + sm["merkle_root"]
        + byte_string(sm["internal_key"])
        + byte_string(sm["output_key"])
        + byte_string(sm["taproot_leaf_script"])
        + u8(sm["taproot_leaf_version"])
    )


def encode_claim(c: dict) -> bytes:
    return (
        le32(c["input_index"])
        + c["prevout_txid"]            # 32 wire bytes
        + le32(c["prevout_vout"])
        + u8(c["prevout_script_type"])
        + u8(c["auth_mode"])
        + c["commitment_id"]
        + c["policy_id"]
        + le32(c["proof_descriptor_index"])
        + le32(c["aggregate_claim_index"])
        + c["claim_metadata_hash"]
        + encode_script_matching(c.get("script_matching"))
    )


# ---------------------------------------------------------------------------
# Header hashes
# ---------------------------------------------------------------------------

def encode_binding_header(bh: dict) -> bytes:
    return bh["claims_root"] + bh["proof_descriptor_root"] + bh["metadata_hash"] + le32(bh["binding_flags"])


def encode_transport_header(th: dict) -> bytes:
    return (
        th["binding_header_hash"]
        + le16(th["proof_payload_count"])
        + th["expected_proof_payload_lengths_hash"]
        + le16(th["carrier_chunk_count"])
        + th["carrier_chunk_layout_hash"]
    )


def binding_header_hash(bh: dict) -> bytes:
    return tagged("QSAVE/v1/binding-header", encode_binding_header(bh))


def transport_header_hash(th: dict) -> bytes:
    return tagged("QSAVE/v1/transport-header", encode_transport_header(th))


def binding_claims_root(claims: list) -> bytes:
    # canonical_encode(vector<QSAVEClaim>) = CompactSize(len) || encode_claim_i...
    msg = compact_size(len(claims)) + b"".join(encode_claim(c) for c in claims)
    return tagged("QSAVE/v1/binding-claims-root", msg)


def proof_descriptor_root(descs: list) -> bytes:
    msg = compact_size(len(descs)) + b"".join(encode_descriptor(d) for d in descs)
    return tagged("QSAVE/v1/proof-descriptor-root", msg)


def bundle_metadata_hash(metadata: bytes) -> bytes:
    # canonical_encode(empty bytes) = CompactSize(0) = 0x00
    return tagged("QSAVE/v1/bundle-metadata", byte_string(metadata))


def claims_root(claims_subrange: list) -> bytes:
    msg = compact_size(len(claims_subrange)) + b"".join(encode_claim(c) for c in claims_subrange)
    return tagged("QSAVE/v1/claims-root", msg)


def qsave_messages_root(messages: list) -> bytes:
    # canonical_encode(vector<uint256>) = CompactSize(len) || msg_i(32 each)
    msg = compact_size(len(messages)) + b"".join(messages)
    return tagged("QSAVE/v1/qsave-messages-root", msg)


def direct_authorization_public_inputs_root(claims_subrange: list) -> bytes:
    msg = compact_size(len(claims_subrange)) + b"".join(encode_claim(c) for c in claims_subrange)
    return tagged("QSAVE/v1/direct-authorization-public-inputs-root", msg)


def authorization_proofs_root() -> bytes:
    return tagged("QSAVE/v1/authorization-proofs-root", compact_size(0))


def proof_public_inputs_hash(
    claims_root_value: bytes,
    qsave_messages_root_value: bytes,
    authorization_proofs_root_value: bytes,
    direct_authorization_public_inputs_root_value: bytes,
) -> bytes:
    msg = (
        NETWORK_ID
        + ACTIVATION_ID
        + le16(PROOF_SYSTEM_ID)
        + VERIFIER_ID
        + PROOF_SHAPE_ID
        + u8(AGG_PER_TRANSACTION)
        + le32(0)        # first_claim_index
        + le32(1)        # claim_count
        + claims_root_value
        + qsave_messages_root_value
        + authorization_proofs_root_value
        + direct_authorization_public_inputs_root_value
    )
    return tagged("QSAVE/v1/proof-public-inputs", msg)


# ---------------------------------------------------------------------------
# Proof descriptor encoding (mirror SERIALIZE_METHODS(QSAVEProofDescriptor)):
#   proof_payload_index(LE32) || aggregation_mode(u8) || first_claim_index(LE32) ||
#   claim_count(LE32) || claims_root(32) || qsave_messages_root(32) ||
#   proof_public_inputs_hash(32) || verifier_id(32) || proof_shape_id(32)
# ---------------------------------------------------------------------------

def encode_descriptor(d: dict) -> bytes:
    return (
        le32(d["proof_payload_index"])
        + u8(d["aggregation_mode"])
        + le32(d["first_claim_index"])
        + le32(d["claim_count"])
        + d["claims_root"]
        + d["qsave_messages_root"]
        + d["proof_public_inputs_hash"]
        + d["verifier_id"]
        + d["proof_shape_id"]
    )


# ---------------------------------------------------------------------------
# Carrier header encoding (mirror SERIALIZE_METHODS(qsave_carrier_header)):
#   magic(byte string: CompactSize(16)||16 bytes) || version(LE16) ||
#   proof_system_id(LE16) || activation_id(32) || binding_header_hash(32) ||
#   transport_header_hash(32)
# ---------------------------------------------------------------------------

def encode_carrier_header(ch: dict) -> bytes:
    return (
        byte_string(ch["magic"])
        + le16(ch["version"])
        + le16(ch["proof_system_id"])
        + ch["activation_id"]
        + ch["binding_header_hash"]
        + ch["transport_header_hash"]
    )


# ---------------------------------------------------------------------------
# Normalized transaction view hash and shared tx hashes
# (mirror ComputeQSAVESharedTxHashes in message.cpp).
# ---------------------------------------------------------------------------

def qsave_tx_view_hash(view: dict) -> bytes:
    out = b""
    out += le32(view["version"])            # tx.version is int32
    out += le32(view["lock_time"])          # nLockTime is uint32
    out += compact_size(len(view["vin"]))
    for vin in view["vin"]:
        out += vin["prevout_txid"] + le32(vin["prevout_vout"])  # COutPoint
        out += le32(vin["sequence"])
    non_carrier_vout = [v for v in view["vout"] if not v["is_qsave_carrier"]]
    out += compact_size(len(non_carrier_vout))
    for vout in view["vout"]:
        if vout["is_qsave_carrier"]:
            continue
        out += le64(vout["value"])
        out += byte_string(vout["script_pub_key"])
    return tagged("QSAVE/v1/tx-view", out)


def hash_prevouts(vin: list) -> bytes:
    out = b"".join(v["prevout_txid"] + le32(v["prevout_vout"]) for v in vin)
    return tagged("QSAVE/v1/prevouts", out)


def hash_amounts(spent: list) -> bytes:
    out = b"".join(le64(s["amount"]) for s in spent)
    return tagged("QSAVE/v1/amounts", out)


def hash_scriptpubkeys(spent: list) -> bytes:
    out = b"".join(byte_string(s["script_pub_key"]) for s in spent)
    return tagged("QSAVE/v1/scriptpubkeys", out)


def hash_sequences(vin: list) -> bytes:
    out = b"".join(le32(v["sequence"]) for v in vin)
    return tagged("QSAVE/v1/sequences", out)


def hash_non_qsave_outputs(vout: list) -> bytes:
    out = b""
    for v in vout:
        if v["is_qsave_carrier"]:
            continue
        out += le64(v["value"]) + byte_string(v["script_pub_key"])
    return tagged("QSAVE/v1/non-qsave-outputs", out)


def hash_qsave_carrier_headers(carrier_headers: list) -> bytes:
    out = b"".join(encode_carrier_header(ch) for ch in carrier_headers)
    return tagged("QSAVE/v1/carrier-headers", out)


# ---------------------------------------------------------------------------
# Per-input qsave_message (mirror ComputeQSAVEMessageImpl in message.cpp).
# ---------------------------------------------------------------------------

def qsave_message(shared: dict, c: dict, spent: dict, input_sequence: int) -> bytes:
    msg = b""
    msg += consensus_domain()
    msg += NETWORK_ID
    msg += ACTIVATION_ID
    msg += le16(BUNDLE_VERSION)
    msg += le16(PROOF_SYSTEM_ID)
    msg += u8(AGG_PER_TRANSACTION)

    msg += shared["qsave_tx_view_hash"]
    msg += shared["hash_prevouts"]
    msg += shared["hash_amounts"]
    msg += shared["hash_scriptpubkeys"]
    msg += shared["hash_sequences"]
    msg += shared["hash_non_qsave_outputs"]

    msg += le32(c["input_index"])
    msg += c["prevout_txid"]
    msg += le32(c["prevout_vout"])
    msg += le64(spent["amount"])
    msg += byte_string(spent["script_pub_key"])
    msg += le32(input_sequence)
    msg += u8(c["prevout_script_type"])
    msg += u8(c["auth_mode"])
    msg += c["commitment_id"]
    msg += c["policy_id"]
    msg += le32(c["proof_descriptor_index"])
    msg += le32(c["aggregate_claim_index"])
    msg += c["claim_metadata_hash"]

    return tagged("QSAVE/v1/spend", msg)


# ---------------------------------------------------------------------------
# proof_public_inputs_hash and its sub-roots. This generator mirrors the implemented v1
# DIRECT-STARK family: DirectAuthorizationPublicInputsRoot is the tagged hash of
# the descriptor's canonical QSAVEClaim subrange, including the script_matching
# presence byte, and DirectStarkAuthorizationProofsRoot is the tagged empty
# authorization-proof vector.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# TraceHashV2 (QSAVE-Poseidon-C12, STK1 v0x07) KAT self-check — a SECOND
# independent reimplementation (hashlib-only, like the rest of this file) of the
# domain/length-tagged single-permutation compression, with the expected vectors
# pinned inline. tools/gen_poseidon_constants.py --emit-trace-hash-v2-kats and
# src/test/qsave_poseidon_tests.cpp pin the SAME values; any drift between the
# three implementations raises AssertionError here.
# ---------------------------------------------------------------------------

GL_P = 0xFFFFFFFF00000001  # Goldilocks prime 2^64 - 2^32 + 1
GL_SEED = b"Bitcoin_OP_ZKSTARKVERIFY_Poseidon_Goldilocks_w12_alpha7"
GL_WIDTH, GL_CAP = 12, 4
GL_FULL, GL_PARTIAL = 8, 22


def _gl_fe(tag: bytes, i: int) -> int:
    return int.from_bytes(
        hashlib.sha256(GL_SEED + tag + i.to_bytes(4, "little")).digest()[:8], "little") % GL_P


def _gl_pow7(a: int) -> int:
    a2 = a * a % GL_P
    a4 = a2 * a2 % GL_P
    return a * a2 % GL_P * a4 % GL_P


def _gl_permute(state: list, rc: list, mds: list) -> list:
    def mix(st):
        return [sum(mds[i * GL_WIDTH + j] * st[j] for j in range(GL_WIDTH)) % GL_P
                for i in range(GL_WIDTH)]

    rnd = 0
    for _ in range(GL_FULL // 2):
        state = [(state[i] + rc[rnd * GL_WIDTH + i]) % GL_P for i in range(GL_WIDTH)]
        state = mix([_gl_pow7(s) for s in state]); rnd += 1
    for _ in range(GL_PARTIAL):
        state = [(state[i] + rc[rnd * GL_WIDTH + i]) % GL_P for i in range(GL_WIDTH)]
        state[0] = _gl_pow7(state[0])
        state = mix(state); rnd += 1
    for _ in range(GL_FULL // 2):
        state = [(state[i] + rc[rnd * GL_WIDTH + i]) % GL_P for i in range(GL_WIDTH)]
        state = mix([_gl_pow7(s) for s in state]); rnd += 1
    return state


# (name, input_cols, block_tag, input_len, expected 4-word digest) — pinned by
# tools/gen_poseidon_constants.py --emit-trace-hash-v2-kats (I1.1).
GL_TRACE_HASH_V2_KATS = [
    ("zero_cx", [], 1, 4,
     (0x9717c42cd063dae7, 0xd7dbdd6e868f8028, 0xd80f4dc3c2bf6767, 0x25a77dec96dd0a3f)),
    ("single_cx", [1], 1, 4,
     (0xceac11fc13e3c85b, 0xc2d2f19997b7e458, 0x21addb16692c06c1, 0xc7cd034d0c36ff52)),
    ("cx", [1, 2, 3, 4], 1, 4,
     (0xd8fab1c82c1015aa, 0x70b111b6f59aab23, 0xb133b81b32357ecf, 0x604ee5e986c8cb51)),
    ("key8", [1, 2, 3, 4, 5, 6, 7, 8], 2, 8,
     (0xae9ceba723508254, 0x21f86e4712087430, 0x835d6e87419808e7, 0x30e6c8532651b80d)),
    ("out_commit9", [1, 2, 3, 4, 5, 6, 7, 8, 9], 3, 9,
     (0xe8cb4b836d68259f, 0x913dd3f61c5eee0d, 0xaceedd4f7151e595, 0x65a9904a7234877f)),
    ("amount5", [1, 2, 3, 4, 5], 4, 5,
     (0x570219c1700622b7, 0xda12fa75c6e977d0, 0xecd50b2be5093434, 0xff523d7ae951866f)),
    ("binding12", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], 5, 12,
     (0xe4c5e8dcde139b35, 0xfff67f871c39fbc0, 0xa72b499bdecbf389, 0x3860d2ad7b261120)),
    # tag-collision negative pair vs "cx": same pre-tag state, different tag/len
    ("binding4", [1, 2, 3, 4], 5, 4,
     (0x26b1d2aa9eafd51d, 0x303bba99c737256b, 0xd85be688407f8b9c, 0xe21f769531043e81)),
    ("key8_padded", [1, 2, 3, 4], 2, 8,
     (0x27847b47fe30d56e, 0xeac81cfd6bf8b5f6, 0x593facc1ec2e94b0, 0xe85e3581694d75ec)),
]


def trace_hash_v2_selfcheck() -> None:
    rc = [_gl_fe(b"rc", i) for i in range((GL_FULL + GL_PARTIAL) * GL_WIDTH)]
    xs = [_gl_fe(b"mds", i) for i in range(GL_WIDTH)]
    ys = [_gl_fe(b"mds", GL_WIDTH + j) for j in range(GL_WIDTH)]
    mds = [pow((xs[i] - ys[j]) % GL_P, GL_P - 2, GL_P)
           for i in range(GL_WIDTH) for j in range(GL_WIDTH)]

    def thv2(cols, tag, ln):
        st = list(cols) + [0] * (GL_WIDTH - len(cols))
        st[GL_WIDTH - 1] = (st[GL_WIDTH - 1] + (256 * tag + ln)) % GL_P
        return tuple(_gl_permute(st, rc, mds)[:GL_CAP])

    for name, cols, tag, ln, want in GL_TRACE_HASH_V2_KATS:
        got = thv2(cols, tag, ln)
        assert got == want, f"TraceHashV2 KAT {name}: got {got} want {want}"
    # cross-tag distinctness of the collision trio (cx / binding4 / key8_padded)
    trio = [thv2([1, 2, 3, 4], 1, 4), thv2([1, 2, 3, 4], 5, 4), thv2([1, 2, 3, 4], 2, 8)]
    assert len(set(trio)) == 3, "cross-tag collision"
    # equivariance-dead: c = 7^((p-1)/6) is a primitive 6th root of unity
    c = pow(7, (GL_P - 1) // 6, GL_P)
    assert c == 0xFFFFFFFE00000002
    assert pow(c, 6, GL_P) == 1 and pow(c, 2, GL_P) != 1 and pow(c, 3, GL_P) != 1
    x = [1, 2, 3, 4]
    lhs = thv2([c * e % GL_P for e in x], 1, 4)
    rhs = tuple(c * o % GL_P for o in thv2(x, 1, 4))
    assert lhs == (0x17b5d9f26d94cf04, 0xc8ef647f2be22cdd, 0x8458a254c322124f, 0x128fc8c8882e2560)
    assert rhs == (0xd3efea56050ac773, 0x0a6554dd664bbcda, 0xcdca8130e36936eb, 0x793734aee717b13b)
    assert lhs != rhs, "TraceHashV2 equivariance NOT dead"
    print("TraceHashV2 KAT self-check: OK", file=sys.stderr)


def main():
    trace_hash_v2_selfcheck()
    spend_magic = compute_spend_magic()

    # --- Worked example inputs (P2WPKH, HD_WALLET_ROOT, single input) ---------
    # A deterministic, human-checkable prevout txid and a real P2WPKH spk:
    #   OP_0 <20-byte-hash160> = 0x0014 || 20 bytes.
    prevout_txid = bytes.fromhex(
        "abababababababababababababababababababababababababababababababab"
    )  # wire order (as stored); display is the reverse
    prevout_vout = 0
    prevout_amount = 100000  # satoshis
    h160 = bytes.fromhex("89abcdefabbaabbaabbaabbaabbaabbaabbaabba")  # 20 bytes
    p2wpkh_spk = bytes([0x00, 0x14]) + h160  # OP_0 PUSH20 <h160>

    # Per-claim ids: these are wallet-chosen values in real bundles. For the
    # worked example we pin deterministic example values so the vector is stable.
    commitment_id = sha256(b"QSAVE/example/commitment-id")
    policy_id = b"\x00" * 32  # HD_WALLET_ROOT => policy_id is 32 zero bytes
    claim_metadata_empty = tagged("QSAVE/v1/claim-metadata-empty", b"")  # empty metadata

    claim = {
        "input_index": 0,
        "prevout_txid": prevout_txid,
        "prevout_vout": prevout_vout,
        "prevout_script_type": PST_P2WPKH,
        "auth_mode": AUTH_HD_WALLET_ROOT,
        "commitment_id": commitment_id,
        "policy_id": policy_id,
        "proof_descriptor_index": 0,
        "aggregate_claim_index": 0,
        "claim_metadata_hash": claim_metadata_empty,
    }
    claims = [claim]

    # --- Spent output snapshot (Phase A) -------------------------------------
    spent = {"amount": prevout_amount, "script_pub_key": p2wpkh_spk}
    spent_outputs = [spent]

    # --- Transaction shape ---------------------------------------------------
    # vout[0]: ordinary payment (P2WPKH to a different key); vout[1]: QSAVE
    # spend carrier OP_RETURN <magic> <chunk-bytes>. The carrier scriptPubKey
    # content does not affect the view (the view substitutes the carrier header)
    # but its presence makes vout[1] a carrier in the normalized view.
    payment_spk = bytes([0x00, 0x14]) + bytes.fromhex("00112233445566778899aabbccddeeff00112233")
    payment_value = 90000
    input_sequence = 0xFFFFFFFF  # SEQUENCE_FINAL

    # --- Binding / transport headers (single PER_TRANSACTION descriptor) ------
    # The v1 qsave_message excludes QSAVE carrier outputs and does not absorb
    # hash_qsave_carrier_headers. That makes the producer flow acyclic: compute
    # the message over the proof-excluded transaction view, derive qsave_messages_
    # root and PPIH, then assemble the final descriptor, binding header, transport
    # header, and carrier outputs.
    bclaims_root = binding_claims_root(claims)
    desc_claims_root = claims_root(claims)
    direct_auth_root = direct_authorization_public_inputs_root(claims)
    auth_proofs_root = authorization_proofs_root()

    # Message view: one input, one ordinary payment, no carrier outputs yet.
    # Adding the final carriers later leaves qsave_tx_view_hash and
    # hash_non_qsave_outputs unchanged because carriers are excluded by v1.
    message_view = {
        "version": 2,
        "lock_time": 0,
        "vin": [
            {"prevout_txid": prevout_txid, "prevout_vout": prevout_vout, "sequence": input_sequence}
        ],
        "vout": [
            {"value": payment_value, "script_pub_key": payment_spk, "is_qsave_carrier": False},
        ],
    }
    message_shared = {
        "qsave_tx_view_hash": qsave_tx_view_hash(message_view),
        "hash_prevouts": hash_prevouts(message_view["vin"]),
        "hash_amounts": hash_amounts(spent_outputs),
        "hash_scriptpubkeys": hash_scriptpubkeys(spent_outputs),
        "hash_sequences": hash_sequences(message_view["vin"]),
        "hash_non_qsave_outputs": hash_non_qsave_outputs(message_view["vout"]),
        "hash_qsave_carrier_headers": hash_qsave_carrier_headers([]),
    }
    msg0 = qsave_message(message_shared, claim, spent, input_sequence)
    qmr = qsave_messages_root([msg0])
    proof_public_inputs_hash_value = proof_public_inputs_hash(
        desc_claims_root, qmr, auth_proofs_root, direct_auth_root
    )

    # Build a transport header. expected_proof_payload_lengths_hash and
    # carrier_chunk_layout_hash depend on expected_proof_length(descriptor) and the
    # concrete chunk layout, which are profile/transport details not needed to
    # demonstrate qsave_message. We compute them with the single-descriptor,
    # single-proof, two-chunk layout used by the example so the transport header is
    # internally consistent and reproducible.

    # expected_proof_length: for the worked example we use a fixed value EXPECTED_LEN.
    # claim_count == 1 for this single-input descriptor.
    EXPECTED_LEN = FAKE_PROOF_BASE_BYTES + FAKE_PROOF_PER_CLAIM_BYTES * 1  # = 65 bytes
    proof_payload_count = 1
    eppl_msg = compact_size(proof_payload_count) + le64(EXPECTED_LEN)
    expected_proof_payload_lengths_hash = tagged(
        "QSAVE/v1/expected-proof-payload-lengths", eppl_msg
    )

    # Carrier chunk layout: 2 chunks. chunk 0 = BINDING_DATA in carrier output
    # index 1 (vout[1]); chunk 1 = PROOF_PAYLOAD in carrier output index 1 too if
    # multiplexed, but for clarity we use ONE carrier output (index 1) carrying the
    # binding chunk and a SECOND carrier output (index 2) carrying the proof chunk.
    # To keep the tx minimal we instead place both chunks in a single carrier output
    # is not possible (one chunk per OP_RETURN). So the example uses TWO carrier
    # outputs: vout[1] (binding) and vout[2] (proof). We rebuild vout accordingly.
    carrier_layout = [
        # (carrier_output_index, chunk_index, chunk_count, chunk_role, chunk_payload_length)
        (1, 0, 2, CHUNK_BINDING_DATA, 0),     # binding payload length filled below
        (2, 1, 2, CHUNK_PROOF_PAYLOAD, EXPECTED_LEN),
    ]
    carrier_chunk_count = len(carrier_layout)

    descriptor = {
        "proof_payload_index": 0,
        "aggregation_mode": AGG_PER_TRANSACTION,
        "first_claim_index": 0,
        "claim_count": 1,
        "claims_root": desc_claims_root,
        "qsave_messages_root": qmr,
        "proof_public_inputs_hash": proof_public_inputs_hash_value,
        "verifier_id": VERIFIER_ID,
        "proof_shape_id": PROOF_SHAPE_ID,
    }

    metadata = b""
    pd_root = proof_descriptor_root([descriptor])
    md_hash = bundle_metadata_hash(metadata)
    binding_header = {
        "claims_root": bclaims_root,
        "proof_descriptor_root": pd_root,
        "metadata_hash": md_hash,
        "binding_flags": 0,
    }
    bh_hash = binding_header_hash(binding_header)

    # binding_data = version || proof_system_id || activation_id || aggregation_mode
    #   || binding_header || claims || proof_descriptors || metadata
    binding_data = (
        le16(BUNDLE_VERSION)
        + le16(PROOF_SYSTEM_ID)
        + ACTIVATION_ID
        + u8(AGG_PER_TRANSACTION)
        + encode_binding_header(binding_header)
        + (compact_size(len(claims)) + b"".join(encode_claim(c) for c in claims))
        + (compact_size(1) + encode_descriptor(descriptor))
        + byte_string(metadata)
    )
    binding_payload_len = len(binding_data)
    carrier_layout[0] = (1, 0, 2, CHUNK_BINDING_DATA, binding_payload_len)

    # carrier_chunk_layout_hash
    layout_msg = compact_size(carrier_chunk_count)
    for (coi, ci, cc, role, plen) in carrier_layout:
        layout_msg += le32(coi) + le16(ci) + le16(cc) + u8(role) + le32(plen)
    carrier_chunk_layout_hash = tagged("QSAVE/v1/carrier-chunk-layout", layout_msg)

    transport_header = {
        "binding_header_hash": bh_hash,
        "proof_payload_count": proof_payload_count,
        "expected_proof_payload_lengths_hash": expected_proof_payload_lengths_hash,
        "carrier_chunk_count": carrier_chunk_count,
        "carrier_chunk_layout_hash": carrier_chunk_layout_hash,
    }
    th_hash = transport_header_hash(transport_header)

    logical_bundle_id = tagged(
        "QSAVE/v1/logical-bundle",
        le16(BUNDLE_VERSION) + le16(PROOF_SYSTEM_ID) + ACTIVATION_ID + bh_hash + th_hash,
    )

    # --- Carrier header (substituted into the view for carrier outputs) -------
    carrier_header = {
        "magic": spend_magic,
        "version": 1,
        "proof_system_id": PROOF_SYSTEM_ID,
        "activation_id": ACTIVATION_ID,
        "binding_header_hash": bh_hash,
        "transport_header_hash": th_hash,
    }
    carrier_header_encoded = encode_carrier_header(carrier_header)

    # --- Build the normalized transaction view --------------------------------
    # vout[0] payment (non-carrier), vout[1] + vout[2] carriers.
    view = {
        "version": 2,
        "lock_time": 0,
        "vin": [
            {"prevout_txid": prevout_txid, "prevout_vout": prevout_vout, "sequence": input_sequence}
        ],
        "vout": [
            {"value": payment_value, "script_pub_key": payment_spk, "is_qsave_carrier": False},
            {"value": 0, "script_pub_key": carrier_header_encoded, "is_qsave_carrier": True},
            {"value": 0, "script_pub_key": carrier_header_encoded, "is_qsave_carrier": True},
        ],
    }
    carrier_headers = [carrier_header, carrier_header]  # one per carrier output, vout order

    shared = {
        "qsave_tx_view_hash": qsave_tx_view_hash(view),
        "hash_prevouts": hash_prevouts(view["vin"]),
        "hash_amounts": hash_amounts(spent_outputs),
        "hash_scriptpubkeys": hash_scriptpubkeys(spent_outputs),
        "hash_sequences": hash_sequences(view["vin"]),
        "hash_non_qsave_outputs": hash_non_qsave_outputs(view["vout"]),
        "hash_qsave_carrier_headers": hash_qsave_carrier_headers(carrier_headers),
    }
    assert qsave_message(shared, claim, spent, input_sequence) == msg0

    # --- Emit JSON fixture -----------------------------------------------------
    def w(b):  # wire-order hex
        return b.hex()

    fixture = {
        "_comment": (
            "QSAVE byte-level worked example: P2WPKH spend under "
            "HD_WALLET_ROOT, single input, PER_TRANSACTION aggregation, regtest "
            "profile. All *_wire hex strings are NATURAL (on-wire) byte order, "
            "matching Bitcoin Core uint256 m_data after CSHA256::Finalize. "
            "Direct-authorization and proof-public-input roots are computed from "
            "the implemented v1 direct-STARK layout. These vectors are "
            "regenerated from the maintained independent generator and loaded by "
            "src/test/qsave_message_tests.cpp."
        ),
        "profile": {
            "chain": "regtest",
            "proof_system_id": PROOF_SYSTEM_ID,
            "bundle_version": BUNDLE_VERSION,
            "aggregation_mode": "PER_TRANSACTION",
            "network_id_wire": w(NETWORK_ID),
            "activation_id_wire": w(ACTIVATION_ID),
            "canonical_encoding_id_wire": w(CANONICAL_ENCODING_ID),
            "carrier_format_id_wire": w(CARRIER_FORMAT_ID),
            "cost_table_id_wire": w(COST_TABLE_ID),
            "verifier_id_wire": w(VERIFIER_ID),
            "verifier_id_note": (
                "Test verifier id: TaggedHash("
                "'QSAVE/v1/regtest-fake-verifier-id') over an EMPTY message."
            ),
            "proof_shape_id_wire": w(PROOF_SHAPE_ID),
            "consensus_domain_wire": w(consensus_domain()),
            "spend_magic_hex": w(spend_magic),
        },
        "inputs": {
            "claim": {
                "input_index": claim["input_index"],
                "prevout_txid_wire": w(prevout_txid),
                "prevout_txid_display": hexd(prevout_txid),
                "prevout_vout": prevout_vout,
                "prevout_script_type": "P2WPKH(3)",
                "auth_mode": "HD_WALLET_ROOT(0)",
                "commitment_id_wire": w(commitment_id),
                "policy_id_wire": w(policy_id),
                "proof_descriptor_index": 0,
                "aggregate_claim_index": 0,
                "claim_metadata_hash_wire": w(claim_metadata_empty),
            },
            "spent_output": {
                "amount_satoshis": prevout_amount,
                "script_pub_key_hex": w(p2wpkh_spk),
                "script_pub_key_note": "OP_0 PUSH20 <hash160>",
            },
            "transaction": {
                "version": view["version"],
                "lock_time": view["lock_time"],
                "input_sequence": input_sequence,
                "vout": [
                    {"index": 0, "value": payment_value, "script_pub_key_hex": w(payment_spk),
                     "is_qsave_carrier": False, "note": "ordinary P2WPKH payment"},
                    {"index": 1, "value": 0, "is_qsave_carrier": True,
                     "note": "QSAVE spend carrier (BINDING_DATA chunk)"},
                    {"index": 2, "value": 0, "is_qsave_carrier": True,
                     "note": "QSAVE spend carrier (PROOF_PAYLOAD chunk)"},
                ],
            },
        },
        "intermediate_hashes": {
            "binding_claims_root_wire": w(bclaims_root),
            "descriptor_claims_root_wire": w(desc_claims_root),
            "authorization_proofs_root_wire": w(auth_proofs_root),
            "direct_authorization_public_inputs_root_wire": w(direct_auth_root),
            "proof_descriptor_root_wire": w(pd_root),
            "metadata_hash_wire": w(md_hash),
            "binding_header_hash_wire": w(bh_hash),
            "expected_proof_payload_lengths_hash_wire": w(expected_proof_payload_lengths_hash),
            "carrier_chunk_layout_hash_wire": w(carrier_chunk_layout_hash),
            "transport_header_hash_wire": w(th_hash),
            "logical_bundle_id_wire": w(logical_bundle_id),
            "binding_data_length_bytes": binding_payload_len,
            "expected_proof_length_bytes": EXPECTED_LEN,
        },
        "carrier_header": {
            "magic_hex": w(spend_magic),
            "version": 1,
            "proof_system_id": PROOF_SYSTEM_ID,
            "activation_id_wire": w(ACTIVATION_ID),
            "binding_header_hash_wire": w(bh_hash),
            "transport_header_hash_wire": w(th_hash),
            "encoded_hex": w(carrier_header_encoded),
        },
        "shared_tx_hashes": {
            "qsave_tx_view_hash_wire": w(shared["qsave_tx_view_hash"]),
            "hash_prevouts_wire": w(shared["hash_prevouts"]),
            "hash_amounts_wire": w(shared["hash_amounts"]),
            "hash_scriptpubkeys_wire": w(shared["hash_scriptpubkeys"]),
            "hash_sequences_wire": w(shared["hash_sequences"]),
            "hash_non_qsave_outputs_wire": w(shared["hash_non_qsave_outputs"]),
            "hash_qsave_carrier_headers_wire": w(shared["hash_qsave_carrier_headers"]),
        },
        "expected": {
            "qsave_message_wire": w(msg0),
            "qsave_message_display": hexd(msg0),
            "qsave_messages_root_wire": w(qmr),
            "proof_public_inputs_hash_wire": w(proof_public_inputs_hash_value),
            "proof_public_inputs_hash_status": (
                "IMPLEMENTED: uses DirectStarkAuthorizationProofsRoot(empty vector) "
                "and DirectAuthorizationPublicInputsRoot(canonical QSAVEClaim subrange)."
            ),
        },
    }

    out_path = sys.argv[1] if len(sys.argv) > 1 else "-"
    text = json.dumps(fixture, indent=2)
    if out_path == "-":
        print(text)
    else:
        with open(out_path, "w") as f:
            f.write(text + "\n")
        print(f"wrote {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
