// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: OP_RETURN spend-carrier extraction and canonical bundle parsing
// (the QSAVE protocol specification, "Proof Transport", "Spend Carrier Output", "Spend Chunk", and the
// ValidateQSAVE pseudocode parse steps). A QSAVE spend carrier is a zero-value
// output whose scriptPubKey is OP_RETURN <QSAVE_SPEND_MAGIC> <bundle_chunk>.

#ifndef BITCOIN_CONSENSUS_QSAVE_CARRIER_H
#define BITCOIN_CONSENSUS_QSAVE_CARRIER_H

#include <consensus/qsave/bundle.h>
#include <script/script.h> // QSAVE: CScript for the carrier-encoder output
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <vector>

class CTransaction;
class CTxOut; // QSAVE: fwd for the carrier-encoder CTxOut helper

namespace QSAVE {

struct QSAVEConsensusLimits; // QSAVE: fwd (profile.h) for the encoder chunk-size bound
class QSAVEProductionProfile; // fwd; profile.h

//! Length in bytes of QSAVE_SPEND_MAGIC (the QSAVE protocol specification Consensus Constants).
inline constexpr size_t QSAVE_SPEND_MAGIC_BYTES = 16;

// =====================================================================
// Extracted carrier
// =====================================================================
// One QSAVE spend-carrier output located in tx.vout: the parsed chunk plus its
// originating vout index (needed to recompute carrier_chunk_layout_hash, which
// commits to carrier_output_index).

struct QSAVECarrier {
    uint32_t carrier_output_index{0}; //!< index into tx.vout
    qsave_spend_chunk chunk;
};

//! Scan tx.vout for OP_RETURN outputs prefixed with `spend_magic` and parse each
//! as a qsave_spend_chunk (the QSAVE protocol specification ExtractQSAVECarriers). Returns the carriers in
//! ascending vout order. A magic-prefixed output that fails chunk framing is
//! reported via `state`/return value by the caller's ValidateCarrierLayout; this
//! function performs only the structural extraction.
std::vector<QSAVECarrier> ExtractQSAVECarriers(const CTransaction& tx,
                                               const std::vector<unsigned char>& spend_magic);

//! The reserved spend-carrier namespace (conditional-spending draft, "Normal-
//! spend rule": "A malformed carrier in the reserved QSAVE namespace MUST make
//! the transaction invalid"). An output is in the namespace when its
//! scriptPubKey is OP_RETURN, then one push opcode (a direct push or
//! OP_PUSHDATA1/2/4), and the bytes after that opcode's length field begin
//! with the serialized magic field: 0x10 followed by the sixteen magic bytes.
//! The test reads raw bytes, so a truncated or non-minimal push that starts
//! with the magic is inside the namespace (and is then malformed).
bool IsInQSAVESpendNamespace(const CScript& script_pub_key,
                             const std::vector<unsigned char>& spend_magic);

//! Consensus carrier scan. Every output in the reserved namespace must be a
//! canonical carrier (the recognition ExtractQSAVECarriers uses); one that is
//! not fails with malformed-qsave-carrier. On success `carriers_out` holds the
//! carriers in ascending output order.
bool ScanQSAVECarriers(const CTransaction& tx,
                       const std::vector<unsigned char>& spend_magic,
                       std::vector<QSAVECarrier>& carriers_out,
                       const char*& reason);

//! Canonical carrier placement. The carrier outputs
//! of a transaction have exactly one valid arrangement for given bundle bytes:
//!   - every carrier output has value zero (qsave-carrier-value-nonzero);
//!   - the carriers are the final outputs of the transaction, contiguous, with
//!     chunk_index i at the i-th of them;
//!   - BINDING_DATA chunks precede PROOF_PAYLOAD chunks;
//!   - no chunk payload is empty, and every chunk except the last of its
//!     region carries exactly max_chunk_payload_bytes
//!   (all qsave-carrier-layout-noncanonical).
//! With this, a third party cannot move a carrier, split the bundle
//! differently, or put value in a carrier and still have a valid transaction:
//! the non-carrier outputs and their count are bound by the transaction
//! message, and the carriers follow from them and from the bundle bytes.
bool ValidateCanonicalCarrierPlacement(const CTransaction& tx,
                                       const std::vector<QSAVECarrier>& carriers,
                                       const QSAVEConsensusLimits& limits,
                                       const char*& reason);

//! QSAVE: true iff `out` is a QSAVE spend-carrier output, i.e. an OP_RETURN data
//! carrier whose concatenated push deserializes (with no trailing bytes) to a
//! qsave_spend_chunk carrying `spend_magic` (the QSAVE protocol specification, "Spend Carrier Output"). This is
//! the SINGLE source of truth for "what is a carrier output", shared by
//! ExtractQSAVECarriers (consensus/policy) and the normalized-view carrier
//! detector in message.cpp, so all paths classify carriers identically (recognition
//! is by deserializing the chunk and matching its parsed `magic`, NOT by the raw
//! push starting with the bare magic bytes).
bool IsQSAVECarrierOutput(const CTxOut& out, const std::vector<unsigned char>& spend_magic);

//! Enforce the QSAVE protocol specification, "exactly one logical QSAVE spend bundle per transaction": every
//! extracted carrier must share a single logical_bundle_id. Returns false (with
//! `reason` set to a QSAVE protocol specification errors:: constant) on multiple distinct bundles or a
//! framing inconsistency.
bool EnforceSingleLogicalBundle(const std::vector<QSAVECarrier>& carriers,
                               const char*& reason);

//! Parse only the minimal bundle header fields needed to reject unknown profile
//! values early (version, proof_system_id, activation_id, aggregation_mode)
//! before reassembling the full bundle (the QSAVE protocol specification ParseMinimalBundleHeader). Returns
//! false with `reason` on malformed framing.
bool ParseMinimalBundleHeader(const std::vector<QSAVECarrier>& carriers,
                             uint16_t& version, uint16_t& proof_system_id,
                             uint256& activation_id, AggregationMode& aggregation_mode,
                             const char*& reason);

//! Reassemble the BINDING_DATA chunks (in chunk_index order) and PROOF_PAYLOAD
//! chunks into a canonical QSAVEBundle (the QSAVE protocol specification ParseCanonicalQSAVEBundle /
//! "Binding Data And Proof Payload"). Returns false with `reason` on
//! non-canonical encoding, truncation, or chunk-reassembly failure.
bool ParseCanonicalQSAVEBundle(const std::vector<QSAVECarrier>& carriers,
                              QSAVEBundle& bundle, const char*& reason);

//! Recompute claims_root / proof_descriptor_root / metadata_hash / binding-header
//! hash / transport-header hash / carrier_chunk_layout_hash / expected proof
//! lengths from the parsed bundle and carriers, and compare byte-for-byte to the
//! header fields (the QSAVE protocol specification, "Validation: ValidateCarrierLayout"). Also enforces the
//! chunk_index bijection with [0, carrier_chunk_count) and per-descriptor
//! expected_proof_length equality. Returns false with `reason` (malformed-qsave-*)
//! on any mismatch. `profile` supplies expected_proof_length.
bool ValidateCarrierLayout(const QSAVEBundle& bundle,
                          const std::vector<QSAVECarrier>& carriers,
                          const QSAVEProductionProfile& profile,
                          const char*& reason);

// =====================================================================
// Carrier ENCODER (inverse of ExtractQSAVECarriers + ParseCanonicalQSAVEBundle)
// =====================================================================
// QSAVE: serialize a fully-populated QSAVEBundle into the OP_RETURN spend
// carriers that ExtractQSAVECarriers + ParseCanonicalQSAVEBundle +
// ValidateCarrierLayout round-trip-accept (the QSAVE protocol specification, "Binding Data And Proof Payload",
// "Spend Chunk", "Carrier Header"). Used by the node-level regtest producer RPC
// and the C++ integration tests.
//
// The canonical bundle is split into two contiguous byte regions:
//   binding_data  = version || proof_system_id || activation_id ||
//                   aggregation_mode || binding_header || claims ||
//                   proof_descriptors || metadata   (decoded by
//                   ParseCanonicalQSAVEBundle step 1; note transport_header is
//                   NOT in binding_data — it is committed via the chunk header
//                   hashes and recomputed in ValidateCarrierLayout)
//   proof_payload = proofs                          (decoded by step 2)
// Each region is carried by one or more qsave_spend_chunk(s): BINDING_DATA
// chunk(s) first, then PROOF_PAYLOAD chunk(s), each region split at
// max_chunk_payload_bytes. chunk_index is a single ascending sequence over all
// chunks; carrier_output_index = first_carrier_vout + chunk_index.

//! QSAVE: assign chunk_index / chunk_count / chunk_role / header hashes for the
//! bundle and return the ordered qsave_spend_chunk list. The carriers will be
//! emitted at tx.vout[first_carrier_vout .. first_carrier_vout + N) so the
//! recomputed carrier_chunk_layout_hash (which commits carrier_output_index)
//! matches; the caller MUST place the outputs at exactly those indices. Splits
//! each region so no chunk_payload exceeds max_chunk_payload_bytes. Returns false
//! with `reason` (a QSAVE protocol specification errors:: constant) if the bundle is unencodable
//! (e.g. an empty payload region, or more chunks than fit in uint16). On success
//! the returned chunks satisfy ParseCanonicalQSAVEBundle + ValidateCarrierLayout.
bool EncodeQSAVEBundleToChunks(const QSAVEBundle& bundle,
                              const std::vector<unsigned char>& spend_magic,
                              uint32_t first_carrier_vout,
                              const QSAVEConsensusLimits& limits,
                              std::vector<qsave_spend_chunk>& chunks_out,
                              const char*& reason);

//! QSAVE: frame one already-populated qsave_spend_chunk as a spend-carrier
//! scriptPubKey: OP_RETURN <canonical_serialize(chunk)> (the QSAVE protocol specification, "Spend Carrier
//! Output"). The single push carries the whole chunk, including its leading
//! magic field, exactly as CollectOpReturnPushData reassembles it.
CScript BuildQSAVECarrierScript(const qsave_spend_chunk& chunk);

//! QSAVE: end-to-end producer helper — encode `bundle` into chunks and return the
//! value-0 CTxOut carrier outputs to append at tx.vout[first_carrier_vout ...].
//! Equivalent to EncodeQSAVEBundleToChunks followed by BuildQSAVECarrierScript on
//! each chunk wrapped in CTxOut{0, spk}. Returns false with `reason` on encode
//! failure. The produced outputs round-trip through ExtractQSAVECarriers +
//! ParseCanonicalQSAVEBundle + ValidateCarrierLayout.
bool BuildQSAVECarrierOutputs(const QSAVEBundle& bundle,
                             const std::vector<unsigned char>& spend_magic,
                             uint32_t first_carrier_vout,
                             const QSAVEConsensusLimits& limits,
                             std::vector<CTxOut>& outs_out,
                             const char*& reason);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_CARRIER_H
