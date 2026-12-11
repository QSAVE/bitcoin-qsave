// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: OP_RETURN spend-carrier extraction and canonical bundle parsing
// (the QSAVE protocol specification, "Proof Transport", "Spend Carrier Output", "Spend Chunk", and the
// ValidateQSAVE pseudocode parse steps: ExtractQSAVECarriers,
// EnforceSingleLogicalBundle, ParseMinimalBundleHeader,
// ParseCanonicalQSAVEBundle, ValidateCarrierLayout).

#include <consensus/qsave/carrier.h>

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>

#include <algorithm>
#include <cstdint> // QSAVE: UINT16_MAX / UINT32_MAX bounds in the carrier encoder
#include <ios>
#include <vector>

namespace QSAVE {

namespace {

//! Collect the concatenated data pushes following a leading OP_RETURN in
//! `script` (the QSAVE protocol specification, "Spend Carrier Output": scriptPubKey = OP_RETURN
//! <QSAVE_SPEND_MAGIC> <bundle_chunk>). Returns false if the script is not an
//! OP_RETURN data-carrier (no leading OP_RETURN, or a non-push opcode follows).
//! The chunk's own framing (including the leading `magic` field) is recovered by
//! deserializing the concatenated push bytes as a qsave_spend_chunk; this is
//! agnostic to whether the wallet emitted one push or a magic+chunk push pair.
bool CollectOpReturnPushData(const CScript& script, std::vector<unsigned char>& out)
{
    out.clear();
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    // Leading opcode must be OP_RETURN.
    if (!script.GetOp(pc, opcode) || opcode != OP_RETURN) {
        return false;
    }
    // QSAVE: a carrier is EXACTLY OP_RETURN followed by a SINGLE
    // minimally-encoded data push, with no trailing opcodes. The previous code
    // accepted any sequence of pushes (multi-push, non-minimal PUSHDATA, interleaved
    // OP_0) that concatenated to the same chunk bytes — letting a relayer/miner
    // re-frame the same bundle into a different scriptPubKey, hence a different txid,
    // while the proof (which binds only the normalized chunk, not the raw script)
    // stayed valid. Requiring one canonical push removes that third-party txid
    // malleability. (max_chunk_payload_bytes=80, so a chunk always fits one push.)
    std::vector<unsigned char> push;
    if (!script.GetOp(pc, opcode, push)) {
        return false; // no push / truncated
    }
    if (opcode > OP_PUSHDATA4) {
        return false; // first opcode after OP_RETURN must be a data push
    }
    if (!CheckMinimalPush(push, opcode)) {
        return false; // reject non-minimal push encoding (canonical framing only)
    }
    if (pc != script.end()) {
        return false; // exactly one push: no trailing opcodes/bytes
    }
    out = std::move(push);
    return true;
}

//! QSAVE: try to parse `spk` as a QSAVE spend-carrier scriptPubKey, filling
//! `chunk_out` on success. This is the SINGLE recognition routine shared by
//! ExtractQSAVECarriers and IsQSAVECarrierOutput so consensus/policy and the
//! normalized-view message path classify carriers identically. Recognition is by
//! deserializing the concatenated OP_RETURN push as a qsave_spend_chunk (whose
//! FIRST field is a length-prefixed magic) with no trailing bytes, then matching
//! the parsed `magic` to spend_magic. A non-OP_RETURN output, a non-chunk push,
//! trailing bytes, or a wrong/absent magic is NOT a carrier.
bool TryParseQSAVECarrierChunk(const CScript& spk,
                              const std::vector<unsigned char>& spend_magic,
                              qsave_spend_chunk& chunk_out)
{
    if (spend_magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
        return false; // malformed/unloaded profile magic (fail closed)
    }
    // Fast reject: must be an OP_RETURN output.
    if (spk.empty() || spk[0] != OP_RETURN) {
        return false;
    }
    std::vector<unsigned char> payload;
    if (!CollectOpReturnPushData(spk, payload)) {
        return false; // not a clean OP_RETURN data carrier
    }
    try {
        SpanReader reader{payload};
        reader >> chunk_out;
        if (!reader.empty()) {
            return false; // trailing bytes after the canonical chunk
        }
    } catch (const std::ios_base::failure&) {
        return false; // not a well-formed qsave_spend_chunk
    }
    if (chunk_out.magic.size() != QSAVE_SPEND_MAGIC_BYTES ||
        !std::equal(spend_magic.begin(), spend_magic.end(), chunk_out.magic.begin())) {
        return false; // wrong/absent magic: not a QSAVE spend carrier
    }
    return true;
}

} // namespace

std::vector<QSAVECarrier> ExtractQSAVECarriers(const CTransaction& tx,
                                               const std::vector<unsigned char>& spend_magic)
{
    std::vector<QSAVECarrier> carriers;
    if (spend_magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
        // A malformed/unloaded profile yields no carriers (fail closed).
        return carriers;
    }

    for (uint32_t vout_index = 0; vout_index < tx.vout.size(); ++vout_index) {
        QSAVECarrier carrier;
        carrier.carrier_output_index = vout_index;
        if (!TryParseQSAVECarrierChunk(tx.vout[vout_index].scriptPubKey, spend_magic, carrier.chunk)) {
            continue; // not a QSAVE spend carrier
        }
        carriers.push_back(std::move(carrier));
    }

    // Carriers are returned in ascending vout order by construction.
    return carriers;
}

bool IsInQSAVESpendNamespace(const CScript& script_pub_key,
                             const std::vector<unsigned char>& spend_magic)
{
    if (spend_magic.size() != QSAVE_SPEND_MAGIC_BYTES) return false;
    if (script_pub_key.size() < 2 || script_pub_key[0] != OP_RETURN) return false;
    const unsigned char push_op = script_pub_key[1];
    size_t data_offset;
    if (push_op >= 0x01 && push_op <= 0x4b) {
        data_offset = 2;
    } else if (push_op == OP_PUSHDATA1) {
        data_offset = 3;
    } else if (push_op == OP_PUSHDATA2) {
        data_offset = 4;
    } else if (push_op == OP_PUSHDATA4) {
        data_offset = 6;
    } else {
        return false;
    }
    // The chunk's first field is the magic as a byte vector: CompactSize(16)
    // then the sixteen bytes.
    if (script_pub_key.size() < data_offset + 1 + QSAVE_SPEND_MAGIC_BYTES) return false;
    if (script_pub_key[data_offset] != QSAVE_SPEND_MAGIC_BYTES) return false;
    return std::equal(spend_magic.begin(), spend_magic.end(),
                      script_pub_key.begin() + data_offset + 1);
}

bool ScanQSAVECarriers(const CTransaction& tx,
                       const std::vector<unsigned char>& spend_magic,
                       std::vector<QSAVECarrier>& carriers_out,
                       const char*& reason)
{
    carriers_out.clear();
    if (spend_magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
        reason = errors::MALFORMED_QSAVE_CARRIER; // unloaded profile magic: fail closed
        return false;
    }
    for (uint32_t vout_index = 0; vout_index < tx.vout.size(); ++vout_index) {
        const CScript& spk = tx.vout[vout_index].scriptPubKey;
        QSAVECarrier carrier;
        carrier.carrier_output_index = vout_index;
        if (TryParseQSAVECarrierChunk(spk, spend_magic, carrier.chunk)) {
            carriers_out.push_back(std::move(carrier));
            continue;
        }
        if (IsInQSAVESpendNamespace(spk, spend_magic)) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
    }
    return true;
}

bool ValidateCanonicalCarrierPlacement(const CTransaction& tx,
                                       const std::vector<QSAVECarrier>& carriers,
                                       const QSAVEConsensusLimits& limits,
                                       const char*& reason)
{
    const size_t n = carriers.size();
    if (n == 0 || n > tx.vout.size()) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }
    for (const QSAVECarrier& c : carriers) {
        if (c.carrier_output_index >= tx.vout.size()) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        if (tx.vout[c.carrier_output_index].nValue != 0) {
            reason = errors::QSAVE_CARRIER_VALUE_NONZERO;
            return false;
        }
    }
    const size_t first = tx.vout.size() - n;
    for (size_t i = 0; i < n; ++i) {
        const QSAVECarrier& c = carriers[i];
        // Final outputs, contiguous, in chunk order.
        if (c.carrier_output_index != first + i || c.chunk.chunk_index != i) {
            reason = errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL;
            return false;
        }
        if (c.chunk.chunk_payload.empty()) {
            reason = errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL;
            return false;
        }
        if (i + 1 < n) {
            const QSAVECarrier& next = carriers[i + 1];
            if (c.chunk.chunk_role == ChunkRole::PROOF_PAYLOAD &&
                next.chunk.chunk_role == ChunkRole::BINDING_DATA) {
                reason = errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL;
                return false;
            }
            // Not the last chunk of its region: it must be full.
            if (c.chunk.chunk_role == next.chunk.chunk_role &&
                c.chunk.chunk_payload.size() != limits.max_chunk_payload_bytes) {
                reason = errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL;
                return false;
            }
        }
    }
    return true;
}

bool IsQSAVECarrierOutput(const CTxOut& out, const std::vector<unsigned char>& spend_magic)
{
    qsave_spend_chunk chunk;
    return TryParseQSAVECarrierChunk(out.scriptPubKey, spend_magic, chunk);
}

bool EnforceSingleLogicalBundle(const std::vector<QSAVECarrier>& carriers,
                               const char*& reason)
{
    if (carriers.empty()) {
        // No carriers is not a single-bundle violation; the universal
        // classifier decides what a transaction without a bundle must be.
        return true;
    }

    const qsave_spend_chunk& first = carriers.front().chunk;
    // A chunk that failed framing has an empty magic; reject up front.
    if (first.magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }

    for (const QSAVECarrier& c : carriers) {
        const qsave_spend_chunk& chunk = c.chunk;
        if (chunk.magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        // QSAVE: the spend chunk version is pinned to 1 in v1 (the QSAVE protocol specification, "Spend Chunk"
        // version field; carrier header version == bundle.version, and the bundle
        // version is pinned to 1 in the QSAVE protocol specification, "Bundle"). Every chunk must carry
        // version 1 absolutely, not merely agree with the first chunk; a chunk
        // version other than 1 fails (the QSAVE protocol specification, "spend chunk version mismatch
        // fails").
        if (chunk.version != 1) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        // Every carrier must share a single logical_bundle_id (the QSAVE protocol specification, "exactly one
        // logical QSAVE spend bundle per transaction"). The binding/transport
        // header hashes feed logical_bundle_id, so a mismatch there is also a
        // distinct-bundle violation; check all three for an early, precise error.
        if (chunk.logical_bundle_id != first.logical_bundle_id ||
            chunk.binding_header_hash != first.binding_header_hash ||
            chunk.transport_header_hash != first.transport_header_hash ||
            chunk.version != first.version ||
            chunk.chunk_count != first.chunk_count) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
    }
    return true;
}

bool ParseMinimalBundleHeader(const std::vector<QSAVECarrier>& carriers,
                             uint16_t& version, uint16_t& proof_system_id,
                             uint256& activation_id, AggregationMode& aggregation_mode,
                             const char*& reason)
{
    if (carriers.empty()) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }

    // The BINDING_DATA chunk(s) carry the canonical bundle prefix:
    //   version || proof_system_id || activation_id || aggregation_mode || ...
    // (the QSAVE protocol specification, "Binding Data And Proof Payload"). Reassemble the BINDING_DATA
    // payload in chunk_index order, then read just the four header fields. We do
    // not parse the full bundle here: this gates unknown profile values early
    // (the QSAVE protocol specification ParseMinimalBundleHeader / RejectUnknownProfileValues) before the
    // more expensive full canonical parse.
    std::vector<std::pair<uint16_t, const QSAVECarrier*>> binding_chunks;
    for (const QSAVECarrier& c : carriers) {
        if (c.chunk.magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        if (c.chunk.chunk_role == ChunkRole::BINDING_DATA) {
            binding_chunks.emplace_back(c.chunk.chunk_index, &c);
        }
    }
    if (binding_chunks.empty()) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }
    std::sort(binding_chunks.begin(), binding_chunks.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    // QSAVE: chunk_index is the ONLY sort key and is not unique,
    // so a duplicate index would make the reassembled byte string depend on
    // std::sort's (unspecified) handling of equal keys — a determinism hazard.
    // Reject duplicate indices so the ordering is total and the decode is
    // platform-independent. (ValidateCarrierLayout also rejects this downstream;
    // enforcing it here keeps every reassembly path deterministic.)
    for (size_t i = 1; i < binding_chunks.size(); ++i) {
        if (binding_chunks[i].first == binding_chunks[i - 1].first) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
    }

    std::vector<unsigned char> binding_data;
    for (const auto& [idx, carrier] : binding_chunks) {
        const std::vector<unsigned char>& payload = carrier->chunk.chunk_payload;
        // chunk_payload_length must match the actual payload length.
        if (carrier->chunk.chunk_payload_length != payload.size()) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        binding_data.insert(binding_data.end(), payload.begin(), payload.end());
    }

    try {
        SpanReader reader{binding_data};
        uint8_t aggregation_mode_byte = 0;
        reader >> version >> proof_system_id >> activation_id >> aggregation_mode_byte;
        aggregation_mode = static_cast<AggregationMode>(aggregation_mode_byte);
    } catch (const std::ios_base::failure&) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }
    return true;
}

bool ParseCanonicalQSAVEBundle(const std::vector<QSAVECarrier>& carriers,
                              QSAVEBundle& bundle, const char*& reason)
{
    if (carriers.empty()) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }

    // Reassemble BINDING_DATA and PROOF_PAYLOAD chunk payloads, each in
    // chunk_index order (the QSAVE protocol specification, "Binding Data And Proof Payload"). chunk_index is a
    // single sequence across all chunks of the bundle; the BINDING_DATA prefix
    // is followed by the PROOF_PAYLOAD bytes, both ordered by chunk_index.
    std::vector<std::pair<uint16_t, const QSAVECarrier*>> binding_chunks;
    std::vector<std::pair<uint16_t, const QSAVECarrier*>> proof_chunks;
    for (const QSAVECarrier& c : carriers) {
        if (c.chunk.magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        // chunk_payload_length must equal the real payload size.
        if (c.chunk.chunk_payload_length != c.chunk.chunk_payload.size()) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        switch (c.chunk.chunk_role) {
        case ChunkRole::BINDING_DATA:
            binding_chunks.emplace_back(c.chunk.chunk_index, &c);
            break;
        case ChunkRole::PROOF_PAYLOAD:
            proof_chunks.emplace_back(c.chunk.chunk_index, &c);
            break;
        default:
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
    }
    if (binding_chunks.empty()) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }

    auto by_index = [](const auto& a, const auto& b) { return a.first < b.first; };
    std::sort(binding_chunks.begin(), binding_chunks.end(), by_index);
    std::sort(proof_chunks.begin(), proof_chunks.end(), by_index);
    // QSAVE: reject duplicate chunk_index within each role so
    // the concatenation order is total and platform-independent (the sort key is
    // not unique; a duplicate would make reassembly depend on std::sort's
    // unspecified equal-key order).
    auto has_dup_index = [](const auto& chunks) {
        for (size_t i = 1; i < chunks.size(); ++i) {
            if (chunks[i].first == chunks[i - 1].first) return true;
        }
        return false;
    };
    if (has_dup_index(binding_chunks) || has_dup_index(proof_chunks)) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }

    std::vector<unsigned char> binding_data;
    for (const auto& [idx, carrier] : binding_chunks) {
        const std::vector<unsigned char>& p = carrier->chunk.chunk_payload;
        binding_data.insert(binding_data.end(), p.begin(), p.end());
    }
    std::vector<unsigned char> proof_payload;
    for (const auto& [idx, carrier] : proof_chunks) {
        const std::vector<unsigned char>& p = carrier->chunk.chunk_payload;
        proof_payload.insert(proof_payload.end(), p.begin(), p.end());
    }

    // binding_data encodes (the QSAVE protocol specification, "Binding Data And Proof Payload"):
    //   version || proof_system_id || activation_id || aggregation_mode ||
    //   binding_header || claims || proof_descriptors || metadata
    // proof_payload encodes:
    //   proofs
    // The QSAVEBundle SERIALIZE_METHODS reads version, proof_system_id,
    // activation_id, aggregation_mode, binding_header, transport_header, claims,
    // proof_descriptors, proofs, metadata. The on-wire bundle interleaves the
    // transport_header (already committed via the carrier headers) and splits
    // proofs into the PROOF_PAYLOAD region. Reassemble into the canonical
    // QSAVEBundle byte order before a single canonical decode so ReadCompactSize
    // minimality applies uniformly.
    try {
        // 1) Decode the binding-data prefix fields up to (but excluding) metadata.
        SpanReader breader{binding_data};
        uint8_t aggregation_mode_byte = 0;
        breader >> bundle.version >> bundle.proof_system_id >> bundle.activation_id
                >> aggregation_mode_byte;
        // QSAVE: the bundle version is pinned to 1 in v1 (the QSAVE protocol specification, "Bundle"
        // "version: 1"); a bundle declaring any other version is invalid, not
        // merely unknown-profile (the format itself is v1-only).
        if (bundle.version != 1) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
        bundle.aggregation_mode = static_cast<AggregationMode>(aggregation_mode_byte);
        breader >> bundle.binding_header;
        breader >> bundle.claims;
        breader >> bundle.proof_descriptors;
        breader >> bundle.metadata;
        if (!breader.empty()) {
            // Trailing bytes after a complete binding_data decode.
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }

        // 2) Decode the proof payloads from the PROOF_PAYLOAD region.
        SpanReader preader{proof_payload};
        preader >> bundle.proofs;
        if (!preader.empty()) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
    } catch (const std::ios_base::failure&) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }

    // The transport_header is reconstructed from the parsed/recomputed header
    // fields in ValidateCarrierLayout; it is not part of binding_data (it is
    // committed via the carrier headers and the chunk binding/transport hashes).
    // Initialize its hash-linked fields from the first carrier chunk so callers
    // have the committed binding/transport header hashes available.
    bundle.transport_header.binding_header_hash = carriers.front().chunk.binding_header_hash;

    // QSAVE: populate the transport counts that the Phase-A proof-payload
    // bijection reads (verify.cpp ValidateProofPayloadBijection). Without this,
    // proof_payload_count stays 0 and ANY bundle with a non-empty proofs vector is
    // rejected with malformed-qsave-bundle before Phase B is reached. The bijection
    // also enforces proof_descriptors.size() == proof_payload_count == proofs.size(),
    // so deriving proof_payload_count from the descriptor count is the consistent,
    // already-decoded source. carrier_chunk_count == #carriers. The hash-linked
    // transport fields (expected_proof_payload_lengths_hash, carrier_chunk_layout_hash)
    // are recomputed and compared against the on-wire chunk commitments in
    // ValidateCarrierLayout; nothing reads them off bundle.transport_header post-parse.
    bundle.transport_header.proof_payload_count = static_cast<uint16_t>(bundle.proof_descriptors.size());
    bundle.transport_header.carrier_chunk_count = static_cast<uint16_t>(carriers.size());

    return true;
}

bool ValidateCarrierLayout(const QSAVEBundle& bundle,
                          const std::vector<QSAVECarrier>& carriers,
                          const QSAVEProductionProfile& profile,
                          const char*& reason)
{
    if (carriers.empty()) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }

    // QSAVE: Enforce the active profile's per-tx consensus count/size ceilings
    // (the QSAVE protocol specification, "Consensus Constants", "Carrier Standardness Profile",
    // and the global rule that any value outside the active
    // chain profile is invalid). These bounds gate the carrier/Phase-A path
    // before the bundle is trusted; a transaction outside any of them is invalid
    // consensus-side, not merely non-standard.
    const QSAVEConsensusLimits& limits = profile.consensus_limits;
    // CONSENSUS_MAX_QSAVE_SPEND_CHUNKS_PER_TX: number of carrier outputs
    // (the QSAVE protocol specification, "up to CONSENSUS_MAX_QSAVE_SPEND_CHUNKS_PER_TX carrier outputs").
    if (carriers.size() > limits.max_spend_chunks_per_tx) {
        reason = errors::QSAVE_POLICY_SIZE_EXCEEDED;
        return false;
    }
    // CONSENSUS_MAX_QSAVE_CHUNK_PAYLOAD_BYTES: payload bytes per carrier chunk
    // (the QSAVE protocol specification, "up to CONSENSUS_MAX_QSAVE_CHUNK_PAYLOAD_BYTES bytes per carrier
    // chunk").
    for (const QSAVECarrier& c : carriers) {
        if (c.chunk.chunk_payload.size() > limits.max_chunk_payload_bytes) {
            reason = errors::QSAVE_POLICY_SIZE_EXCEEDED;
            return false;
        }
    }
    // CONSENSUS_MAX_QSAVE_PROOFS_PER_TX: number of proof payloads in the bundle
    // (one proof_bytes blob per proof payload, the QSAVE protocol specification, "Bundle").
    if (bundle.proofs.size() > limits.max_proofs_per_tx) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }
    // CONSENSUS_MAX_QSAVE_INPUTS_PER_TX: number of claims (one claim per in-scope
    // input, the QSAVE protocol specification, "Claim coverage"); claim_count beyond max_inputs is the
    // per-tx input ceiling expressed structurally on the binding-data claims.
    if (bundle.claims.size() > limits.max_inputs_per_tx) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }

    // --- 1) Recompute the binding-header sub-roots and compare byte-for-byte
    // (the QSAVE protocol specification, "Binding Header" validation rule). ---
    if (BindingClaimsRoot(bundle.claims) != bundle.binding_header.claims_root) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }
    if (ProofDescriptorRoot(bundle.proof_descriptors) != bundle.binding_header.proof_descriptor_root) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }
    if (BundleMetadataHash(bundle.metadata) != bundle.binding_header.metadata_hash) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }
    // binding_flags must be 0 in v1 (the QSAVE protocol specification, "Binding Header").
    if (bundle.binding_header.binding_flags != 0) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }
    // metadata must be empty in v1 (the QSAVE protocol specification, "Bundle").
    if (!bundle.metadata.empty()) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }

    // --- 2) Recompute binding_header_hash / transport_header_hash and confirm
    // the carrier chunks committed to them (the QSAVE protocol specification, "Carrier Header"). ---
    const uint256 binding_header_hash = BindingHeaderHash(bundle.binding_header);

    // The proof system supplies the deterministic expected_proof_length (the QSAVE protocol specification
    // Transport Header "expected_proof_length"). An UNKNOWN proof system fails
    // closed. A KNOWN proof system with a NULL expected_proof_length is a
    // VARIABLE-LENGTH proof system (e.g. a ZK-STARK, whose serialized length
    // depends on trace length / FRI layers and is not a pure function of
    // claim_count): such systems bind the ACTUAL per-descriptor proof length
    // into the transport hash instead of a predicted one, and bound proof size
    // by the consensus max_bundle_bytes limit rather than an exact equality.
    // This keeps the carrier tamper-evident (any length mutation still breaks
    // expected_proof_payload_lengths_hash) without requiring a fixed-length
    // proof.
    const ProofSystemProfile* proof_system = profile.FindProofSystem(bundle.proof_system_id);
    if (proof_system == nullptr) {
        reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
        return false;
    }
    const bool variable_length_proof = (proof_system->expected_proof_length == nullptr);

    // --- 3) Recompute the transport-header internal hashes from the parsed
    // descriptors and carrier chunks (the QSAVE protocol specification, "Transport Header"). ---
    const uint16_t proof_payload_count = static_cast<uint16_t>(bundle.proof_descriptors.size());
    const uint16_t carrier_chunk_count = static_cast<uint16_t>(carriers.size());

    // expected_proof_payload_lengths_hash = TaggedHash(
    //   "QSAVE/v1/expected-proof-payload-lengths",
    //   CompactSize(proof_payload_count) ||
    //   concat(LE64(expected_proof_length(d_i)) for i in [0, proof_payload_count)))
    //
    // The per-descriptor expected length is also the byte-for-byte length the
    // corresponding bundle.proofs[d.proof_payload_index] blob MUST have.
    HashWriter eplw{TaggedHash("QSAVE/v1/expected-proof-payload-lengths")};
    WriteCompactSize(eplw, proof_payload_count);
    for (const QSAVEProofDescriptor& d : bundle.proof_descriptors) {
        if (d.proof_payload_index >= bundle.proofs.size()) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
        const uint64_t actual_len = bundle.proofs[d.proof_payload_index].size();
        uint64_t committed_len;
        if (variable_length_proof) {
            // QSAVE: variable-length proof system — bind the ACTUAL length and
            // bound it by the consensus max-bundle-size limit (DoS bound).
            if (actual_len > profile.consensus_limits.max_bundle_bytes) {
                reason = errors::QSAVE_POLICY_SIZE_EXCEEDED;
                return false;
            }
            committed_len = actual_len;
        } else {
            // Fixed-length proof system (the QSAVE protocol specification): the actual length must equal the
            // profile's predicted expected_proof_length.
            const uint64_t expected_len = proof_system->expected_proof_length(
                d.verifier_id, d.proof_shape_id, d.aggregation_mode, d.claim_count);
            if (actual_len != expected_len) {
                reason = errors::MALFORMED_QSAVE_BUNDLE;
                return false;
            }
            committed_len = expected_len;
        }
        ser_writedata64(eplw, committed_len);
    }
    const uint256 expected_proof_payload_lengths_hash = eplw.GetSHA256();

    // carrier_chunk_layout_hash = TaggedHash(
    //   "QSAVE/v1/carrier-chunk-layout",
    //   CompactSize(carrier_chunk_count) ||
    //   concat(LE32(carrier_output_index) || LE16(chunk_index) ||
    //          LE16(chunk_count) || LE8(chunk_role) || LE32(chunk_payload_length)
    //     for i in [0, carrier_chunk_count)))
    //
    // Pairs are listed in ascending lexicographic order by
    // (carrier_output_index, chunk_index); chunk_index across chunks must form a
    // complete bijection with [0, carrier_chunk_count).
    std::vector<const QSAVECarrier*> ordered;
    ordered.reserve(carriers.size());
    for (const QSAVECarrier& c : carriers) {
        if (c.chunk.magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        if (c.chunk.chunk_payload_length != c.chunk.chunk_payload.size()) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        // Each chunk must agree on chunk_count == carrier_chunk_count.
        if (c.chunk.chunk_count != carrier_chunk_count) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        // Each chunk must commit to the recomputed binding/transport hashes.
        if (c.chunk.binding_header_hash != binding_header_hash) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
        ordered.push_back(&c);
    }
    std::sort(ordered.begin(), ordered.end(),
              [](const QSAVECarrier* a, const QSAVECarrier* b) {
                  if (a->carrier_output_index != b->carrier_output_index) {
                      return a->carrier_output_index < b->carrier_output_index;
                  }
                  return a->chunk.chunk_index < b->chunk.chunk_index;
              });

    // chunk_index bijection with [0, carrier_chunk_count): collect and verify.
    std::vector<bool> seen(carrier_chunk_count, false);
    for (const QSAVECarrier* c : ordered) {
        const uint16_t ci = c->chunk.chunk_index;
        if (ci >= carrier_chunk_count || seen[ci]) {
            reason = errors::MALFORMED_QSAVE_CARRIER; // duplicate / out-of-range
            return false;
        }
        seen[ci] = true;
    }
    // (All slots are necessarily covered once we have carrier_chunk_count
    // distinct in-range indices, but assert for clarity / future-proofing.)
    for (bool s : seen) {
        if (!s) {
            reason = errors::MALFORMED_QSAVE_CARRIER; // missing chunk_index
            return false;
        }
    }

    HashWriter cclw{TaggedHash("QSAVE/v1/carrier-chunk-layout")};
    WriteCompactSize(cclw, carrier_chunk_count);
    for (const QSAVECarrier* c : ordered) {
        ser_writedata32(cclw, c->carrier_output_index);
        ser_writedata16(cclw, c->chunk.chunk_index);
        ser_writedata16(cclw, c->chunk.chunk_count);
        ser_writedata8(cclw, static_cast<uint8_t>(c->chunk.chunk_role));
        ser_writedata32(cclw, c->chunk.chunk_payload_length);
    }
    const uint256 carrier_chunk_layout_hash = cclw.GetSHA256();

    // --- 4) Recompute the full transport-header hash and compare to the
    // committed transport_header_hash carried in every chunk (the QSAVE protocol specification, "Carrier
    // Header" / transport_header_hash). ---
    QSAVETransportHeader recomputed_transport;
    recomputed_transport.binding_header_hash = binding_header_hash;
    recomputed_transport.proof_payload_count = proof_payload_count;
    recomputed_transport.expected_proof_payload_lengths_hash = expected_proof_payload_lengths_hash;
    recomputed_transport.carrier_chunk_count = carrier_chunk_count;
    recomputed_transport.carrier_chunk_layout_hash = carrier_chunk_layout_hash;

    const uint256 transport_header_hash = TransportHeaderHash(recomputed_transport);

    // Every chunk's transport_header_hash must match the recomputed value.
    for (const QSAVECarrier& c : carriers) {
        if (c.chunk.transport_header_hash != transport_header_hash) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
    }

    // --- 5) Confirm the logical_bundle_id committed by the chunks matches the
    // bundle parameters (the QSAVE protocol specification, "Logical Bundle ID"). ---
    const uint256 logical_bundle_id = LogicalBundleId(
        bundle.version, bundle.proof_system_id, bundle.activation_id,
        binding_header_hash, transport_header_hash);
    for (const QSAVECarrier& c : carriers) {
        if (c.chunk.logical_bundle_id != logical_bundle_id) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
    }

    return true;
}

// =====================================================================
// Carrier ENCODER (inverse of ExtractQSAVECarriers + ParseCanonicalQSAVEBundle)
// =====================================================================

namespace {

//! QSAVE: canonically serialize an object to a std::vector<unsigned char> using
//! the same SERIALIZE_METHODS encoding the parser decodes with.
template <typename T>
std::vector<unsigned char> SerializeToBytes(const T& obj)
{
    std::vector<unsigned char> out;
    VectorWriter writer{out, 0};
    writer << obj;
    return out;
}

//! QSAVE: split `region` into consecutive [offset, offset+len) slices of at most
//! `max_chunk_bytes` each, appending one chunk per slice with the given role.
//! chunk_index continues from `next_index` (the single ascending sequence across
//! all chunks). A zero-length region still emits one empty chunk so the parser
//! sees the role present (BINDING_DATA must be present; PROOF_PAYLOAD may be
//! empty when there are no proofs). Returns false on uint16 chunk_index overflow.
bool SplitRegionIntoChunks(const std::vector<unsigned char>& region,
                          ChunkRole role,
                          uint32_t max_chunk_bytes,
                          uint16_t& next_index,
                          std::vector<qsave_spend_chunk>& chunks)
{
    // QSAVE: max_chunk_bytes==0 would make progress impossible; treat as unencodable.
    if (max_chunk_bytes == 0) {
        return false;
    }
    size_t offset = 0;
    do {
        const size_t remaining = region.size() - offset;
        const size_t take = std::min<size_t>(remaining, max_chunk_bytes);
        qsave_spend_chunk chunk;
        chunk.chunk_index = next_index;
        chunk.chunk_role = role;
        chunk.chunk_payload.assign(region.begin() + offset, region.begin() + offset + take);
        chunk.chunk_payload_length = static_cast<uint32_t>(take);
        chunks.push_back(std::move(chunk));
        offset += take;
        // QSAVE: if more payload remains we need another chunk_index; bail if the
        // single ascending uint16 sequence is exhausted (chunk_index is LE16).
        if (offset < region.size() && next_index == UINT16_MAX) {
            return false;
        }
        ++next_index;
    } while (offset < region.size()); // QSAVE: empty region still emits one chunk (body ran once)
    return true;
}

} // namespace

bool EncodeQSAVEBundleToChunks(const QSAVEBundle& bundle,
                              const std::vector<unsigned char>& spend_magic,
                              uint32_t first_carrier_vout,
                              const QSAVEConsensusLimits& limits,
                              std::vector<qsave_spend_chunk>& chunks_out,
                              const char*& reason)
{
    chunks_out.clear();
    // QSAVE: the spend magic must be the canonical 16-byte profile magic; an
    // unloaded/garbage magic cannot frame a recognizable carrier (fail closed).
    if (spend_magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }

    // QSAVE: build the binding_data region in the EXACT order ParseCanonicalQSAVEBundle
    // step 1 decodes it (the QSAVE protocol specification, "Binding Data And Proof Payload"):
    //   version || proof_system_id || activation_id || aggregation_mode ||
    //   binding_header || claims || proof_descriptors || metadata.
    // transport_header is intentionally absent (committed via the chunk header
    // hashes / recomputed in ValidateCarrierLayout).
    std::vector<unsigned char> binding_data;
    {
        VectorWriter w{binding_data, 0};
        w << bundle.version
          << bundle.proof_system_id
          << bundle.activation_id
          << static_cast<uint8_t>(bundle.aggregation_mode)
          << bundle.binding_header
          << bundle.claims
          << bundle.proof_descriptors
          << bundle.metadata;
    }
    // QSAVE: build the proof_payload region (the proofs vector) — decoded by
    // ParseCanonicalQSAVEBundle step 2 (preader >> bundle.proofs).
    const std::vector<unsigned char> proof_payload = SerializeToBytes(bundle.proofs);

    // QSAVE: split each region into chunks honoring the per-chunk payload ceiling
    // (CONSENSUS_MAX_QSAVE_CHUNK_PAYLOAD_BYTES, the bound ValidateCarrierLayout
    // enforces). chunk_index is a single ascending sequence: BINDING_DATA first,
    // then PROOF_PAYLOAD.
    uint16_t next_index = 0;
    if (!SplitRegionIntoChunks(binding_data, ChunkRole::BINDING_DATA,
                               limits.max_chunk_payload_bytes, next_index, chunks_out)) {
        reason = errors::QSAVE_POLICY_SIZE_EXCEEDED;
        return false;
    }
    if (!SplitRegionIntoChunks(proof_payload, ChunkRole::PROOF_PAYLOAD,
                               limits.max_chunk_payload_bytes, next_index, chunks_out)) {
        reason = errors::QSAVE_POLICY_SIZE_EXCEEDED;
        return false;
    }

    const size_t chunk_count = chunks_out.size();
    if (chunk_count == 0 || chunk_count > UINT16_MAX) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }
    // QSAVE: carrier_output_index must not overflow uint32 (LE32 in the layout hash).
    if (static_cast<uint64_t>(first_carrier_vout) + chunk_count > UINT32_MAX) {
        reason = errors::MALFORMED_QSAVE_CARRIER;
        return false;
    }

    // QSAVE: compute the committed header hashes the parser will recompute and
    // compare in ValidateCarrierLayout. carrier_chunk_layout_hash commits
    // carrier_output_index (= first_carrier_vout + chunk_index) and chunk_index,
    // so all chunk layout must be finalized before this point.
    const uint256 binding_header_hash = BindingHeaderHash(bundle.binding_header);

    // expected_proof_payload_lengths_hash: bind the ACTUAL proof blob lengths
    // (variable-length proof system path, the QSAVE protocol specification; matches ValidateCarrierLayout which
    // commits the actual length for variable-length systems). proof_payload_count
    // == number of proof descriptors (the per-descriptor expected-length list).
    const uint16_t proof_payload_count = static_cast<uint16_t>(bundle.proof_descriptors.size());
    HashWriter eplw{TaggedHash("QSAVE/v1/expected-proof-payload-lengths")};
    WriteCompactSize(eplw, proof_payload_count);
    for (const QSAVEProofDescriptor& d : bundle.proof_descriptors) {
        // QSAVE: the producer must reference a real proof blob; mirror the parser's
        // index check so an inconsistent bundle is rejected here, not silently mis-hashed.
        if (d.proof_payload_index >= bundle.proofs.size()) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
        ser_writedata64(eplw, bundle.proofs[d.proof_payload_index].size());
    }
    const uint256 expected_proof_payload_lengths_hash = eplw.GetSHA256();

    // carrier_chunk_layout_hash: pairs in ascending (carrier_output_index,
    // chunk_index); since chunk_index == position and carrier_output_index is
    // monotonic in position, chunks_out is already in that order.
    const uint16_t carrier_chunk_count = static_cast<uint16_t>(chunk_count);
    HashWriter cclw{TaggedHash("QSAVE/v1/carrier-chunk-layout")};
    WriteCompactSize(cclw, carrier_chunk_count);
    for (size_t i = 0; i < chunks_out.size(); ++i) {
        const uint32_t carrier_output_index = first_carrier_vout + static_cast<uint32_t>(i);
        ser_writedata32(cclw, carrier_output_index);
        ser_writedata16(cclw, chunks_out[i].chunk_index);
        ser_writedata16(cclw, carrier_chunk_count);
        ser_writedata8(cclw, static_cast<uint8_t>(chunks_out[i].chunk_role));
        ser_writedata32(cclw, chunks_out[i].chunk_payload_length);
    }
    const uint256 carrier_chunk_layout_hash = cclw.GetSHA256();

    QSAVETransportHeader transport;
    transport.binding_header_hash = binding_header_hash;
    transport.proof_payload_count = proof_payload_count;
    transport.expected_proof_payload_lengths_hash = expected_proof_payload_lengths_hash;
    transport.carrier_chunk_count = carrier_chunk_count;
    transport.carrier_chunk_layout_hash = carrier_chunk_layout_hash;
    const uint256 transport_header_hash = TransportHeaderHash(transport);

    const uint256 logical_bundle_id = LogicalBundleId(
        bundle.version, bundle.proof_system_id, bundle.activation_id,
        binding_header_hash, transport_header_hash);

    // QSAVE: stamp the shared header fields into every chunk so EnforceSingleLogicalBundle
    // and ValidateCarrierLayout's per-chunk equality checks all pass.
    for (qsave_spend_chunk& chunk : chunks_out) {
        chunk.magic = spend_magic;
        chunk.version = 1; // pinned in v1 (the QSAVE protocol specification, "Bundle" / EnforceSingleLogicalBundle)
        chunk.logical_bundle_id = logical_bundle_id;
        chunk.chunk_count = carrier_chunk_count;
        chunk.binding_header_hash = binding_header_hash;
        chunk.transport_header_hash = transport_header_hash;
    }
    return true;
}

CScript BuildQSAVECarrierScript(const qsave_spend_chunk& chunk)
{
    // QSAVE: OP_RETURN <canonical_serialize(chunk)> — a single data push carrying
    // the whole chunk (CollectOpReturnPushData concatenates pushes, so a single
    // push is the canonical minimal framing). ExtractQSAVECarriers deserializes
    // this push back into a qsave_spend_chunk and recognizes it by the magic field.
    CScript spk;
    spk << OP_RETURN << SerializeToBytes(chunk);
    return spk;
}

bool BuildQSAVECarrierOutputs(const QSAVEBundle& bundle,
                             const std::vector<unsigned char>& spend_magic,
                             uint32_t first_carrier_vout,
                             const QSAVEConsensusLimits& limits,
                             std::vector<CTxOut>& outs_out,
                             const char*& reason)
{
    outs_out.clear();
    std::vector<qsave_spend_chunk> chunks;
    if (!EncodeQSAVEBundleToChunks(bundle, spend_magic, first_carrier_vout, limits, chunks, reason)) {
        return false;
    }
    // QSAVE: spend carriers are zero-value OP_RETURN outputs (the QSAVE protocol specification, "Spend Carrier
    // Output"). Emit one CTxOut per chunk, in chunk order, to be appended at
    // tx.vout[first_carrier_vout ...].
    outs_out.reserve(chunks.size());
    for (const qsave_spend_chunk& chunk : chunks) {
        outs_out.emplace_back(CAmount{0}, BuildQSAVECarrierScript(chunk));
    }
    return true;
}

} // namespace QSAVE
