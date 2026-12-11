// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/recovery/release.h>

#include <coins.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/recovery/routes/seed_release.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <script/script.h>
#include <primitives/transaction.h>

#include <algorithm>
#include <limits>
#include <string>

namespace QSAVE {
namespace recovery {

namespace {

uint256 ReleaseTaggedHash(const std::string& tag, const std::vector<unsigned char>& msg)
{
    uint256 tag_hash;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size())
        .Finalize(tag_hash.begin());
    uint256 out;
    CSHA256()
        .Write(tag_hash.begin(), 32)
        .Write(tag_hash.begin(), 32)
        .Write(msg.data(), msg.size())
        .Finalize(out.begin());
    return out;
}

constexpr uint32_t QSAVE_MEMPOOL_COIN_HEIGHT = 0x7FFFFFFF;

} // namespace

DestinationShape CheckReleaseDestinationShape(const QSAVERecoveryProfile& rec,
                                              const CScript& spk,
                                              const std::vector<unsigned char>& disclosed)
{
    // Limb 1: never provably unspendable. IsUnspendable() is OP_RETURN-led or
    // larger than MAX_SCRIPT_SIZE; an empty script is anyone-can-spend and has
    // no class, so it is refused here rather than falling through.
    if (spk.empty() || spk.IsUnspendable()) return DestinationShape::UNSPENDABLE;

    // Limb 2a: an output spendable through a post-quantum native registry
    // entry (the entry's output rule; with an empty registry, none).
    if (MatchesNativeOutput(rec.native_registry, spk)) {
        return disclosed.empty() ? DestinationShape::OK : DestinationShape::DISCLOSURE_UNEXPECTED;
    }

    // Limb 3: a P2WSH hides its script; the release must disclose it, and it
    // must not be a recovery template (recognition is rebuild-and-compare
    // under the active profile, the same function used at entry and at spend).
    if (spk.IsPayToWitnessScriptHash()) {
        if (disclosed.empty()) return DestinationShape::P2WSH_UNDISCLOSED;
        uint256 hash;
        CSHA256().Write(disclosed.data(), disclosed.size()).Finalize(hash.begin());
        if (!std::equal(hash.begin(), hash.end(), spk.begin() + 2)) {
            return DestinationShape::DISCLOSURE_MISMATCH;
        }
        if (ParseRecoveryWitnessScript(disclosed, rec).has_value()) {
            return DestinationShape::RECOVERY_TEMPLATE;
        }
        return DestinationShape::OK;
    }
    if (!disclosed.empty()) return DestinationShape::DISCLOSURE_UNEXPECTED;

    // Limb 2b: classes with a factor path for their later spend.
    const bool p2pkh = spk.size() == 25 && spk[0] == OP_DUP && spk[1] == OP_HASH160 &&
                       spk[2] == 0x14 && spk[23] == OP_EQUALVERIFY && spk[24] == OP_CHECKSIG;
    const bool p2wpkh = spk.size() == 22 && spk[0] == OP_0 && spk[1] == 0x14;
    const bool p2tr = spk.size() == 34 && spk[0] == OP_1 && spk[1] == 0x20;
    if (p2pkh || p2wpkh || p2tr || spk.IsPayToScriptHash()) return DestinationShape::OK;
    return DestinationShape::UNSUPPORTED_CLASS;
}

const char* DestinationShapeName(DestinationShape shape)
{
    switch (shape) {
    case DestinationShape::OK: return "ok";
    case DestinationShape::UNSPENDABLE: return "destination is provably unspendable";
    case DestinationShape::RECOVERY_TEMPLATE: return "destination is a recovery template";
    case DestinationShape::P2WSH_UNDISCLOSED: return "P2WSH destination without disclosed witness script";
    case DestinationShape::DISCLOSURE_MISMATCH: return "disclosed witness script does not hash to the destination program";
    case DestinationShape::DISCLOSURE_UNEXPECTED: return "witness script disclosed for a destination that is not P2WSH";
    case DestinationShape::UNSUPPORTED_CLASS: return "destination class is neither post-quantum native nor factor-capable";
    }
    return "unknown";
}

uint256 ComputeReleaseMessage(const uint256& network_id,
                              const uint256& activation_id,
                              const RecoveryScriptMetadata& meta,
                              const uint256& spent_txid_wire,
                              uint32_t spent_vout,
                              const std::vector<unsigned char>& destination_spk,
                              int64_t destination_amount,
                              const uint256& tx_digest)
{
    std::vector<unsigned char> pre;
    const auto append_u256 = [&pre](const uint256& v) { pre.insert(pre.end(), v.begin(), v.end()); };
    append_u256(network_id);
    append_u256(activation_id);
    append_u256(meta.recovery_id);
    append_u256(meta.source_set_hash);
    append_u256(spent_txid_wire);
    for (int i = 0; i < 4; ++i) pre.push_back((spent_vout >> (8 * i)) & 0xff);
    uint256 spk_hash;
    CSHA256().Write(destination_spk.data(), destination_spk.size()).Finalize(spk_hash.begin());
    append_u256(spk_hash);
    const auto amount_u = static_cast<uint64_t>(destination_amount);
    for (int i = 0; i < 8; ++i) pre.push_back((amount_u >> (8 * i)) & 0xff);
    append_u256(tx_digest);
    return ReleaseTaggedHash("PQRECOVERY/release-message/v2", pre);
}

uint256 ComputeReleaseTxDigest(const CTransaction& tx,
                               const std::vector<CTxOut>& spent_outputs,
                               uint32_t n_plain_outputs,
                               const uint256& record_binding)
{
    std::vector<unsigned char> pre;
    const auto u32 = [&pre](uint32_t v) {
        for (int i = 0; i < 4; ++i) pre.push_back((v >> (8 * i)) & 0xff);
    };
    const auto i64 = [&pre](int64_t x) {
        const auto u = static_cast<uint64_t>(x);
        for (int i = 0; i < 8; ++i) pre.push_back((u >> (8 * i)) & 0xff);
    };
    const auto u256 = [&pre](const uint256& v) { pre.insert(pre.end(), v.begin(), v.end()); };
    u32(tx.version);
    u32(tx.nLockTime);
    u32(static_cast<uint32_t>(tx.vin.size()));
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        u256(tx.vin[i].prevout.hash.ToUint256());
        u32(tx.vin[i].prevout.n);
        u32(tx.vin[i].nSequence);
        // A caller that passes too few spent outputs gets a digest no honest
        // signer produced (fail closed), never an out-of-range read.
        const CTxOut spent = i < spent_outputs.size() ? spent_outputs[i] : CTxOut{};
        i64(spent.nValue);
        uint256 spk_hash;
        CSHA256().Write(spent.scriptPubKey.data(), spent.scriptPubKey.size()).Finalize(spk_hash.begin());
        u256(spk_hash);
    }
    u32(n_plain_outputs);
    for (uint32_t i = 0; i < n_plain_outputs && i < tx.vout.size(); ++i) {
        i64(tx.vout[i].nValue);
        u32(static_cast<uint32_t>(tx.vout[i].scriptPubKey.size()));
        pre.insert(pre.end(), tx.vout[i].scriptPubKey.begin(), tx.vout[i].scriptPubKey.end());
    }
    u256(record_binding);
    return ReleaseTaggedHash("PQRECOVERY/release-tx-digest/v1", pre);
}

RecoveryProofInputs BuildRecoveryProofInputs(const PendingRecovery& pending)
{
    RecoveryProofInputs in;
    if (!pending.items.empty()) {
        const RecoveryScriptMetadata& meta = pending.items[0].metadata;
        in.network_id = meta.network_id;
        in.activation_id = meta.activation_id;
        in.recovery_profile_id = meta.recovery_profile_id;
        in.recovery_policy_id = meta.recovery_policy_id;
    }
    in.route_number = pending.route_number;
    in.route_rule_id = pending.route_rule_id;
    in.verifier_id = pending.verifier_id;
    in.items.reserve(pending.items.size());
    for (const RecoveryReleaseItem& item : pending.items) {
        RecoveryProofItem out;
        out.spent_outpoint = item.spent_outpoint;
        out.spent_amount = item.spent_amount;
        out.recovery_id = item.metadata.recovery_id;
        out.source_set_hash = item.metadata.source_set_hash;
        out.sources = item.sources;
        out.expected_commitment = item.expected_commitment;
        out.destination_spk = item.destination_spk;
        out.destination_amount = item.destination_amount;
        out.item_message = item.item_message;
        in.items.push_back(std::move(out));
    }
    in.tx_digest = pending.tx_digest;
    in.message = pending.verify_message;
    in.proof = std::span<const unsigned char>(pending.route_artifact);
    return in;
}

uint256 ComputeCertificateHash(const uint256& network_id,
                               const uint256& activation_id,
                               const uint256& recovery_profile_hash,
                               const RecoveryScriptMetadata& meta,
                               const uint256& spent_txid_wire,
                               uint32_t spent_vout,
                               const uint256& certificate_binding,
                               const std::vector<unsigned char>& first_output_spk,
                               int64_t first_output_amount,
                               const std::vector<unsigned char>& reserve_spk,
                               int64_t reserve_amount,
                               const uint256& tx_digest)
{
    std::vector<unsigned char> pre;
    const auto au256 = [&pre](const uint256& v) { pre.insert(pre.end(), v.begin(), v.end()); };
    const auto avec = [&pre](const std::vector<unsigned char>& v) {
        for (int i = 0; i < 4; ++i) pre.push_back((static_cast<uint32_t>(v.size()) >> (8 * i)) & 0xff);
        pre.insert(pre.end(), v.begin(), v.end());
    };
    const auto ai64 = [&pre](int64_t x) {
        const auto u = static_cast<uint64_t>(x);
        for (int i = 0; i < 8; ++i) pre.push_back((u >> (8 * i)) & 0xff);
    };
    au256(network_id);
    au256(activation_id);
    au256(recovery_profile_hash);
    au256(meta.recovery_id);
    au256(meta.source_set_hash);
    pre.push_back(static_cast<unsigned char>(meta.kind));
    avec(EncodeTemplateState(meta));
    au256(spent_txid_wire);
    for (int i = 0; i < 4; ++i) pre.push_back((spent_vout >> (8 * i)) & 0xff);
    au256(certificate_binding);
    avec(first_output_spk);
    ai64(first_output_amount);
    avec(reserve_spk);
    ai64(reserve_amount);
    au256(tx_digest);
    return ReleaseTaggedHash("PQRECOVERY/claim-certificate/v3", pre);
}

uint256 ComputeDestinationListHash(std::span<const CTxOut> outputs)
{
    std::vector<unsigned char> pre;
    pre.push_back(static_cast<unsigned char>(outputs.size()));
    for (size_t i = 0; i < outputs.size(); ++i) {
        if (i + 1 < outputs.size()) {
            const auto amount = static_cast<uint64_t>(outputs[i].nValue);
            for (int b = 0; b < 8; ++b) pre.push_back((amount >> (8 * b)) & 0xff);
        }
        const auto len = static_cast<uint32_t>(outputs[i].scriptPubKey.size());
        for (int b = 0; b < 4; ++b) pre.push_back((len >> (8 * b)) & 0xff);
        pre.insert(pre.end(), outputs[i].scriptPubKey.begin(), outputs[i].scriptPubKey.end());
    }
    return ReleaseTaggedHash("PQRECOVERY/destination-list/v1", pre);
}

uint256 ComputeAggregateReleaseMessage(const std::vector<RecoveryReleaseItem>& items)
{
    std::vector<unsigned char> pre;
    for (int i = 0; i < 4; ++i) pre.push_back((static_cast<uint32_t>(items.size()) >> (8 * i)) & 0xff);
    for (const RecoveryReleaseItem& item : items) {
        pre.insert(pre.end(), item.item_message.begin(), item.item_message.end());
    }
    return ReleaseTaggedHash("PQRECOVERY/aggregate-release/v1", pre);
}

bool CheckRecoveryReleaseStructure(const CTransaction& tx,
                                   const CCoinsViewCache& view,
                                   int height,
                                   const QSAVEProductionProfile& profile,
                                   const std::vector<uint32_t>& release_inputs,
                                   const std::vector<RecoveryCarrierPayload>& records,
                                   const std::vector<uint32_t>& record_vouts,
                                   TxValidationState& state,
                                   std::optional<PendingRecovery>& recovery_out,
                                   int64_t& cost_out,
                                   const CTransaction* proof_tx,
                                   const registered::LaneContext* registered,
                                   size_t n_fee_only)

{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    recovery_out = std::nullopt;

    // Every input must be a release input (no unrelated ordinary/fee-sponsor
    // inputs — the profile rejects composites). n items = n release inputs,
    // bounded by the profile ceiling.
    // (Or a release input followed by fee-only inputs, each of which
    // the caller has held to the rules of an ordinary spend with its own
    // factor. The release inputs are then inputs 0 .. n-1.)
    const size_t n = release_inputs.size();
    if (n == 0 || n + n_fee_only != tx.vin.size() || n > rec.max_release_items_per_tx) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::MALFORMED_QSAVE_RELEASE_WITNESS);
    }
    for (size_t k = 0; n_fee_only != 0 && k < n; ++k) {
        if (release_inputs[k] != k) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RELEASE_WITNESS, "fee-only inputs follow the recovery inputs");
        }
    }

    // Exactly one RELEASE record; any other kind alongside is a conflict.
    // ... and, when the factor travels as witness data (the paired proof
    // transaction), one RELEASE_ARTIFACT record holding it; the release record
    // in the outputs then has an empty artifact.
    const RecoveryCarrierPayload* release_payload = nullptr;
    const RecoveryCarrierPayload* artifact_payload = nullptr;
    for (const RecoveryCarrierPayload& p : records) {
        if (p.kind == RecordKind::RELEASE) {
            release_payload = &p;
        } else if (p.kind == RecordKind::RELEASE_ARTIFACT) {
            artifact_payload = &p;
        } else {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RECOVERY_RECORD);
        }
    }
    if (release_payload == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RELEASE_RECORD_MISSING);
    }
    std::optional<ReleaseRecord> release = DecodeReleaseRecord(release_payload->payload);
    if (!release.has_value() || release->items.size() != n) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    }
    // A release record too large for its OP_RETURN carriers travels in the
    // proof transaction's witness. Nothing the owner's
    // factor signs changes: the factor signs the release message, the message
    // holds the exact-transaction digest, and the digest holds the binding
    // hash of this record (ReleaseRecordBinding) whether the record is in the
    // outputs or in the witness. So a third party who swaps the record breaks
    // the factor, one who strips it leaves no release record, and the record
    // has one encoding: it is in the witness only when it does not fit the
    // outputs (ReadPairRecordWitness), it holds no artifact there (the
    // artifact is the RELEASE_ARTIFACT item), and its bytes are the encoding
    // of what they decode to.
    const bool record_in_witness = TravelsInWitness(profile, *release_payload);
    if (record_in_witness &&
        (!release->route_artifact.empty() || EncodeReleaseRecord(*release) != release_payload->payload)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::MALFORMED_QSAVE_RECOVERY_RECORD, "a witness-carried release record in another encoding");
    }
    if (artifact_payload != nullptr) {
        // One place for the factor, never two.
        if (!release->route_artifact.empty()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RECOVERY_RECORD, "artifact in the record and in the witness");
        }
        release->route_artifact = artifact_payload->payload;
    }

    // Aggregation (n > 1) is release-proved only (route 2); route 1 is
    // single-item.
    if (n > 1 && release->route_number != 2) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RELEASE_ROUTE_UNKNOWN);
    }

    // Verified change outputs occupy vout[0..n-1], one per item, in input
    // order; every other output must be a zero-value RELEASE carrier.
    if (tx.vout.size() < n) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    const bool pair_carrier_last = (artifact_payload != nullptr || record_in_witness || n_fee_only != 0) && profile.pair.has_value() && !tx.vout.empty() &&
                                   tx.vout.back().scriptPubKey == profile.pair->carrier_script;
    for (uint32_t vout = 0; vout < tx.vout.size(); ++vout) {
        const bool is_change = vout < n;
        const bool is_carrier =
            std::find(record_vouts.begin(), record_vouts.end(), vout) != record_vouts.end() ||
            (pair_carrier_last && vout + 1 == tx.vout.size());
        if (is_change) {
            if (is_carrier) { // a change slot must not also be a carrier
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
            }
            continue;
        }
        if (!is_carrier || tx.vout[vout].nValue != 0) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
        }
    }
    // Canonical carriers: one valid chunk split and push encoding,
    // and under the witness carrier the reserved carrier output last.
    if (!CheckRecordLayout(tx, profile, static_cast<uint32_t>(n), {release_payload, artifact_payload}, /*pair_output_required=*/n_fee_only != 0)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
    }

    // The exact-transaction digest, from the spent outputs of every
    // input: the release inputs and the fee-only inputs after them,
    // so the owner's factor signs which inputs pay the fee.
    std::vector<CTxOut> spent_outputs;
    spent_outputs.reserve(tx.vin.size());
    for (const CTxIn& in : tx.vin) {
        const Coin& c = view.AccessCoin(in.prevout);
        if (c.IsSpent()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        }
        spent_outputs.push_back(c.out);
    }
    const uint256 tx_digest = ComputeReleaseTxDigest(
        tx, spent_outputs, static_cast<uint32_t>(n), ReleaseRecordBinding(*release));

    PendingRecovery pending;
    pending.tx_digest = tx_digest;
    pending.items.reserve(n);
    int64_t total_released = 0;
    int64_t total_change = 0;

    for (size_t k = 0; k < n; ++k) {
        const uint32_t in_idx = release_inputs[k];

        // Witness grammar: owner = [0x01, script]. An empty selector is the
        // governance selector and is rejected on this path.
        const auto& stack = tx.vin[in_idx].scriptWitness.stack;
        if (stack.size() != 2) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        }
        if (stack[0].empty()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_CLAIM_CERTIFICATE_INVALID);
        }
        if (stack[0] != std::vector<unsigned char>{0x01}) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        }
        const std::optional<RecoveryScriptMetadata> meta =
            ParseRecoveryWitnessScript(stack[1], rec);
        if (!meta.has_value()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        }
        // The owner's own factor releases a held output (RECOVERY or RESERVE)
        // at any time. A pending or vetoed output is the owner's to take when
        // the profile says so (owner_beats_pending).
        // Every shipping profile says so (the loader refuses one
        // that does not); a test profile may have the switch off. The owner's
        // release spends the pending output, so the pool's release of it is
        // cancelled: its completion, a veto of it and a confirmation of a
        // veto have nothing to spend. The factor is checked in Phase B as
        // for any owner release, on either route; a spender without it is
        // refused there.
        if ((meta->kind == TemplateKind::PENDING || meta->kind == TemplateKind::VETOED) &&
            rec.control.owner_beats_pending != 1) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_PENDING_OWNER_PATH_DISABLED);
        }
        if (meta->network_id != profile.network_id ||
            meta->activation_id != profile.activation_id ||
            meta->recovery_profile_id != rec.recovery_profile_id ||
            meta->recovery_policy_id != rec.recovery_policy_id) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_UNKNOWN_PROFILE_VALUE);
        }

        // Ownership continuity from current-transaction data alone.
        const ReleaseItem& item = release->items[k];
        if (SourceSetHash(item.sources) != meta->source_set_hash) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RELEASE_SOURCE_UNCOVERED);
        }
        RecoveryRecord id_probe;
        id_probe.network_id = profile.network_id;
        id_probe.activation_id = profile.activation_id;
        id_probe.recovery_profile_id = rec.recovery_profile_id;
        id_probe.recovery_policy_id = rec.recovery_policy_id;
        id_probe.conditional_profile_hash = rec.conditional_profile_hash;
        id_probe.source_set_hash = meta->source_set_hash;
        id_probe.source_classification_hash = SourceClassificationHash(item.sources);
        id_probe.recovery_nonce = item.recovery_nonce;
        if (ComputeRecoveryId(id_probe) != meta->recovery_id) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_ID_MISMATCH);
        }

        // Owner timelock from the spent output's snapshotted creation height.
        const Coin& coin = view.AccessCoin(tx.vin[in_idx].prevout);
        if (coin.IsSpent()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        }
        const uint32_t creation_height = (coin.nHeight == QSAVE_MEMPOOL_COIN_HEIGHT)
                                             ? static_cast<uint32_t>(std::max(height, 0))
                                             : coin.nHeight;
        if (static_cast<uint64_t>(std::max(height, 0)) <
            static_cast<uint64_t>(creation_height) + rec.rapid_recovery_delay_blocks) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RELEASE_TIMELOCK);
        }

        const CTxOut& destination = tx.vout[k];
        // Destination-shape rule, owner branch.
        const DestinationShape shape = CheckReleaseDestinationShape(
            rec, destination.scriptPubKey, item.destination_witness_script);
        if (shape != DestinationShape::OK) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RELEASE_DESTINATION_INVALID,
                                 DestinationShapeName(shape));
        }
        const int64_t released = coin.out.nValue;
        if (destination.nValue < 0 || destination.nValue > released) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_FEE_EXCEEDED);
        }
        if (total_released > std::numeric_limits<int64_t>::max() - released ||
            total_change > std::numeric_limits<int64_t>::max() - destination.nValue) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_FEE_EXCEEDED);
        }
        total_released += released;
        total_change += destination.nValue;

        RecoveryReleaseItem out_item;
        out_item.release_input = in_idx;
        out_item.metadata = *meta;
        out_item.sources = item.sources;
        // No expected commitment here. The registered route's is filled in
        // below from the anchor index; the seed-proof route has none, which
        // is by design (route_iface.h).
        out_item.destination_spk.assign(destination.scriptPubKey.begin(),
                                        destination.scriptPubKey.end());
        out_item.destination_amount = destination.nValue;
        const COutPoint& spent = tx.vin[in_idx].prevout;
        out_item.spent_outpoint = spent;
        out_item.spent_amount = released;
        out_item.item_message = ComputeReleaseMessage(
            profile.network_id, profile.activation_id, *meta,
            spent.hash.ToUint256(), spent.n, out_item.destination_spk, out_item.destination_amount,
            tx_digest);
        pending.items.push_back(std::move(out_item));
    }

    // Whole-transaction fee caps (checked arithmetic) over the aggregate.
    const int64_t fee = total_released - total_change;
    if (fee < 0 || fee > rec.maximum_recovery_absolute_fee) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    const int64_t weight = RecoveryFeeWeight(tx, proof_tx);
    if (rec.maximum_recovery_fee_rate >
        std::numeric_limits<int64_t>::max() / std::max<int64_t>(weight, 1)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    if (fee > (weight * rec.maximum_recovery_fee_rate + 999) / 1000) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    if (n_fee_only != 0 && !CheckReleaseFeeOnlyValue(tx, view, rec, n, fee, weight)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FEE_EXCEEDED, "fee-only inputs");
    }

    // Route resolution (the shared route for every item).
    if (release->route_number < 1 || release->route_number > rec.routes.size()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RELEASE_ROUTE_UNKNOWN);
    }
    const QSAVERecoveryRouteConfig& route_cfg = rec.routes[release->route_number - 1];
    if (!route_cfg.enabled) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RELEASE_ROUTE_UNKNOWN);
    }
    // Dispatch on the profile's VERIFIER id.
    const IRecoveryProofVerifier* verifier = GetRecoveryProofVerifier(route_cfg.verifier_id);
    if (verifier == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RELEASE_ROUTE_UNKNOWN);
    }

    pending.route_number = release->route_number;
    pending.route_rule_id = route_cfg.route_rule_id;
    pending.verifier_id = route_cfg.verifier_id;
    pending.route_artifact = release->route_artifact;
    pending.aggregate = n > 1;
    pending.verify_message = pending.aggregate
                                 ? ComputeAggregateReleaseMessage(pending.items)
                                 : pending.items[0].item_message;

    // QSAVE integration (registered route): the one source of an expected
    // commitment in this tree. For a release through the registered route's
    // verifier, the commitment is that of the record at the head of the
    // artifact, if the anchor index holds it from before advance registration
    // ends and below this height. There is one artifact, so every item gets the same answer; the
    // verifier accepts one item only.
    if (registered != nullptr && registered->registry != nullptr &&
        route_cfg.verifier_id == registered::LaneReleaseVerifierId(registered->registry->hash)) {
        const uint256 expected = registered::ExpectedCommitmentForRelease(*registered, pending.route_artifact, height);
        for (RecoveryReleaseItem& item : pending.items) item.expected_commitment = expected;
    }

    if (!verifier->CheckStructure(BuildRecoveryProofInputs(pending))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RELEASE_PROOF_INVALID);
    }

    // The cost row. A release by seed proof is charged what a spend with the
    // same proof is charged: the row of the proof shape of the item's source
    // script (50,000,000 for the three 2^16 shapes, the Taproot row for a
    // Taproot source), so a block's releases and spends are held to one
    // ceiling by the work its proofs take. Any other route's release is
    // charged the recovery profile's flat row per item.
    int64_t release_cost = 0;
    if (route_cfg.verifier_id == SeedReleaseVerifierId()) {
        for (const RecoveryReleaseItem& item : pending.items) {
            // CheckStructure above admitted one item with one source.
            const std::optional<int64_t> row = item.sources.size() == 1
                ? SeedReleaseProofCost(profile, item.sources[0].script_pub_key)
                : std::nullopt;
            if (!row.has_value()) {
                // No seed proof exists for this source script: no proof can verify.
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_RELEASE_PROOF_INVALID);
            }
            if (release_cost > std::numeric_limits<int64_t>::max() - *row) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_CONSENSUS_COST_EXCEEDED);
            }
            release_cost += *row;
        }
    } else {
        if (rec.release_proof_cost_per_item >
            std::numeric_limits<int64_t>::max() / static_cast<int64_t>(n)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_CONSENSUS_COST_EXCEEDED);
        }
        release_cost = rec.release_proof_cost_per_item * static_cast<int64_t>(n);
    }
    // A witness-carried record is charged one unit for each byte, on top of
    // the row (at most MAX_WITNESS_RECORD_BYTES; the reader refused more).
    if (record_in_witness) {
        const int64_t record_bytes = static_cast<int64_t>(release_payload->payload.size());
        if (release_cost > std::numeric_limits<int64_t>::max() - record_bytes) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_CONSENSUS_COST_EXCEEDED);
        }
        release_cost += record_bytes;
    }
    if (cost_out > std::numeric_limits<int64_t>::max() - release_cost) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_CONSENSUS_COST_EXCEEDED);
    }
    cost_out += release_cost;
    recovery_out = std::move(pending);
    return true;
}

namespace {

//! The profile identity a template output must carry to be spent under `rec`.
bool SameProfile(const RecoveryScriptMetadata& meta, const QSAVEProductionProfile& profile,
                 const QSAVERecoveryProfile& rec)
{
    return meta.network_id == profile.network_id && meta.activation_id == profile.activation_id &&
           meta.recovery_profile_id == rec.recovery_profile_id &&
           meta.recovery_policy_id == rec.recovery_policy_id;
}

//! The creation height of a spent coin, with a mempool parent counted as
//! created at the candidate height.
uint32_t CreationHeight(const Coin& coin, int height)
{
    return coin.nHeight == QSAVE_MEMPOOL_COIN_HEIGHT ? static_cast<uint32_t>(std::max(height, 0)) : coin.nHeight;
}

uint256 Sha256Of(const CScript& script)
{
    uint256 h;
    CSHA256().Write(script.data(), script.size()).Finalize(h.begin());
    return h;
}

CScript TemplateSpk(const RecoveryScriptMetadata& meta, const QSAVERecoveryProfile& rec)
{
    return RecoveryScriptPubKey(BuildRecoveryWitnessScript(meta, rec));
}

} // namespace

bool CheckReleaseFeeOnlyValue(const CTransaction& tx,
                              const CCoinsViewCache& view,
                              const QSAVERecoveryProfile& rec,
                              size_t n_recovery_inputs,
                              int64_t recovery_fee,
                              int64_t weight)
{
    int64_t whole_fee = recovery_fee;
    if (whole_fee < 0) return false;
    for (size_t i = n_recovery_inputs; i < tx.vin.size(); ++i) {
        const Coin& c = view.AccessCoin(tx.vin[i].prevout);
        if (c.IsSpent() || c.out.nValue < 0) return false;
        if (whole_fee > std::numeric_limits<int64_t>::max() - c.out.nValue) return false;
        whole_fee += c.out.nValue; // no output takes any of it: the caller's output rules
    }
    if (whole_fee > rec.maximum_recovery_absolute_fee) return false;
    if (rec.maximum_recovery_fee_rate > std::numeric_limits<int64_t>::max() / std::max<int64_t>(weight, 1)) return false;
    return whole_fee <= (weight * rec.maximum_recovery_fee_rate + 999) / 1000;
}

bool CheckPoolBlockRate(const QSAVERecoveryProfile& rec, const PoolState* pool_state, int height,
                        const PoolBlockEffects& block_effects)
{
    const PoolControl& control = rec.control;
    if (control.rate_limit_sats == 0) return true;
    if (pool_state == nullptr) return false;
    int64_t total = pool_state->ReleasedInWindow(rec.recovery_profile_hash, control.rate_window_blocks, height);
    for (const PoolBlockEffects::Released& r : block_effects.released) {
        if (r.profile_hash != rec.recovery_profile_hash) continue;
        if (r.amount < 0 || total > std::numeric_limits<int64_t>::max() - r.amount) return false;
        total += r.amount;
    }
    return total <= control.rate_limit_sats;
}

bool CheckRecoveryGovernanceRelease(const CTransaction& tx,
                                    const CCoinsViewCache& view,
                                    int height,
                                    const QSAVEProductionProfile& profile,
                                    const std::vector<uint32_t>& release_inputs,
                                    const std::vector<RecoveryCarrierPayload>& records,
                                    const std::vector<uint32_t>& record_vouts,
                                    TxValidationState& state,
                                    std::optional<PendingRecovery>& recovery_out,
                                    int64_t& cost_out,
                                    const CTransaction* proof_tx,
                                    const PoolState* pool_state,
                                    size_t n_fee_only)
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const PoolControl& control = rec.control;
    recovery_out = std::nullopt;
    // Fail closed: a structure whose rules read the pool state cannot be
    // checked by a caller that has none.
    if (control.NeedsPoolState() && pool_state == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_POOL_STATE_MISSING);
    }
    const auto invalid = [&state](const char* reason, const char* debug = "") {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason, debug);
    };

    // One held input per release (batching of claims is not built).
    // It may be followed by fee-only inputs, each held by the caller to the
    // rules of an ordinary spend with its own factor; it is then input 0.
    if (release_inputs.size() != 1 || tx.vin.size() != 1 + n_fee_only) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID);
    const uint32_t in_idx = release_inputs[0];
    if (n_fee_only != 0 && in_idx != 0) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS, "fee-only inputs follow the recovery input");

    // Witness: [ level witness ..., <empty governance selector>, <script> ].
    const auto& stack = tx.vin[in_idx].scriptWitness.stack;
    if (stack.size() < 2) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);
    const std::vector<unsigned char>& witness_script = stack.back();
    if (!stack[stack.size() - 2].empty()) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);

    const std::optional<RecoveryScriptMetadata> meta = ParseRecoveryWitnessScript(witness_script, rec);
    if (!meta.has_value()) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);
    if (!SameProfile(*meta, profile, rec)) return invalid(errors::QSAVE_UNKNOWN_PROFILE_VALUE);
    if (meta->kind != TemplateKind::RECOVERY && meta->kind != TemplateKind::RESERVE) {
        return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS, "not a held output");
    }

    // Records: exactly one CLAIM_CERT and one POOL_AUTH. A certificate with no
    // authorization is the cracked-key case: classical signatures alone.
    const RecoveryCarrierPayload* cert_payload = nullptr;
    const RecoveryCarrierPayload* auth_payload = nullptr;
    const RecoveryCarrierPayload* removal_payload = nullptr;
    for (const RecoveryCarrierPayload& p : records) {
        if (p.kind == RecordKind::CLAIM_CERT) {
            cert_payload = &p;
        } else if (p.kind == RecordKind::POOL_AUTH) {
            auth_payload = &p;
        } else if (p.kind == RecordKind::REMOVAL) {
            removal_payload = &p;
        } else {
            return invalid(errors::MALFORMED_QSAVE_RECOVERY_RECORD);
        }
    }
    if (cert_payload == nullptr) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID);
    if (auth_payload == nullptr) return invalid(errors::QSAVE_POOL_AUTH_MISSING);
    // Recovered coins are held and not disposed of: the retired
    // public-good disposition is refused under its own reason.
    if (CertificateDeclaresRetiredDisposition(cert_payload->payload)) return invalid(errors::QSAVE_DISPOSITION_NOT_PERMITTED);
    const std::optional<ClaimCertificate> cert = DecodeClaimCertificate(cert_payload->payload);
    if (!cert.has_value()) return invalid(errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    // A certificate too large for its OP_RETURN carriers travels in the proof
    // transaction's witness. What the keyholders sign
    // does not change: the certificate hash holds the binding hash of the
    // whole certificate and the exact-transaction digest, which holds that
    // binding too. A third party who swaps the certificate breaks every
    // Profile S signature; it is in the witness only when it does not fit the
    // outputs, and its bytes are the encoding of what they decode to.
    const bool cert_in_witness = TravelsInWitness(profile, *cert_payload);
    if (cert_in_witness && EncodeClaimCertificate(*cert) != cert_payload->payload) {
        return invalid(errors::MALFORMED_QSAVE_RECOVERY_RECORD, "a witness-carried certificate in another encoding");
    }
    // The level: which groups, at which thresholds, and the delay.
    if (cert->level >= control.levels.size()) return invalid(errors::QSAVE_POOL_LEVEL_UNKNOWN);
    const PoolLevel& level = control.levels[cert->level];
    const std::optional<PoolAuth> auth = DecodePoolAuth(auth_payload->payload, control);
    if (!auth.has_value() || auth->purpose != PoolPurpose::RELEASE) return invalid(errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, "authorization record");

    // A RECOVERY output is released under a claim; a RESERVE output under a
    // finality certificate. Neither certificate works on the other kind.
    const bool finality = cert->cert_kind == CertKind::FINALITY;
    if (finality != (meta->kind == TemplateKind::RESERVE)) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "certificate kind");

    std::vector<std::vector<std::vector<unsigned char>>> signatures;
    const std::vector<std::vector<unsigned char>> below(stack.begin(), stack.end() - 2);
    if (!ReadGovernanceWitness(control, cert->level, below, signatures)) {
        return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS, "level witness");
    }
    // As many Profile S signatures as the level has classical ones. Whose they
    // must be is decided in Phase B from the classical signatures themselves.
    if (auth->signatures.size() != PoolLevelSignatureCount(control, cert->level)) {
        return invalid(errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, "signature count");
    }

    // Captured-veto fix A (PROVISIONAL): a release may leave veto holders out of
    // its pending output only by presenting a removal certificate for exactly
    // those holders. Without the fix, or for a level that pays at once, nobody
    // is left out and no certificate is carried.
    std::vector<RemovalCertificate> removals;
    size_t removal_signatures = 0;
    PoolBlockEffects effects;
    if (control.RemovalRecorded()) {
        // Recorded variant (PROVISIONAL): the holders a release leaves out are
        // exactly those whose removal is in force at this height, by the
        // node's own table; the release states nothing it can choose. A
        // release may also CARRY removals to be recorded. They take effect
        // for releases mined more than removal_effect_delay_blocks later and
        // never for this one.
        const uint16_t in_force = level.delay_blocks == 0
            ? 0 : pool_state->RemovalsInForce(rec.recovery_profile_hash, control.removal_effect_delay_blocks, height);
        if (cert->excluded_veto != in_force) {
            return invalid(errors::QSAVE_VETO_REMOVAL_INVALID, "the holders left out are not the holders whose removal is in force");
        }
        if (removal_payload != nullptr) {
            std::optional<std::vector<RemovalCertificate>> decoded = DecodeRemovals(removal_payload->payload, control);
            if (!decoded.has_value()) return invalid(errors::QSAVE_VETO_REMOVAL_INVALID, "removal record");
            const char* why = "";
            if (!CheckRecordedRemovalsStructure(control, *decoded, pool_state->RemovalsRecorded(rec.recovery_profile_hash, height),
                                                height, removal_signatures, why)) {
                return invalid(errors::QSAVE_VETO_REMOVAL_INVALID, why);
            }
            removals = std::move(*decoded);
            for (const RemovalCertificate& c : removals) {
                effects.removals.push_back({rec.recovery_profile_hash, c.holder,
                                            static_cast<uint8_t>(control.veto_holders.size()), control.min_veto_holders});
            }
        }
    } else if (cert->excluded_veto != 0 || removal_payload != nullptr) {
        if (removal_payload == nullptr) return invalid(errors::QSAVE_VETO_REMOVAL_INVALID, "veto holders left out with no removal certificate");
        if (level.delay_blocks == 0) return invalid(errors::QSAVE_VETO_REMOVAL_INVALID, "a removal on a level with no pending output");
        std::optional<std::vector<RemovalCertificate>> decoded = DecodeRemovals(removal_payload->payload, control);
        if (!decoded.has_value()) return invalid(errors::QSAVE_VETO_REMOVAL_INVALID, "removal record");
        const char* why = "";
        if (!CheckRemovalsStructure(control, *decoded, cert->excluded_veto, height, removal_signatures, why)) {
            return invalid(errors::QSAVE_VETO_REMOVAL_INVALID, why);
        }
        removals = std::move(*decoded);
    }

    // Ownership continuity: recompute recovery_id from the certificate's
    // source package against the spent script.
    if (SourceSetHash(cert->sources) != meta->source_set_hash) return invalid(errors::QSAVE_RELEASE_SOURCE_UNCOVERED);
    RecoveryRecord id_probe;
    id_probe.network_id = profile.network_id;
    id_probe.activation_id = profile.activation_id;
    id_probe.recovery_profile_id = rec.recovery_profile_id;
    id_probe.recovery_policy_id = rec.recovery_policy_id;
    id_probe.conditional_profile_hash = rec.conditional_profile_hash;
    id_probe.source_set_hash = meta->source_set_hash;
    id_probe.source_classification_hash = SourceClassificationHash(cert->sources);
    id_probe.recovery_nonce = cert->recovery_nonce;
    if (ComputeRecoveryId(id_probe) != meta->recovery_id) return invalid(errors::QSAVE_RECOVERY_ID_MISMATCH);

    // Evidence-class policy row. A reserve keeps the class it was made under.
    const QSAVERecoveryPolicyRow* row = nullptr;
    for (const QSAVERecoveryPolicyRow& r : rec.policy_table) {
        if (r.evidence_class == cert->evidence_class) { row = &r; break; }
    }
    if (row == nullptr) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "evidence class");
    if (finality && cert->evidence_class != meta->state.evidence_class) {
        return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "reserve evidence class");
    }

    const Coin& coin = view.AccessCoin(tx.vin[in_idx].prevout);
    if (coin.IsSpent()) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);
    const int64_t released = coin.out.nValue;

    // Amounts.
    if (cert->claimant_amount < 0 || cert->reserve_amount < 0 || cert->destination_amount < 0 ||
        cert->destination_amount > cert->claimant_amount) {
        return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "amounts");
    }
    const bool has_reserve = !finality || cert->disposition == Disposition::CONTINUED_RESERVE;
    if (!has_reserve && cert->reserve_amount != 0) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "reserve amount");
    if (!finality) {
        const int64_t max_provisional = (released / 10000) * row->provisional_release_bps +
                                        ((released % 10000) * row->provisional_release_bps) / 10000;
        const int64_t min_reserve = (released / 10000) * row->reserve_bps +
                                    ((released % 10000) * row->reserve_bps) / 10000;
        if (cert->claimant_amount > max_provisional || cert->reserve_amount < min_reserve) {
            return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "policy schedule");
        }
    }
    if (cert->reserve_amount > released || cert->claimant_amount > released - cert->reserve_amount) {
        return invalid(errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    // Both recovery fee caps, as on the owner's path and on a veto: the
    // absolute cap and the fee-rate cap (ceiling of weight * rate / 1000).
    const int64_t fee = released - cert->claimant_amount - cert->reserve_amount;
    const int64_t weight = RecoveryFeeWeight(tx, proof_tx);
    if (fee < 0 || fee > rec.maximum_recovery_absolute_fee ||
        rec.maximum_recovery_fee_rate > std::numeric_limits<int64_t>::max() / std::max<int64_t>(weight, 1) ||
        fee > (weight * rec.maximum_recovery_fee_rate + 999) / 1000) {
        return invalid(errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    if (n_fee_only != 0 && !CheckReleaseFeeOnlyValue(tx, view, rec, 1, fee, weight)) {
        return invalid(errors::QSAVE_RECOVERY_FEE_EXCEEDED, "fee-only inputs");
    }

    // Outputs. With no delay: the destination (a version 4 certificate: each
    // destination of its list, in order), then the reserve output. With a
    // delay: ONE output, the pending output, holding every part.
    const bool delayed = level.delay_blocks != 0;
    const bool list = cert->certificate_version == CLAIM_CERT_VERSION_LIST;
    // The destinations as outputs, in the certificate's order (one, for a
    // version 3 certificate).
    std::vector<CTxOut> destinations;
    if (list) {
        // A destination list: every destination receives something, no two
        // are the same script, and the amounts add up to destination_amount
        // exactly. Nothing is divided or rounded here or later: each amount
        // is the keyholders' own figure, and the fee is what is left.
        int64_t sum = 0;
        for (const ClaimDestination& d : cert->destinations) {
            if (d.amount <= 0) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "a destination that receives nothing");
            if (d.amount > released - sum) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "destination list sum");
            sum += d.amount;
            CTxOut out(d.amount, CScript(d.script.begin(), d.script.end()));
            for (const CTxOut& earlier : destinations) {
                if (earlier.scriptPubKey == out.scriptPubKey) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "a destination listed twice");
            }
            const DestinationShape shape = CheckReleaseDestinationShape(rec, out.scriptPubKey, d.witness_script);
            if (shape != DestinationShape::OK) {
                return invalid(errors::QSAVE_RELEASE_DESTINATION_INVALID, DestinationShapeName(shape));
            }
            destinations.push_back(std::move(out));
        }
        if (sum != cert->destination_amount) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "destination list sum");
        // Under the lapse rule (fix C) the fee of a veto that lapses comes out
        // of what the destinations receive, and with a list it comes out of
        // the LAST destination's amount (ComputeDestinationListHash). A veto
        // fee is at most the absolute fee cap, so a last amount above the cap
        // can always be paid after a veto; one at or below it could be taken
        // whole by a veto's fee and the release could then never complete.
        if (delayed && control.LapseUnlessConfirmed() &&
            cert->destinations.back().amount <= rec.maximum_recovery_absolute_fee) {
            return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "the last destination must receive more than the largest fee a veto may take");
        }
    } else {
        CTxOut out(cert->destination_amount, CScript(cert->claimant_script.begin(), cert->claimant_script.end()));
        // Destination-shape rule, wherever the destination is paid.
        const DestinationShape shape = CheckReleaseDestinationShape(rec, out.scriptPubKey, cert->claimant_witness_script);
        if (shape != DestinationShape::OK) {
            return invalid(errors::QSAVE_RELEASE_DESTINATION_INVALID, DestinationShapeName(shape));
        }
        destinations.push_back(std::move(out));
    }
    const uint32_t n_destinations = static_cast<uint32_t>(destinations.size());
    const uint32_t n_plain = delayed ? 1 : n_destinations + (has_reserve ? 1 : 0);
    if (tx.vout.size() < n_plain) return invalid(errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    for (const uint32_t cv : record_vouts) {
        if (cv < n_plain) return invalid(errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    const CScript& destination = destinations[0].scriptPubKey;
    if (!list && tx.vout[0].nValue != cert->claimant_amount + (delayed ? cert->reserve_amount : 0)) {
        return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "vout[0] amount");
    }
    if (list && delayed && tx.vout[0].nValue != cert->claimant_amount + cert->reserve_amount) {
        return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "vout[0] amount");
    }
    if (!delayed) {
        // Paid at once: the destination itself, for the full amount (a list:
        // each destination, for its own amount, in the list's order).
        if (cert->destination_amount != cert->claimant_amount) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "destination amount");
        if (!list && tx.vout[0].scriptPubKey != destination) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "vout[0] script");
        for (uint32_t i = 0; list && i < n_destinations; ++i) {
            if (tx.vout[i].nValue != destinations[i].nValue) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "destination output amount");
            if (tx.vout[i].scriptPubKey != destinations[i].scriptPubKey) return invalid(errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "destination output script");
        }
    } else {
        // A level with a delay MUST pay the pending output of this instance;
        // there is no way for such a level to pay a destination directly.
        // The fee of the completing transaction is fixed here and capped.
        if (cert->claimant_amount - cert->destination_amount > rec.maximum_recovery_absolute_fee) {
            return invalid(errors::QSAVE_RECOVERY_FEE_EXCEEDED, "completion fee");
        }
        const RecoveryScriptMetadata pending = PendingMetadata(*meta, cert->level,
                                                               list ? ComputeDestinationListHash(destinations) : Sha256Of(destination),
                                                               cert->destination_amount, cert->claim_hash,
                                                               cert->excluded_veto, cert->reserve_amount, cert->evidence_class, list);
        if (tx.vout[0].scriptPubKey != TemplateSpk(pending, rec)) return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "vout[0] is not the pending output");
    }
    if (has_reserve && !delayed) {
        // The reserve stays in the same instance, as a RESERVE output that
        // records the class and the claim it was retained under.
        const RecoveryScriptMetadata reserve = ReserveMetadata(*meta, cert->evidence_class, cert->claim_hash);
        const CTxOut& reserve_out = tx.vout[n_destinations];
        if (reserve_out.nValue != cert->reserve_amount || reserve_out.scriptPubKey != TemplateSpk(reserve, rec)) {
            return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "vout[1] is not the reserve output");
        }
    }
    // Then the two records' carriers, each in its one canonical encoding, and
    // nothing else.
    // Under the witness carrier the authorization and any removal are in the
    // proof transaction, and the last output is the reserved carrier output.
    if (!CheckRecordLayout(tx, profile, n_plain, {cert_payload, auth_payload, removal_payload})) {
        return invalid(errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
    }

    // Timelock from the spent output's snapshotted creation height: the
    // challenge period of the class (a claim), or its reserve period.
    const uint32_t wait = finality ? row->reserve_blocks : row->challenge_blocks;
    if (static_cast<uint64_t>(std::max(height, 0)) < static_cast<uint64_t>(CreationHeight(coin, height)) + wait) {
        return invalid(errors::QSAVE_RELEASE_TIMELOCK);
    }

    PendingRecovery pending;
    pending.governance = true;
    pending.pool_action = PendingRecovery::PoolAction::RELEASE;
    pending.pool_level = cert->level;
    RecoveryReleaseItem item;
    item.release_input = in_idx;
    item.spent_outpoint = tx.vin[in_idx].prevout;
    item.spent_amount = released;
    item.metadata = *meta;
    item.sources = cert->sources;
    // (A list: the first destination's script and the sum. Nothing reads these
    // two fields of a release on evidence; the outputs are bound through the
    // exact-transaction digest below.)
    item.destination_spk.assign(destination.begin(), destination.end());
    item.destination_amount = cert->destination_amount;
    pending.items.push_back(std::move(item));
    const COutPoint& spent = tx.vin[in_idx].prevout;
    const std::vector<unsigned char> first_spk(tx.vout[0].scriptPubKey.begin(), tx.vout[0].scriptPubKey.end());
    // The reserve output is the last plain output when there is one (vout[1]
    // for one destination, vout[k] for a list of k).
    const std::vector<unsigned char> reserve_spk = (has_reserve && !delayed)
        ? std::vector<unsigned char>(tx.vout[n_plain - 1].scriptPubKey.begin(), tx.vout[n_plain - 1].scriptPubKey.end())
        : std::vector<unsigned char>{};
    // The exact-transaction digest: the certificate hash, and so
    // every Profile S signature over it, commits to this one transaction.
    const uint256 binding = ClaimCertificateBinding(*cert);
    // (Over every input, so the keyholders sign which inputs pay the
    // fee. With no fee-only input this is the one spent output, as before.)
    std::vector<CTxOut> spent_all{coin.out};
    for (size_t i = 1; i < tx.vin.size(); ++i) {
        const Coin& extra = view.AccessCoin(tx.vin[i].prevout);
        if (extra.IsSpent()) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        spent_all.push_back(extra.out);
    }
    pending.tx_digest = ComputeReleaseTxDigest(tx, spent_all, n_plain, binding);
    pending.cert_hash = ComputeCertificateHash(
        profile.network_id, profile.activation_id, rec.recovery_profile_hash, *meta,
        spent.hash.ToUint256(), spent.n, binding, first_spk, tx.vout[0].nValue,
        reserve_spk, cert->reserve_amount, pending.tx_digest);
    pending.pool_message = pending.cert_hash;
    pending.pool_auth = *auth;
    pending.classical.push_back({in_idx, witness_script, std::move(signatures)});
    pending.removals = std::move(removals);
    // Rate limit (PROVISIONAL): a level that pays at once takes value out of
    // the pool here; a level with a delay does so when it is completed.
    if (control.rate_limit_sats != 0 && !delayed) {
        const int64_t leaving = released - (has_reserve ? cert->reserve_amount : 0);
        effects.released.push_back({rec.recovery_profile_hash, leaving});
        if (!CheckPoolBlockRate(rec, pool_state, height, effects)) return invalid(errors::QSAVE_POOL_RATE_LIMIT);
    }
    // A delayed release whose completion alone would be over the limit could
    // be made pending and then never completed: it is refused here. The
    // completion is charged the pending output less its reserve, which is the
    // certificate's claimant_amount (CheckPoolCompletion).
    if (control.rate_limit_sats != 0 && delayed && cert->claimant_amount > control.rate_limit_sats) {
        return invalid(errors::QSAVE_POOL_RATE_LIMIT, "a delayed release over the limit could never complete");
    }
    pending.effects = std::move(effects);
    pending.network_id = profile.network_id;
    pending.activation_id = profile.activation_id;
    pending.recovery_profile_hash = rec.recovery_profile_hash;

    // Cost: the governance row plus every Profile S verification (the
    // release's own and those of any removal certificate), charged before any
    // hashing.
    cost_out += rec.governance_release_cost +
                static_cast<int64_t>(auth->signatures.size() + removal_signatures) * control.pq_entry.verify_cost;
    // A witness-carried certificate is charged one unit for each byte (at
    // most MAX_WITNESS_RECORD_BYTES; the reader refused more).
    if (cert_in_witness) cost_out += static_cast<int64_t>(cert_payload->payload.size());
    recovery_out = std::move(pending);
    return true;
}

bool CheckPoolCompletion(const CTransaction& tx,
                         const CCoinsViewCache& view,
                         int height,
                         const QSAVEProductionProfile& profile,
                         const std::vector<uint32_t>& release_inputs,
                         TxValidationState& state,
                         std::optional<PendingRecovery>& recovery_out,
                         int64_t& cost_out,
                         const PoolState* pool_state)
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const PoolControl& control = rec.control;
    recovery_out = std::nullopt;
    if (control.rate_limit_sats != 0 && pool_state == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_POOL_STATE_MISSING);
    }
    int64_t leaving_total = 0;
    const auto invalid = [&state](const char* reason, const char* debug = "") {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason, debug);
    };
    const size_t n = release_inputs.size();
    if (n == 0 || n != tx.vin.size() || n > rec.max_release_items_per_tx) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);
    // The outputs are fixed by the inputs: nothing else, no change, no data,
    // no carrier.
    PendingRecovery pending;
    pending.governance = true;
    pending.pool_action = PendingRecovery::PoolAction::COMPLETE;
    size_t next_out = 0;
    for (size_t k = 0; k < n; ++k) {
        const uint32_t in_idx = release_inputs[k];
        const auto& stack = tx.vin[in_idx].scriptWitness.stack;
        if (stack.size() != 2 || stack[0] != std::vector<unsigned char>{0x01}) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        const std::optional<RecoveryScriptMetadata> meta = ParseRecoveryWitnessScript(stack[1], rec);
        if (!meta.has_value()) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        if (!SameProfile(*meta, profile, rec)) return invalid(errors::QSAVE_UNKNOWN_PROFILE_VALUE);
        if (meta->kind != TemplateKind::PENDING && meta->kind != TemplateKind::VETOED) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);
        if (meta->state.level >= control.levels.size()) return invalid(errors::QSAVE_POOL_LEVEL_UNKNOWN);
        const Coin& coin = view.AccessCoin(tx.vin[in_idx].prevout);
        if (coin.IsSpent()) return invalid(errors::MALFORMED_QSAVE_RELEASE_WITNESS);

        // The delay. A release cannot be completed one block early.
        const uint64_t delay = control.levels[meta->state.level].delay_blocks;
        uint64_t final_height;
        if (meta->kind == TemplateKind::PENDING) {
            final_height = static_cast<uint64_t>(CreationHeight(coin, height)) + delay;
        } else {
            // A vetoed output exists only under fix C. Its veto lapses, and it
            // can never become final earlier than the release would have.
            if (!control.LapseUnlessConfirmed()) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "vetoed output without the lapse rule");
            final_height = std::max(static_cast<uint64_t>(meta->state.pending_height) + delay,
                                    static_cast<uint64_t>(CreationHeight(coin, height)) + control.veto_confirm_blocks);
        }
        if (static_cast<uint64_t>(std::max(height, 0)) < final_height) return invalid(errors::QSAVE_RELEASE_TIMELOCK);

        // Exactly the destination and the amount the keyholders signed.
        if (next_out >= tx.vout.size()) return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "output count");
        const CTxOut& out = tx.vout[next_out];
        if (!meta->state.destination_list) {
            ++next_out;
            if (Sha256Of(out.scriptPubKey) != meta->state.destination_hash || out.nValue != meta->state.destination_amount) {
                return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "destination or amount");
            }
        } else {
            // A destination list: the next k outputs are the k destinations
            // the keyholders signed, in their order. The state does not hold
            // k; the list hash commits it, so k is the one count (if any)
            // under which the next outputs open the hash. That fixes every
            // script and every amount but the last; the last amount is fixed
            // by the sum, which must be the state's destination_amount to the
            // satoshi (after a veto that lapsed: the sum less that veto's
            // fee, so the last destination is the one that paid it).
            size_t k = 0;
            for (size_t c = MIN_CLAIM_DESTINATIONS; c <= MAX_CLAIM_DESTINATIONS && next_out + c <= tx.vout.size(); ++c) {
                if (ComputeDestinationListHash(std::span<const CTxOut>(tx.vout).subspan(next_out, c)) == meta->state.destination_hash) {
                    k = c;
                    break;
                }
            }
            if (k == 0) return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "destination list");
            int64_t sum = 0;
            for (size_t i = 0; i < k; ++i) {
                const int64_t v = tx.vout[next_out + i].nValue;
                if (v <= 0 || v > coin.out.nValue - sum) return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "destination list amounts");
                sum += v;
            }
            if (sum != meta->state.destination_amount) return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "destination list amounts");
            next_out += k;
        }
        // Then the reserve, as a RESERVE output of the same instance.
        if (meta->state.reserve_amount < 0 || meta->state.destination_amount < 0 ||
            meta->state.reserve_amount > coin.out.nValue ||
            meta->state.destination_amount > coin.out.nValue - meta->state.reserve_amount) {
            return invalid(errors::QSAVE_RECOVERY_FEE_EXCEEDED);
        }
        if (meta->state.reserve_amount != 0) {
            if (next_out >= tx.vout.size()) return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "reserve output missing");
            const CTxOut& reserve_out = tx.vout[next_out++];
            const RecoveryScriptMetadata reserve = ReserveMetadata(*meta, meta->state.reserve_class, meta->state.claim_hash);
            if (reserve_out.nValue != meta->state.reserve_amount || reserve_out.scriptPubKey != TemplateSpk(reserve, rec)) {
                return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "reserve output");
            }
        }

        RecoveryReleaseItem item;
        item.release_input = in_idx;
        item.spent_outpoint = tx.vin[in_idx].prevout;
        item.spent_amount = coin.out.nValue;
        item.metadata = *meta;
        item.destination_spk.assign(out.scriptPubKey.begin(), out.scriptPubKey.end());
        item.destination_amount = meta->state.destination_amount;
        pending.items.push_back(std::move(item));
        // What leaves the pool: everything but the reserve (bounded above).
        leaving_total += coin.out.nValue - meta->state.reserve_amount;
    }
    if (next_out != tx.vout.size()) return invalid(errors::QSAVE_PENDING_OUTPUT_INVALID, "output count");
    // Rate limit (PROVISIONAL): a completion is where a delayed release leaves.
    if (control.rate_limit_sats != 0) {
        pending.effects.released.push_back({rec.recovery_profile_hash, leaving_total});
        if (!CheckPoolBlockRate(rec, pool_state, height, pending.effects)) return invalid(errors::QSAVE_POOL_RATE_LIMIT);
    }
    cost_out += rec.entry_record_cost;
    recovery_out = std::move(pending);
    return true;
}

bool CheckPoolVeto(const CTransaction& tx,
                   const CCoinsViewCache& view,
                   int height,
                   const QSAVEProductionProfile& profile,
                   const std::vector<uint32_t>& release_inputs,
                   const std::vector<RecoveryCarrierPayload>& records,
                   const std::vector<uint32_t>& record_vouts,
                   TxValidationState& state,
                   std::optional<PendingRecovery>& recovery_out,
                   int64_t& cost_out,
                   const CTransaction* proof_tx)
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const PoolControl& control = rec.control;
    recovery_out = std::nullopt;
    const auto invalid = [&state](const char* reason, const char* debug = "") {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason, debug);
    };
    const size_t n = release_inputs.size();
    if (n == 0 || n != tx.vin.size() || n > rec.max_release_items_per_tx) return invalid(errors::QSAVE_VETO_RECORD_INVALID);

    const RecoveryCarrierPayload* veto_payload = nullptr;
    const RecoveryCarrierPayload* auth_payload = nullptr;
    for (const RecoveryCarrierPayload& p : records) {
        if (p.kind == RecordKind::VETO) {
            veto_payload = &p;
        } else if (p.kind == RecordKind::POOL_AUTH) {
            auth_payload = &p;
        } else {
            return invalid(errors::MALFORMED_QSAVE_RECOVERY_RECORD);
        }
    }
    if (veto_payload == nullptr) return invalid(errors::QSAVE_VETO_RECORD_INVALID);
    // A veto with the classical signature and nothing else: a cracked veto
    // key must not be able to block a release.
    if (auth_payload == nullptr) return invalid(errors::QSAVE_POOL_AUTH_MISSING);
    const std::optional<VetoRecord> veto = DecodeVetoRecord(veto_payload->payload);
    if (!veto.has_value()) return invalid(errors::QSAVE_VETO_RECORD_INVALID);
    const bool confirm = veto->action == 2;
    const PoolPurpose purpose = confirm ? PoolPurpose::VETO_CONFIRM : PoolPurpose::VETO;
    const std::optional<PoolAuth> auth = DecodePoolAuth(auth_payload->payload, control);
    // Option B (PROVISIONAL): a veto names two holders and carries the
    // signatures of both. Without it a veto names one.
    const bool two = veto->holder2 != 0xff;
    if (two != control.TwoHolderVeto()) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, two ? "a second holder without the two-holder rule" : "the two-holder rule needs a second holder");
    const size_t n_sigs = two ? 2 : 1;
    if (!auth.has_value() || auth->purpose != purpose || auth->signatures.size() != n_sigs) return invalid(errors::QSAVE_VETO_AUTH_INVALID, "authorization record");
    if (veto->holder >= control.veto_holders.size()) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "unknown holder");
    if (two && (veto->holder2 >= control.veto_holders.size() || veto->holder2 <= veto->holder)) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "second holder");
    if (confirm && !control.LapseUnlessConfirmed()) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "confirmation without the lapse rule");

    // Outputs: one per input, then the two records' carriers, nothing else.
    if (tx.vout.size() < n) return invalid(errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, "output count");
    for (const uint32_t cv : record_vouts) {
        if (cv < n) return invalid(errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, "carrier in an output slot");
    }
    if (!CheckRecordLayout(tx, profile, static_cast<uint32_t>(n), {veto_payload, auth_payload})) {
        return invalid(errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
    }

    PendingRecovery pending;
    pending.governance = true;
    pending.pool_action = PendingRecovery::PoolAction::VETO;
    pending.veto_holder = veto->holder;
    pending.veto_holder2 = veto->holder2;
    std::vector<CTxOut> spent_outputs;
    int64_t total_in = 0, total_out = 0;
    std::optional<uint16_t> excluded;
    for (size_t k = 0; k < n; ++k) {
        const uint32_t in_idx = release_inputs[k];
        // Witness: [ <empty dummy>, <one signature (two under option B)>, <empty selector>, <script> ].
        const auto& stack = tx.vin[in_idx].scriptWitness.stack;
        if (stack.size() != 3 + n_sigs || !stack[0].empty() || !stack[1 + n_sigs].empty()) return invalid(errors::QSAVE_VETO_RECORD_INVALID, "witness shape");
        std::vector<std::vector<unsigned char>> classical_sigs;
        for (size_t s = 0; s < n_sigs; ++s) {
            if (stack[1 + s].empty() || stack[1 + s].back() != 0x01 /*SIGHASH_ALL*/) return invalid(errors::QSAVE_VETO_RECORD_INVALID, "signature type");
            classical_sigs.push_back(stack[1 + s]);
        }
        const std::vector<unsigned char>& witness_script = stack[2 + n_sigs];
        const std::optional<RecoveryScriptMetadata> meta = ParseRecoveryWitnessScript(witness_script, rec);
        if (!meta.has_value()) return invalid(errors::QSAVE_VETO_RECORD_INVALID, "script");
        if (!SameProfile(*meta, profile, rec)) return invalid(errors::QSAVE_UNKNOWN_PROFILE_VALUE);
        if (meta->state.level >= control.levels.size()) return invalid(errors::QSAVE_POOL_LEVEL_UNKNOWN);
        // A holder the release removed (fix A) cannot veto it: that holder's
        // key is not in this output's veto limb. One veto transaction covers
        // outputs with one set of remaining holders.
        if ((meta->state.excluded_veto >> veto->holder) & 1) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "a holder this release removed");
        if (excluded.has_value() && *excluded != meta->state.excluded_veto) return invalid(errors::QSAVE_VETO_RECORD_INVALID, "outputs with different remaining holders");
        excluded = meta->state.excluded_veto;
        const Coin& coin = view.AccessCoin(tx.vin[in_idx].prevout);
        if (coin.IsSpent()) return invalid(errors::QSAVE_VETO_RECORD_INVALID);
        const uint64_t now = static_cast<uint64_t>(std::max(height, 0));
        const uint64_t delay = control.levels[meta->state.level].delay_blocks;

        RecoveryScriptMetadata expected;
        if (!confirm) {
            // A veto spends a PENDING output, before its delay ends.
            if (meta->kind != TemplateKind::PENDING) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "not a pending output");
            if (now >= static_cast<uint64_t>(CreationHeight(coin, height)) + delay) return invalid(errors::QSAVE_VETO_TOO_LATE);
            if (control.LapseUnlessConfirmed()) {
                // Fix C: the first veto pays a VETOED output that records the
                // pending output's height and who vetoed. The height must be
                // a mined one: a pending output still in the mempool has none.
                if (coin.nHeight == QSAVE_MEMPOOL_COIN_HEIGHT) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "pending output not yet mined");
                expected = *meta;
                expected.kind = TemplateKind::VETOED;
                expected.state.pending_height = coin.nHeight;
                expected.state.veto_holder = veto->holder;
                // The veto's fee comes out of the destination's amount. The
                // pending output was made to hold exactly the destination's
                // amount, the reserve and the completion fee; a vetoed output
                // that kept the same amounts and held less could never be
                // completed after the veto lapsed, and one veto holder could
                // freeze a coin for ever by paying a fee. So the vetoed output
                // commits the destination's amount LESS the fee this veto
                // took, and a veto that would take more than that amount is
                // refused.
                const int64_t veto_fee = coin.out.nValue - tx.vout[k].nValue;
                if (veto_fee < 0 || veto_fee > meta->state.destination_amount) return invalid(errors::QSAVE_RECOVERY_FEE_EXCEEDED, "a veto fee above the amount the destination was to receive");
                expected.state.destination_amount = meta->state.destination_amount - veto_fee;
            } else {
                expected = OriginMetadata(*meta);
            }
        } else {
            // A confirmation spends a VETOED output, by a DIFFERENT holder,
            // before the veto lapses.
            if (meta->kind != TemplateKind::VETOED) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "not a vetoed output");
            if (meta->state.veto_holder == veto->holder) return invalid(errors::QSAVE_VETO_HOLDER_INVALID, "confirmation by the holder who vetoed");
            const uint64_t lapse = std::max(static_cast<uint64_t>(meta->state.pending_height) + delay,
                                            static_cast<uint64_t>(CreationHeight(coin, height)) + control.veto_confirm_blocks);
            if (now >= lapse) return invalid(errors::QSAVE_VETO_TOO_LATE);
            expected = OriginMetadata(*meta);
        }

        // A veto can only send the coin back: exactly the output it came
        // from, or (fix C, first step) the vetoed form of this same output.
        const CTxOut& out = tx.vout[k];
        if (out.scriptPubKey != TemplateSpk(expected, rec)) return invalid(errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY);
        if (out.nValue < 0 || out.nValue > coin.out.nValue) return invalid(errors::QSAVE_RECOVERY_FEE_EXCEEDED);
        total_in += coin.out.nValue;
        total_out += out.nValue;

        spent_outputs.push_back(coin.out);
        RecoveryReleaseItem item;
        item.release_input = in_idx;
        item.spent_outpoint = tx.vin[in_idx].prevout;
        item.spent_amount = coin.out.nValue;
        item.metadata = *meta;
        item.destination_spk.assign(out.scriptPubKey.begin(), out.scriptPubKey.end());
        item.destination_amount = out.nValue;
        pending.items.push_back(std::move(item));
        pending.classical.push_back({in_idx, witness_script, {classical_sigs}});
    }
    // Both recovery fee caps: a veto cannot spend the coin on fees.
    const int64_t fee = total_in - total_out;
    const int64_t weight = RecoveryFeeWeight(tx, proof_tx);
    if (fee < 0 || fee > rec.maximum_recovery_absolute_fee ||
        rec.maximum_recovery_fee_rate > std::numeric_limits<int64_t>::max() / std::max<int64_t>(weight, 1) ||
        fee > (weight * rec.maximum_recovery_fee_rate + 999) / 1000) {
        return invalid(errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }

    pending.tx_digest = ComputeReleaseTxDigest(tx, spent_outputs, static_cast<uint32_t>(n), VetoRecordBinding(*veto));
    pending.pool_message = ComputeVetoMessage(profile.network_id, profile.activation_id, rec.recovery_profile_hash,
                                              purpose, veto->holder, pending.tx_digest);
    pending.pool_auth = *auth;
    pending.excluded_veto = excluded.value_or(0);
    cost_out += rec.governance_release_cost + static_cast<int64_t>(n_sigs) * control.pq_entry.verify_cost;
    recovery_out = std::move(pending);
    return true;
}

bool VerifyPoolAction(const PendingRecovery& pending,
                      const CTransaction& tx,
                      const std::vector<CTxOut>& spent_outputs,
                      const QSAVERecoveryProfile& rec,
                      TxValidationState& state)
{
    const PoolControl& control = rec.control;
    using PoolAction = PendingRecovery::PoolAction;
    if (pending.pool_action == PoolAction::COMPLETE) return true; // nothing is signed
    const bool release = pending.pool_action == PoolAction::RELEASE;
    if (!release && pending.pool_action != PoolAction::VETO) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_PROOF_INVALID);
    }
    const char* const reject = release ? errors::QSAVE_CLAIM_PQ_QUORUM_MISSING : errors::QSAVE_VETO_AUTH_INVALID;
    const auto invalid = [&state, reject](const char* debug) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reject, debug);
    };

    // Which holders signed classically. The node works this out; nobody states it.
    std::vector<PoolSigner> required;
    if (release) {
        if (pending.classical.size() != 1 || pending.pool_level >= control.levels.size()) return invalid("job shape");
        const PoolLevel& level = control.levels[pending.pool_level];
        const PendingRecovery::ClassicalWitness& w = pending.classical[0];
        if (w.signatures.size() != level.groups.size()) return invalid("job shape");
        for (size_t k = 0; k < level.groups.size(); ++k) {
            const PoolGroup& group = control.groups[level.groups[k]];
            std::vector<CPubKey> keys;
            for (const PoolMember& m : group.members) keys.push_back(m.classical);
            std::vector<uint8_t> positions;
            if (w.signatures[k].size() != group.threshold ||
                !IdentifyClassicalSigners(tx, w.input, spent_outputs, w.witness_script, keys, w.signatures[k], positions) ||
                positions.size() != group.threshold) {
                return invalid("classical signatures do not identify the group's signers");
            }
            for (uint8_t p : positions) required.push_back(PoolSigner{level.groups[k], p});
        }
    } else {
        if (pending.veto_holder >= control.veto_holders.size() || pending.classical.empty()) return invalid("job shape");
        // The keys in these outputs' veto limb: the holders not removed.
        std::vector<CPubKey> keys;
        std::vector<uint8_t> indexes;
        RemainingVetoHolders(control, pending.excluded_veto, keys, indexes);
        // Every input is vetoed by the holder (under option B, the two
        // holders) the record names.
        const bool two = pending.veto_holder2 != 0xff;
        if (two != control.TwoHolderVeto()) return invalid("job shape");
        if (two && (pending.veto_holder2 >= control.veto_holders.size() || pending.veto_holder2 <= pending.veto_holder)) return invalid("job shape");
        const size_t n_sigs = two ? 2 : 1;
        for (const PendingRecovery::ClassicalWitness& w : pending.classical) {
            std::vector<uint8_t> positions;
            if (w.signatures.size() != 1 || w.signatures[0].size() != n_sigs ||
                !IdentifyClassicalSigners(tx, w.input, spent_outputs, w.witness_script, keys, w.signatures[0], positions) ||
                positions.size() != n_sigs || indexes[positions[0]] != pending.veto_holder ||
                (two && indexes[positions[1]] != pending.veto_holder2)) {
                return invalid("the classical signature is not the named holder's");
            }
        }
        required.push_back(PoolSigner{POOL_ROLE_VETO, pending.veto_holder});
        if (two) required.push_back(PoolSigner{POOL_ROLE_VETO, pending.veto_holder2});
    }

    const IPoolAuthVerifier* verifier = GetPoolAuthVerifier(rec.pq_quorum_verifier_id);
    if (verifier == nullptr) return invalid("no verifier for pq_quorum_verifier_id");
    const char* why = "";
    if (!verifier->Verify(control, pending.pool_auth, required, pending.pool_message, why)) return invalid(why);
    // Removal certificates a release presents (fix A): every signature of
    // every certificate, by the same parameter set.
    if (!pending.removals.empty() &&
        !VerifyRemovals(control, pending.removals, pending.network_id, pending.activation_id, pending.recovery_profile_hash, why)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_VETO_REMOVAL_INVALID, why);
    }
    return true;
}

} // namespace recovery
} // namespace QSAVE
