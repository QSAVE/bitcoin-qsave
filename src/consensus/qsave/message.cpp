// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: normalized transaction view, shared transaction hashes, and per-input
// qsave_message computation (the QSAVE protocol specification, "Normalized Transaction View", "Shared
// Transaction Hashes", "Per-Input QSAVE Message"). Modeled structurally on
// SignatureHashSchnorr (src/script/interpreter.cpp): a single HashWriter primed
// with a tagged-hash domain, fields fed in canonical order, finalized with
// GetSHA256().
//
// All spent amounts / scriptPubKeys come from the std::vector<CTxOut> SNAPSHOT
// taken in Phase A, never from the live UTXO view.

#include <consensus/qsave/message.h>

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <util/check.h> // Assume

#include <algorithm>
#include <cstddef>

namespace QSAVE {

namespace {

// QSAVE: An output is a QSAVE spend carrier iff it is an OP_RETURN data carrier
// whose concatenated push deserializes to a qsave_spend_chunk carrying the
// profile `spend_magic` (the QSAVE protocol specification, "Spend Carrier Output"). This MUST use the
// exact same recognition as ExtractQSAVECarriers (carrier.cpp), otherwise the
// normalized-view substitution disagrees with the consensus carrier set — a
// "first push == bare magic" check would never match the real framing
// (OP_RETURN <serialize(chunk)>, where magic is an inner length-prefixed field),
// so carriers would be folded into the view as normal outputs and proof bytes
// would leak into qsave_tx_view_hash. Delegate to the single shared recognizer.
bool IsQSAVESpendCarrierOutput(const CTxOut& out, const std::vector<unsigned char>& spend_magic)
{
    return IsQSAVECarrierOutput(out, spend_magic);
}

// QSAVE: Build the single qsave_carrier_header that the normalized view
// substitutes for every QSAVE spend-carrier output of this transaction. All
// carrier chunks share one logical bundle, so the header is identical across
// carriers; it is derived from the parsed proof_system_id / activation_id and
// the binding/transport header hashes (the QSAVE protocol specification, "Carrier Header").
// QSAVE: the header built here feeds ONLY hash_qsave_carrier_
// headers, which is NOT folded into the v1 consensus qsave_message (see
// SharedTxHashes). `version` is therefore fixed at the v1 bundle version (1);
// it is part of that non-consensus hash, not the consensus message. If a future
// The QSAVE protocol specification binds carrier headers, pass the real bundle.version here.
qsave_carrier_header BuildCarrierHeader(uint16_t proof_system_id,
                                        const uint256& activation_id,
                                        const QSAVEBindingHeader& binding_header,
                                        const QSAVETransportHeader& transport_header,
                                        const std::vector<unsigned char>& spend_magic)
{
    qsave_carrier_header header;
    header.magic = spend_magic;
    header.version = 1; // v1 bundle version (see note above)
    header.proof_system_id = proof_system_id;
    header.activation_id = activation_id;
    header.binding_header_hash = BindingHeaderHash(binding_header);
    header.transport_header_hash = TransportHeaderHash(transport_header);
    return header;
}

// QSAVE: Core per-input message hasher (the QSAVE protocol specification, "Per-Input QSAVE Message"). Takes
// the input_sequence explicitly because it is a property of the spending input,
// not of the QSAVEClaim. ComputeQSAVEMessages sources it from the matching view
// input; the public single-claim ComputeQSAVEMessage derives it from the claim
// against the view internally (see below).
uint256 ComputeQSAVEMessageImpl(const QSAVESharedTxHashes& shared,
                                const uint256& consensus_domain,
                                const uint256& network_id,
                                const uint256& activation_id,
                                uint16_t bundle_version,
                                uint16_t proof_system_id,
                                AggregationMode aggregation_mode,
                                const QSAVEClaim& claim,
                                const CTxOut& spent_output,
                                uint32_t input_sequence)
{
    // qsave_message = TaggedHash("QSAVE/v1/spend", <fields in the QSAVE protocol specification order>).
    HashWriter ss{TaggedHash("QSAVE/v1/spend")};

    // Domain / bundle-level fields.
    ss << consensus_domain;
    ss << network_id;
    ss << activation_id;
    ss << bundle_version;
    ss << proof_system_id;
    ss << static_cast<uint8_t>(aggregation_mode);

    // Shared transaction hashes (computed once per tx, reused per input).
    // QSAVE: the qsave_message must NOT commit the carrier headers.
    // It bound them two ways — directly via hash_qsave_carrier_headers, and
    // indirectly via qsave_tx_view_hash (which substituted the carrier_header for
    // each carrier output). Both fed binding_header_hash / transport_header_hash
    // (and the variable-length proof length) back into the per-input message, whose
    // QsaveMessagesRoot is folded into the descriptor's proof_public_inputs_hash —
    // a fixed-point cycle that made a valid bundle unconstructible. We therefore
    // drop hash_qsave_carrier_headers here, and qsave_tx_view_hash now EXCLUDES
    // carrier outputs entirely (see ComputeQSAVESharedTxHashes). The carrier
    // headers remain consensus-bound independently by ValidateCarrierLayout
    // (recompute-and-compare of binding/transport header hashes + carrier layout
    // against the on-wire chunks), so no tamper-evidence is lost.
    ss << shared.qsave_tx_view_hash;
    ss << shared.hash_prevouts;
    ss << shared.hash_amounts;
    ss << shared.hash_scriptpubkeys;
    ss << shared.hash_sequences;
    ss << shared.hash_non_qsave_outputs;
    // Under the paired carrier, the
    // spend's txid. It commits to every input's scriptSig, so a legacy spend
    // whose scriptSig is changed by anyone (S complement, re-encoded pushes)
    // has no valid factor. The witness is not bound (the wtxid is not).
    if (shared.spend_txid.has_value()) {
        ss << *shared.spend_txid;
    }

    // Per-input fields (the QSAVE protocol specification order):
    //   input_index || prevout_txid || prevout_vout || prevout_amount ||
    //   prevout_scriptPubKey || input_sequence || prevout_script_type ||
    //   auth_mode || commitment_id || policy_id || proof_descriptor_index ||
    //   aggregate_claim_index || claim_metadata_hash
    ss << claim.input_index;
    ss << claim.prevout.hash;        // prevout_txid
    ss << claim.prevout.n;           // prevout_vout
    ss << spent_output.nValue;       // prevout_amount
    ss << spent_output.scriptPubKey; // prevout_scriptPubKey (CompactSize byte string)
    ss << input_sequence;
    ss << static_cast<uint8_t>(claim.prevout_script_type);
    ss << static_cast<uint8_t>(claim.auth_mode);
    ss << claim.commitment_id;
    ss << claim.policy_id;
    ss << claim.proof_descriptor_index;
    ss << claim.aggregate_claim_index;
    ss << claim.claim_metadata_hash;

    return ss.GetSHA256();
}

} // namespace

QSAVETransactionView BuildQSAVETransactionView(const CTransaction& tx,
                                               uint16_t proof_system_id,
                                               const uint256& activation_id,
                                               const QSAVEBindingHeader& binding_header,
                                               const QSAVETransportHeader& transport_header,
                                               const std::vector<unsigned char>& spend_magic)
{
    QSAVETransactionView view;
    view.version = tx.version;
    view.lock_time = tx.nLockTime;

    // Inputs: prevout + sequence; scriptSig and witness are blanked by
    // construction (the QSAVE protocol specification, "Normalized Transaction View"; ViewInput omits them).
    view.vin.reserve(tx.vin.size());
    for (const CTxIn& txin : tx.vin) {
        QSAVETransactionView::ViewInput vin;
        vin.prevout = txin.prevout;
        vin.sequence = txin.nSequence;
        view.vin.push_back(std::move(vin));
    }

    // The substituted carrier header is identical for every carrier output.
    const qsave_carrier_header carrier_header =
        BuildCarrierHeader(proof_system_id, activation_id, binding_header, transport_header, spend_magic);

    // Outputs: QSAVE spend carriers -> { value: 0, scriptPubKey: encode(carrier
    // header) }; all other outputs pass through unchanged.
    view.vout.reserve(tx.vout.size());
    for (const CTxOut& txout : tx.vout) {
        QSAVETransactionView::ViewOutput vout;
        if (IsQSAVESpendCarrierOutput(txout, spend_magic)) {
            vout.value = 0;
            DataStream encoded;
            encoded << carrier_header;
            vout.script_pub_key.assign(UCharCast(encoded.data()),
                                       UCharCast(encoded.data()) + encoded.size());
            vout.is_qsave_carrier = true;
            view.carrier_headers.push_back(carrier_header);
        } else {
            vout.value = txout.nValue;
            vout.script_pub_key.assign(txout.scriptPubKey.begin(), txout.scriptPubKey.end());
            vout.is_qsave_carrier = false;
        }
        view.vout.push_back(std::move(vout));
    }

    return view;
}

SpendTxidBinding SpendTxidBindingForCarrier(CarrierKind carrier_kind)
{
    return carrier_kind == CarrierKind::PAIRED_PROOF_TX ? SpendTxidBinding::BOUND : SpendTxidBinding::NOT_BOUND;
}

QSAVESharedTxHashes ComputeQSAVESharedTxHashes(const QSAVETransactionView& view,
                                               const CTransaction& tx,
                                               const std::vector<CTxOut>& spent_outputs,
                                               SpendTxidBinding txid_binding)
{
    // CONTRACT: `spent_outputs` MUST be one CTxOut per tx.vin, in vin
    // order (the QSAVE protocol specification shared hashes cover EVERY spent output). hash_prevouts /
    // hash_sequences iterate tx.vin while hash_amounts / hash_scriptpubkeys iterate
    // spent_outputs — a size mismatch would silently hash inconsistent input sets.
    // All in-tree callers snapshot via SnapshotAllSpentOutputs (vin-sized); this
    // assumption is asserted here so a future misaligned caller fails loudly in
    // debug builds rather than producing a divergent consensus preimage.
    Assume(spent_outputs.size() == tx.vin.size());
    QSAVESharedTxHashes shared;

    // qsave_tx_view_hash = TaggedHash("QSAVE/v1/tx-view", canonical_encode(view)).
    // The view is encoded as: version || lock_time ||
    //   CompactSize(|vin|) || for each vin: prevout || sequence ||
    //   CompactSize(|non-carrier vout|) || for each NON-CARRIER vout:
    //   value || scriptPubKey(byte string).
    //
    // QSAVE: carrier outputs are EXCLUDED entirely — both their
    // bytes AND their count. A literal "skip in the loop" while still writing
    // CompactSize(view.vout.size()) would leak the carrier COUNT (== carrier
    // chunk count, which scales with the variable-length proof size) back into the
    // message, recreating the proof-length fixed-point cycle. So the count prefix
    // is the number of NON-carrier outputs (mirrors hash_non_qsave_outputs, which
    // already skips carriers). Carrier outputs are bound separately by
    // ValidateCarrierLayout; the proof is bound via the descriptor PPIH / Cx.
    {
        HashWriter ss{TaggedHash("QSAVE/v1/tx-view")};
        ss << view.version;
        ss << view.lock_time;
        WriteCompactSize(ss, view.vin.size());
        for (const auto& vin : view.vin) {
            ss << vin.prevout;
            ss << vin.sequence;
        }
        size_t non_carrier_count = 0;
        for (const auto& vout : view.vout) {
            if (!vout.is_qsave_carrier) ++non_carrier_count;
        }
        WriteCompactSize(ss, non_carrier_count);
        for (const auto& vout : view.vout) {
            if (vout.is_qsave_carrier) continue;
            ss << vout.value;
            ss << vout.script_pub_key; // CompactSize length + raw bytes (canonical byte string)
        }
        shared.qsave_tx_view_hash = ss.GetSHA256();
    }

    // hash_prevouts = TaggedHash("QSAVE/v1/prevouts", all input prevouts).
    {
        HashWriter ss{TaggedHash("QSAVE/v1/prevouts")};
        for (const CTxIn& txin : tx.vin) {
            ss << txin.prevout;
        }
        shared.hash_prevouts = ss.GetSHA256();
    }

    // hash_amounts = TaggedHash("QSAVE/v1/amounts", all spent output amounts).
    // Amounts come from the Phase-A snapshot, in input order.
    {
        HashWriter ss{TaggedHash("QSAVE/v1/amounts")};
        for (const CTxOut& prevout : spent_outputs) {
            ss << prevout.nValue;
        }
        shared.hash_amounts = ss.GetSHA256();
    }

    // hash_scriptpubkeys = TaggedHash("QSAVE/v1/scriptpubkeys",
    //   all spent output scriptPubKeys). From the snapshot, in input order.
    {
        HashWriter ss{TaggedHash("QSAVE/v1/scriptpubkeys")};
        for (const CTxOut& prevout : spent_outputs) {
            ss << prevout.scriptPubKey; // CompactSize length + raw bytes
        }
        shared.hash_scriptpubkeys = ss.GetSHA256();
    }

    // hash_sequences = TaggedHash("QSAVE/v1/sequences", all input sequences).
    {
        HashWriter ss{TaggedHash("QSAVE/v1/sequences")};
        for (const CTxIn& txin : tx.vin) {
            ss << txin.nSequence;
        }
        shared.hash_sequences = ss.GetSHA256();
    }

    // hash_non_qsave_outputs = TaggedHash("QSAVE/v1/non-qsave-outputs",
    //   all non-QSAVE-spend-carrier outputs). Each is canonically encoded as
    //   value (int64 LE) || scriptPubKey (CompactSize byte string).
    {
        HashWriter ss{TaggedHash("QSAVE/v1/non-qsave-outputs")};
        for (const auto& vout : view.vout) {
            if (vout.is_qsave_carrier) continue;
            ss << vout.value;
            ss << vout.script_pub_key;
        }
        shared.hash_non_qsave_outputs = ss.GetSHA256();
    }

    // hash_qsave_carrier_headers = TaggedHash("QSAVE/v1/carrier-headers",
    //   all QSAVE spend carrier headers), in vout order.
    {
        HashWriter ss{TaggedHash("QSAVE/v1/carrier-headers")};
        for (const qsave_carrier_header& header : view.carrier_headers) {
            ss << header; // canonical_encode(qsave_carrier_header)
        }
        shared.hash_qsave_carrier_headers = ss.GetSHA256();
    }

    if (txid_binding == SpendTxidBinding::BOUND) {
        shared.spend_txid = tx.GetHash().ToUint256();
    }

    return shared;
}

uint256 ComputeQSAVEMessage(const QSAVESharedTxHashes& shared,
                            const uint256& consensus_domain,
                            const uint256& network_id,
                            const uint256& activation_id,
                            uint16_t bundle_version,
                            uint16_t proof_system_id,
                            AggregationMode aggregation_mode,
                            const QSAVEClaim& claim,
                            const CTxOut& spent_output,
                            uint32_t input_sequence)
{
    // QSAVE: the QSAVE protocol specification per-input message binds input_sequence (a property
    // of the spending input, NOT carried on QSAVEClaim). The batch entry point
    // ComputeQSAVEMessages sources it from the matching view input; this single-claim
    // overload now takes it EXPLICITLY rather than silently substituting
    // CTxIn::SEQUENCE_FINAL — that hidden default would have produced a different
    // message preimage than the consensus path for any non-final input. Consensus
    // callers MUST still use ComputeQSAVEMessages (which resolves the sequence per
    // input); this overload is a single-claim helper for tests/fuzz.
    return ComputeQSAVEMessageImpl(shared, consensus_domain, network_id, activation_id,
                                   bundle_version, proof_system_id, aggregation_mode,
                                   claim, spent_output, input_sequence);
}

std::vector<uint256> ComputeQSAVEMessages(const QSAVETransactionView& view,
                                          const CTransaction& tx,
                                          const std::vector<CTxOut>& spent_outputs,
                                          const std::vector<QSAVEClaim>& claims,
                                          const uint256& consensus_domain,
                                          const uint256& network_id,
                                          const uint256& activation_id,
                                          uint16_t bundle_version,
                                          uint16_t proof_system_id,
                                          AggregationMode aggregation_mode,
                                          SpendTxidBinding txid_binding)
{
    const QSAVESharedTxHashes shared = ComputeQSAVESharedTxHashes(view, tx, spent_outputs, txid_binding);

    std::vector<uint256> messages;
    messages.reserve(claims.size());
    for (const QSAVEClaim& claim : claims) {
        // Resolve the per-input fields against this claim's input_index using the
        // normalized view (input_sequence) and the Phase-A snapshot (spent
        // amount/scriptPubKey). These are validated to be in range elsewhere in
        // Phase A; we guard here defensively (consensus code must not OOB-read).
        const size_t idx = static_cast<size_t>(claim.input_index);
        if (idx >= view.vin.size() || idx >= spent_outputs.size()) {
            // A claim whose input_index is out of range is a malformed bundle;
            // Phase A rejects this before Phase B. Bind a deterministic empty
            // CTxOut + final sequence so this never silently produces a valid
            // message for an OOB claim.
            const CTxOut empty_output{};
            messages.push_back(ComputeQSAVEMessageImpl(shared, consensus_domain, network_id,
                                                       activation_id, bundle_version,
                                                       proof_system_id, aggregation_mode, claim,
                                                       empty_output, CTxIn::SEQUENCE_FINAL));
            continue;
        }
        const uint32_t input_sequence = view.vin[idx].sequence;
        messages.push_back(ComputeQSAVEMessageImpl(shared, consensus_domain, network_id,
                                                   activation_id, bundle_version, proof_system_id,
                                                   aggregation_mode, claim, spent_outputs[idx],
                                                   input_sequence));
    }
    return messages;
}

} // namespace QSAVE
