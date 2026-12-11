// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: fuzz the normalized transaction view, shared transaction hashes, and
// per-input qsave_message computation. These run over an
// attacker-influenced transaction plus the Phase-A spent-output snapshot in the
// consensus path; they must never crash or out-of-bounds read (notably for
// claims whose input_index is out of range), and must be deterministic.

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <consensus/qsave/message.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <vector>

using namespace QSAVE;

namespace {

std::vector<unsigned char> ConsumeSpendMagic(FuzzedDataProvider& provider)
{
    const std::vector<uint8_t> m = provider.ConsumeBytes<uint8_t>(QSAVE_SPEND_MAGIC_BYTES);
    std::vector<unsigned char> magic(m.begin(), m.end());
    magic.resize(QSAVE_SPEND_MAGIC_BYTES, 0);
    return magic;
}

QSAVEClaim ConsumeClaim(FuzzedDataProvider& provider)
{
    QSAVEClaim claim;
    claim.input_index = provider.ConsumeIntegral<uint32_t>();
    claim.prevout = COutPoint(Txid::FromUint256(ConsumeUInt256(provider)),
                              provider.ConsumeIntegral<uint32_t>());
    claim.prevout_script_type = static_cast<PrevoutScriptType>(provider.ConsumeIntegral<uint8_t>());
    claim.auth_mode = static_cast<AuthMode>(provider.ConsumeIntegral<uint8_t>());
    claim.commitment_id = ConsumeUInt256(provider);
    claim.policy_id = ConsumeUInt256(provider);
    claim.proof_descriptor_index = provider.ConsumeIntegral<uint32_t>();
    claim.aggregate_claim_index = provider.ConsumeIntegral<uint32_t>();
    claim.claim_metadata_hash = ConsumeUInt256(provider);
    return claim;
}

} // namespace

FUZZ_TARGET(qsave_message)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    const std::vector<unsigned char> spend_magic = ConsumeSpendMagic(provider);
    const uint16_t proof_system_id = provider.ConsumeIntegral<uint16_t>();
    const uint16_t bundle_version = provider.ConsumeIntegral<uint16_t>();
    const uint256 activation_id = ConsumeUInt256(provider);
    const uint256 network_id = ConsumeUInt256(provider);
    const uint256 consensus_domain = ConsumeUInt256(provider);
    const AggregationMode aggregation_mode =
        static_cast<AggregationMode>(provider.ConsumeIntegral<uint8_t>());
    const SpendTxidBinding txid_binding =
        provider.ConsumeBool() ? SpendTxidBinding::BOUND : SpendTxidBinding::NOT_BOUND;

    QSAVEBindingHeader binding_header;
    binding_header.claims_root = ConsumeUInt256(provider);
    binding_header.proof_descriptor_root = ConsumeUInt256(provider);
    binding_header.metadata_hash = ConsumeUInt256(provider);
    binding_header.binding_flags = provider.ConsumeIntegral<uint32_t>();

    QSAVETransportHeader transport_header;
    transport_header.binding_header_hash = ConsumeUInt256(provider);
    transport_header.proof_payload_count = provider.ConsumeIntegral<uint16_t>();
    transport_header.expected_proof_payload_lengths_hash = ConsumeUInt256(provider);
    transport_header.carrier_chunk_count = provider.ConsumeIntegral<uint16_t>();
    transport_header.carrier_chunk_layout_hash = ConsumeUInt256(provider);

    // Build a transaction with some inputs and outputs (some QSAVE carriers).
    CMutableTransaction mtx;
    mtx.version = provider.ConsumeIntegral<int32_t>();
    mtx.nLockTime = provider.ConsumeIntegral<uint32_t>();

    const int num_inputs = provider.ConsumeIntegralInRange<int>(0, 10);
    std::vector<CTxOut> spent_outputs;
    for (int i = 0; i < num_inputs; ++i) {
        CTxIn in;
        in.prevout = COutPoint(Txid::FromUint256(ConsumeUInt256(provider)),
                               provider.ConsumeIntegral<uint32_t>());
        in.nSequence = provider.ConsumeIntegral<uint32_t>();
        mtx.vin.push_back(std::move(in));

        // Phase-A snapshot CTxOut for this input.
        CTxOut spent;
        spent.nValue = provider.ConsumeIntegral<int64_t>();
        spent.scriptPubKey = ConsumeScript(provider);
        spent_outputs.push_back(std::move(spent));
    }

    const int num_outputs = provider.ConsumeIntegralInRange<int>(0, 10);
    for (int i = 0; i < num_outputs; ++i) {
        CTxOut out;
        if (provider.ConsumeBool()) {
            // QSAVE spend carrier: zero value, OP_RETURN <magic || tail>.
            out.nValue = 0;
            std::vector<unsigned char> payload = spend_magic;
            const std::vector<uint8_t> tail =
                provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 32));
            payload.insert(payload.end(), tail.begin(), tail.end());
            out.scriptPubKey = CScript() << OP_RETURN << payload;
        } else {
            out.nValue = provider.ConsumeIntegral<int64_t>();
            out.scriptPubKey = ConsumeScript(provider);
        }
        mtx.vout.push_back(std::move(out));
    }

    const CTransaction tx{mtx};

    // --- Build the normalized view (must never crash). ---
    const QSAVETransactionView view = BuildQSAVETransactionView(
        tx, proof_system_id, activation_id, binding_header, transport_header, spend_magic);
    assert(view.vin.size() == tx.vin.size());
    assert(view.vout.size() == tx.vout.size());

    // --- Shared transaction hashes: deterministic for the same inputs. ---
    const QSAVESharedTxHashes shared_a =
        ComputeQSAVESharedTxHashes(view, tx, spent_outputs, txid_binding);
    const QSAVESharedTxHashes shared_b =
        ComputeQSAVESharedTxHashes(view, tx, spent_outputs, txid_binding);
    assert(shared_a.qsave_tx_view_hash == shared_b.qsave_tx_view_hash);
    assert(shared_a.hash_prevouts == shared_b.hash_prevouts);
    assert(shared_a.hash_amounts == shared_b.hash_amounts);
    assert(shared_a.hash_scriptpubkeys == shared_b.hash_scriptpubkeys);
    assert(shared_a.hash_sequences == shared_b.hash_sequences);
    assert(shared_a.hash_non_qsave_outputs == shared_b.hash_non_qsave_outputs);
    assert(shared_a.hash_qsave_carrier_headers == shared_b.hash_qsave_carrier_headers);

    // --- Claims (input_index deliberately unconstrained to exercise the OOB
    // guard in ComputeQSAVEMessages). ---
    std::vector<QSAVEClaim> claims;
    const int num_claims = provider.ConsumeIntegralInRange<int>(0, 8);
    for (int i = 0; i < num_claims; ++i) {
        claims.push_back(ConsumeClaim(provider));
    }

    // --- Batch message computation: total over arbitrary claims, deterministic. ---
    const std::vector<uint256> messages_a = ComputeQSAVEMessages(
        view, tx, spent_outputs, claims, consensus_domain, network_id, activation_id,
        bundle_version, proof_system_id, aggregation_mode, txid_binding);
    assert(messages_a.size() == claims.size());

    const std::vector<uint256> messages_b = ComputeQSAVEMessages(
        view, tx, spent_outputs, claims, consensus_domain, network_id, activation_id,
        bundle_version, proof_system_id, aggregation_mode, txid_binding);
    assert(messages_a == messages_b);

    // --- Single-claim overload vs batch (enabled by the explicit
    // input_sequence parameter): for an IN-RANGE claim, the single-claim message
    // computed with the matching view input's spent output + sequence MUST equal
    // the batch result for that claim — a true single-vs-batch differential. For
    // an OOB claim we mirror the batch path's defensive inputs (empty CTxOut +
    // SEQUENCE_FINAL) and assert equality with its defensive output too. ---
    if (!claims.empty()) {
        const QSAVEClaim& claim = claims.front();
        const size_t idx = static_cast<size_t>(claim.input_index);
        const bool in_range = idx < view.vin.size() && idx < spent_outputs.size();
        const CTxOut spent = in_range ? spent_outputs[idx] : CTxOut{};
        const uint32_t seq = in_range ? view.vin[idx].sequence : CTxIn::SEQUENCE_FINAL;
        const uint256 m1 = ComputeQSAVEMessage(shared_a, consensus_domain, network_id,
                                               activation_id, bundle_version, proof_system_id,
                                               aggregation_mode, claim, spent, seq);
        const uint256 m2 = ComputeQSAVEMessage(shared_a, consensus_domain, network_id,
                                               activation_id, bundle_version, proof_system_id,
                                               aggregation_mode, claim, spent, seq);
        assert(m1 == m2);                 // determinism
        assert(m1 == messages_a.front()); // single-claim == batch (differential)
    }
}
