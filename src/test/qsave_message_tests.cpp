// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for the per-input qsave_message (the per-input message, the
// normalized transaction view and the shared transaction hashes). Asserts the message is deterministic, and that the consensus-relevant
// fields are bound (output value/"fee", input sequence, locktime change the
// message) while the proof-excluded fields are NOT (scriptSig and witness are
// blanked by the normalized view, so mutating them must leave the message
// unchanged).

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <consensus/qsave/message.h>

#include <primitives/transaction.h>
#include <script/script.h>
#include <test/data/qsave/p2wpkh_hd_root.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <span>
#include <vector>

using namespace QSAVE;

BOOST_FIXTURE_TEST_SUITE(qsave_message_tests, BasicTestingSetup)

namespace {

//! A small deterministic test fixture: a 2-input, 2-output transaction with one
//! in-scope claim on input 0, plus the spent-output snapshot and the profile
//! domain constants the message binds. All values are fixed so the message is
//! reproducible across runs.
struct MessageFixture {
    CMutableTransaction mtx;
    std::vector<CTxOut> spent_outputs; // one per tx input, in input order
    std::vector<QSAVEClaim> claims;    // claim order (sorted by input_index)

    uint256 consensus_domain;
    uint256 network_id;
    uint256 activation_id;
    uint16_t bundle_version{1};
    uint16_t proof_system_id{7};
    AggregationMode aggregation_mode{AggregationMode::PER_TRANSACTION};
    std::vector<unsigned char> spend_magic;

    MessageFixture()
    {
        consensus_domain = uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, 0x11)}};
        network_id = uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, 0x22)}};
        activation_id = uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, 0x33)}};
        spend_magic.assign(QSAVE_SPEND_MAGIC_BYTES, 0x44);

        mtx.version = 2;
        mtx.nLockTime = 500000;

        mtx.vin.resize(2);
        mtx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, 0xa1)}}), 0};
        mtx.vin[0].nSequence = 0xfffffffe;
        mtx.vin[0].scriptSig = CScript() << OP_1; // proof-excluded
        mtx.vin[1].prevout = COutPoint{Txid::FromUint256(uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, 0xa2)}}), 1};
        mtx.vin[1].nSequence = 0xffffffff;

        mtx.vout.resize(2);
        mtx.vout[0].nValue = 90000;
        mtx.vout[0].scriptPubKey = CScript() << OP_DUP << OP_HASH160
            << std::vector<unsigned char>(20, 0x55) << OP_EQUALVERIFY << OP_CHECKSIG;
        mtx.vout[1].nValue = 9000;
        mtx.vout[1].scriptPubKey = CScript() << OP_TRUE;

        // Spent outputs (Phase-A snapshot), one per input.
        spent_outputs.resize(2);
        spent_outputs[0].nValue = 100000;
        spent_outputs[0].scriptPubKey = CScript() << OP_DUP << OP_HASH160
            << std::vector<unsigned char>(20, 0x66) << OP_EQUALVERIFY << OP_CHECKSIG;
        spent_outputs[1].nValue = 50000;
        spent_outputs[1].scriptPubKey = CScript() << OP_TRUE;

        // One in-scope claim covering input 0.
        QSAVEClaim claim;
        claim.input_index = 0;
        claim.prevout = mtx.vin[0].prevout;
        claim.prevout_script_type = PrevoutScriptType::P2PKH;
        claim.auth_mode = AuthMode::HD_WALLET_ROOT;
        claim.commitment_id = uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, 0x77)}};
        claim.policy_id = uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, 0x88)}};
        claim.proof_descriptor_index = 0;
        claim.aggregate_claim_index = 0;
        claim.claim_metadata_hash = uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, 0x99)}};
        claims.push_back(claim);
    }

    //! Compute the per-claim messages over the current fixture state via the real
    //! consensus path (ComputeQSAVEMessages, which builds the view + shared hashes
    //! from the snapshot). Returns the single claim message.
    uint256 Message(SpendTxidBinding binding = SpendTxidBinding::NOT_BOUND) const
    {
        const CTransaction tx{mtx};
        const QSAVETransactionView view = BuildQSAVETransactionView(
            tx, proof_system_id, activation_id, QSAVEBindingHeader{}, QSAVETransportHeader{}, spend_magic);
        const std::vector<uint256> msgs = ComputeQSAVEMessages(
            view, tx, spent_outputs, claims, consensus_domain, network_id, activation_id,
            bundle_version, proof_system_id, aggregation_mode, binding);
        BOOST_REQUIRE_EQUAL(msgs.size(), 1U);
        return msgs[0];
    }
};

uint256 Uint256FromWireHex(const std::string& hex)
{
    const std::vector<unsigned char> bytes = ParseHex(hex);
    BOOST_REQUIRE_EQUAL(bytes.size(), 32U);
    return uint256{std::span<const unsigned char>{bytes}};
}

std::vector<unsigned char> BytesFromHex(const std::string& hex)
{
    return ParseHex(hex);
}

} // namespace

// --- Determinism ------------------------------------------------------------

BOOST_AUTO_TEST_CASE(message_is_deterministic)
{
    MessageFixture f1;
    MessageFixture f2;
    BOOST_CHECK(f1.Message() == f2.Message());
    // Idempotent across repeated computation on the same inputs.
    BOOST_CHECK(f1.Message() == f1.Message());
}

// --- Mutations that MUST change the message ---------------------------------

BOOST_AUTO_TEST_CASE(output_value_change_invalidates)
{
    MessageFixture base;
    const uint256 baseline = base.Message();

    MessageFixture mutated;
    mutated.mtx.vout[0].nValue += 1; // changes the spendable output (and the fee)
    BOOST_CHECK(mutated.Message() != baseline);
}

BOOST_AUTO_TEST_CASE(output_script_change_invalidates)
{
    MessageFixture base;
    const uint256 baseline = base.Message();

    MessageFixture mutated;
    mutated.mtx.vout[1].scriptPubKey = CScript() << OP_FALSE; // different destination
    BOOST_CHECK(mutated.Message() != baseline);
}

BOOST_AUTO_TEST_CASE(fee_change_invalidates)
{
    // Fee is implicit: sum(spent) - sum(outputs). Lowering an output value while
    // holding inputs fixed raises the fee; the message must change because the
    // normalized output set is bound.
    MessageFixture base;
    const uint256 baseline = base.Message();

    MessageFixture mutated;
    mutated.mtx.vout[0].nValue -= 1000; // higher fee, same inputs
    BOOST_CHECK(mutated.Message() != baseline);
}

BOOST_AUTO_TEST_CASE(sequence_change_invalidates)
{
    MessageFixture base;
    const uint256 baseline = base.Message();

    // Change the sequence of the OTHER (non-claimed) input: the message binds
    // hash_sequences over all inputs, so it must still change.
    MessageFixture mutated;
    mutated.mtx.vin[1].nSequence = 0x00000001;
    BOOST_CHECK(mutated.Message() != baseline);

    // And changing the claimed input's own sequence also changes it.
    MessageFixture mutated2;
    mutated2.mtx.vin[0].nSequence = 0x00000001;
    BOOST_CHECK(mutated2.Message() != baseline);
}

BOOST_AUTO_TEST_CASE(locktime_change_invalidates)
{
    MessageFixture base;
    const uint256 baseline = base.Message();

    MessageFixture mutated;
    mutated.mtx.nLockTime = base.mtx.nLockTime + 1;
    BOOST_CHECK(mutated.Message() != baseline);
}

BOOST_AUTO_TEST_CASE(spent_amount_change_invalidates)
{
    // The spent-output snapshot amount is bound (hash_amounts + per-input
    // prevout_amount); a different amount must change the message.
    MessageFixture base;
    const uint256 baseline = base.Message();

    MessageFixture mutated;
    mutated.spent_outputs[0].nValue += 1;
    BOOST_CHECK(mutated.Message() != baseline);
}

// --- Mutations that MUST NOT change the message (proof-excluded view) --------

BOOST_AUTO_TEST_CASE(scriptsig_change_does_not_invalidate)
{
    // The normalized view blanks scriptSig,
    // so mutating it must leave the message unchanged.
    MessageFixture base;
    const uint256 baseline = base.Message();

    MessageFixture mutated;
    mutated.mtx.vin[0].scriptSig = CScript() << OP_2 << OP_3 << std::vector<unsigned char>(40, 0xee);
    mutated.mtx.vin[1].scriptSig = CScript() << std::vector<unsigned char>(10, 0xcd);
    BOOST_CHECK(mutated.Message() == baseline);
}

// --- Under the paired carrier the
// message binds the spend's txid ---------------------------------------------

BOOST_AUTO_TEST_CASE(bound_txid_scriptsig_change_invalidates)
{
    MessageFixture base;
    const uint256 unbound = base.Message(SpendTxidBinding::NOT_BOUND);
    const uint256 bound = base.Message(SpendTxidBinding::BOUND);
    BOOST_CHECK(bound != unbound);
    BOOST_CHECK(base.Message(SpendTxidBinding::BOUND) == bound); // deterministic

    // A scriptSig change (S complement, re-encoded pushes, an extra push) is a
    // txid change: the bound message changes, the unbound one does not.
    MessageFixture mutated;
    mutated.mtx.vin[0].scriptSig = CScript() << OP_1 << OP_1;
    BOOST_CHECK(mutated.Message(SpendTxidBinding::NOT_BOUND) == unbound);
    BOOST_CHECK(mutated.Message(SpendTxidBinding::BOUND) != bound);
    MessageFixture other_input;
    other_input.mtx.vin[1].scriptSig = CScript() << OP_2; // an input that is not claimed
    BOOST_CHECK(other_input.Message(SpendTxidBinding::BOUND) != bound);

    // The witness is not in the txid: no change, bound or not.
    MessageFixture witness;
    witness.mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(72, 0x30)};
    BOOST_CHECK(witness.Message(SpendTxidBinding::BOUND) == bound);

    // The carrier kind decides the binding.
    BOOST_CHECK(SpendTxidBindingForCarrier(CarrierKind::PAIRED_PROOF_TX) == SpendTxidBinding::BOUND);
    BOOST_CHECK(SpendTxidBindingForCarrier(CarrierKind::OUTPUT_OP_RETURN) == SpendTxidBinding::NOT_BOUND);
}

BOOST_AUTO_TEST_CASE(witness_change_does_not_invalidate)
{
    // Witness is blanked by the normalized view; mutating it must not change the
    // message.
    MessageFixture base;
    const uint256 baseline = base.Message();

    MessageFixture mutated;
    mutated.mtx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(64, 0x01));
    mutated.mtx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(33, 0x02));
    mutated.mtx.vin[1].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x03));
    BOOST_CHECK(mutated.Message() == baseline);
}

BOOST_AUTO_TEST_CASE(p2wpkh_hd_root_vector_matches_cpp)
{
    UniValue fixture;
    BOOST_REQUIRE(fixture.read(json_tests::p2wpkh_hd_root));
    BOOST_REQUIRE(fixture.isObject());

    const UniValue& profile = fixture["profile"];
    const UniValue& inputs = fixture["inputs"];
    const UniValue& claim_json = inputs["claim"];
    const UniValue& spent_json = inputs["spent_output"];
    const UniValue& tx_json = inputs["transaction"];
    const UniValue& intermediate = fixture["intermediate_hashes"];
    const UniValue& shared_json = fixture["shared_tx_hashes"];
    const UniValue& carrier_json = fixture["carrier_header"];
    const UniValue& expected = fixture["expected"];

    const uint16_t proof_system_id = profile["proof_system_id"].getInt<int>();
    const uint16_t bundle_version = profile["bundle_version"].getInt<int>();
    const uint256 activation_id = Uint256FromWireHex(profile["activation_id_wire"].get_str());
    const uint256 consensus_domain = Uint256FromWireHex(profile["consensus_domain_wire"].get_str());
    const uint256 network_id = Uint256FromWireHex(profile["network_id_wire"].get_str());
    const uint256 verifier_id = Uint256FromWireHex(profile["verifier_id_wire"].get_str());
    const uint256 proof_shape_id = Uint256FromWireHex(profile["proof_shape_id_wire"].get_str());
    const std::vector<unsigned char> spend_magic = BytesFromHex(profile["spend_magic_hex"].get_str());

    QSAVEBindingHeader binding_header;
    binding_header.claims_root = Uint256FromWireHex(intermediate["binding_claims_root_wire"].get_str());
    binding_header.proof_descriptor_root = Uint256FromWireHex(intermediate["proof_descriptor_root_wire"].get_str());
    binding_header.metadata_hash = Uint256FromWireHex(intermediate["metadata_hash_wire"].get_str());
    binding_header.binding_flags = 0;

    QSAVETransportHeader transport_header;
    transport_header.binding_header_hash = Uint256FromWireHex(carrier_json["binding_header_hash_wire"].get_str());
    transport_header.proof_payload_count = 1;
    transport_header.expected_proof_payload_lengths_hash = Uint256FromWireHex(intermediate["expected_proof_payload_lengths_hash_wire"].get_str());
    transport_header.carrier_chunk_count = 2;
    transport_header.carrier_chunk_layout_hash = Uint256FromWireHex(intermediate["carrier_chunk_layout_hash_wire"].get_str());

    CMutableTransaction mtx;
    mtx.version = tx_json["version"].getInt<int>();
    mtx.nLockTime = tx_json["lock_time"].getInt<int>();
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(Uint256FromWireHex(claim_json["prevout_txid_wire"].get_str())),
                                   static_cast<uint32_t>(claim_json["prevout_vout"].getInt<int>())});
    mtx.vin[0].nSequence = static_cast<uint32_t>(tx_json["input_sequence"].getInt<int64_t>());

    const UniValue& payment = tx_json["vout"][0];
    const std::vector<unsigned char> payment_spk = BytesFromHex(payment["script_pub_key_hex"].get_str());
    mtx.vout.emplace_back(payment["value"].getInt<int64_t>(),
                          CScript{payment_spk.begin(), payment_spk.end()});

    for (uint16_t i = 0; i < 2; ++i) {
        qsave_spend_chunk chunk;
        chunk.magic = spend_magic;
        chunk.version = 1;
        chunk.logical_bundle_id = Uint256FromWireHex(intermediate["logical_bundle_id_wire"].get_str());
        chunk.chunk_index = i;
        chunk.chunk_count = 2;
        chunk.chunk_role = i == 0 ? ChunkRole::BINDING_DATA : ChunkRole::PROOF_PAYLOAD;
        chunk.binding_header_hash = Uint256FromWireHex(carrier_json["binding_header_hash_wire"].get_str());
        chunk.transport_header_hash = Uint256FromWireHex(carrier_json["transport_header_hash_wire"].get_str());
        chunk.chunk_payload_length = 0;
        mtx.vout.emplace_back(0, BuildQSAVECarrierScript(chunk));
    }

    CTxOut spent_output;
    spent_output.nValue = spent_json["amount_satoshis"].getInt<int64_t>();
    const std::vector<unsigned char> spent_spk = BytesFromHex(spent_json["script_pub_key_hex"].get_str());
    spent_output.scriptPubKey = CScript{spent_spk.begin(), spent_spk.end()};
    const std::vector<CTxOut> spent_outputs{spent_output};

    QSAVEClaim claim;
    claim.input_index = claim_json["input_index"].getInt<int>();
    claim.prevout = mtx.vin[0].prevout;
    claim.prevout_script_type = PrevoutScriptType::P2WPKH;
    claim.auth_mode = AuthMode::HD_WALLET_ROOT;
    claim.commitment_id = Uint256FromWireHex(claim_json["commitment_id_wire"].get_str());
    claim.policy_id = Uint256FromWireHex(claim_json["policy_id_wire"].get_str());
    claim.proof_descriptor_index = claim_json["proof_descriptor_index"].getInt<int>();
    claim.aggregate_claim_index = claim_json["aggregate_claim_index"].getInt<int>();
    claim.claim_metadata_hash = Uint256FromWireHex(claim_json["claim_metadata_hash_wire"].get_str());
    const std::vector<QSAVEClaim> claims{claim};

    BOOST_CHECK(BindingClaimsRoot(claims) == Uint256FromWireHex(intermediate["binding_claims_root_wire"].get_str()));
    const uint256 descriptor_claims_root = ClaimsRoot(claims);
    BOOST_CHECK(descriptor_claims_root == Uint256FromWireHex(intermediate["descriptor_claims_root_wire"].get_str()));
    const uint256 authorization_proofs_root = DirectStarkAuthorizationProofsRoot();
    BOOST_CHECK(authorization_proofs_root == Uint256FromWireHex(intermediate["authorization_proofs_root_wire"].get_str()));
    const uint256 direct_auth_root = DirectAuthorizationPublicInputsRoot(claims);
    BOOST_CHECK(direct_auth_root == Uint256FromWireHex(intermediate["direct_authorization_public_inputs_root_wire"].get_str()));
    BOOST_CHECK(BundleMetadataHash({}) == Uint256FromWireHex(intermediate["metadata_hash_wire"].get_str()));

    const CTransaction tx{mtx};
    const QSAVETransactionView view = BuildQSAVETransactionView(
        tx, proof_system_id, activation_id, binding_header, transport_header, spend_magic);
    const QSAVESharedTxHashes shared = ComputeQSAVESharedTxHashes(view, tx, spent_outputs, SpendTxidBinding::NOT_BOUND);
    BOOST_CHECK(shared.qsave_tx_view_hash == Uint256FromWireHex(shared_json["qsave_tx_view_hash_wire"].get_str()));
    BOOST_CHECK(shared.hash_qsave_carrier_headers == Uint256FromWireHex(shared_json["hash_qsave_carrier_headers_wire"].get_str()));

    const std::vector<uint256> messages = ComputeQSAVEMessages(
        view, tx, spent_outputs, claims, consensus_domain, network_id, activation_id,
        bundle_version, proof_system_id, AggregationMode::PER_TRANSACTION, SpendTxidBinding::NOT_BOUND);

    BOOST_REQUIRE_EQUAL(messages.size(), 1U);
    BOOST_CHECK(messages[0] == Uint256FromWireHex(expected["qsave_message_wire"].get_str()));

    const uint256 qsave_messages_root = QsaveMessagesRoot(messages);
    BOOST_CHECK(qsave_messages_root == Uint256FromWireHex(expected["qsave_messages_root_wire"].get_str()));
    const uint256 proof_public_inputs_hash = ProofPublicInputsHash(
        network_id, activation_id, proof_system_id, verifier_id, proof_shape_id,
        AggregationMode::PER_TRANSACTION, /*first_claim_index=*/0, /*claim_count=*/1,
        descriptor_claims_root, qsave_messages_root,
        authorization_proofs_root, direct_auth_root);
    BOOST_CHECK(proof_public_inputs_hash == Uint256FromWireHex(expected["proof_public_inputs_hash_wire"].get_str()));

    QSAVEProofDescriptor desc;
    desc.proof_payload_index = 0;
    desc.aggregation_mode = AggregationMode::PER_TRANSACTION;
    desc.first_claim_index = 0;
    desc.claim_count = 1;
    desc.claims_root = descriptor_claims_root;
    desc.qsave_messages_root = qsave_messages_root;
    desc.proof_public_inputs_hash = proof_public_inputs_hash;
    desc.verifier_id = verifier_id;
    desc.proof_shape_id = proof_shape_id;
    BOOST_CHECK(ProofDescriptorRoot({desc}) == Uint256FromWireHex(intermediate["proof_descriptor_root_wire"].get_str()));
    BOOST_CHECK(BindingHeaderHash(binding_header) == Uint256FromWireHex(intermediate["binding_header_hash_wire"].get_str()));
    BOOST_CHECK(TransportHeaderHash(transport_header) == Uint256FromWireHex(intermediate["transport_header_hash_wire"].get_str()));
}

BOOST_AUTO_TEST_SUITE_END()
