// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the paired proof transaction (the witness carrier).
// PROVISIONAL: the carrier is not final; it may change.
//
// The rules that need no coin view: the profile values, the carrier output
// (rule 1), the proof transaction's fixed shape and canonical witness (rule
// 3), and the pairing of a block (rules 2 and 4). The rules that need a node
// (a verifying bundle, old blocks, reorganisation) are in
// test/functional/feature_qsave_pair_block.py.

#include <consensus/qsave/carrier.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/pair.h>
#include <consensus/qsave/profile.h>
#include <addresstype.h>
#include <consensus/validation.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <fstream>
#include <tinyformat.h>
#include <util/fs.h>

#include <string>

using namespace QSAVE;

namespace {

//! The unit-test profile takes its proof system from the test registry.
struct PairCarrierSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
};

QSAVEProductionProfile PairProfile(PairPlacement placement = PairPlacement::IMMEDIATELY_AFTER)
{
    qsave_test::ProfileOptions options;
    options.pair_carrier = true;
    options.placement = placement;
    std::string error;
    auto p = qsave_test::BuildRecoveryProfile(/*optional_height=*/0, /*mandatory_height=*/0, options, &error);
    BOOST_REQUIRE_MESSAGE(p.has_value(), error);
    return *p;
}

//! A spend: one input, one payment output, then the carrier output.
CMutableTransaction Spend(const QSAVEProductionProfile& profile, unsigned char tag)
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{tag}), 0};
    mtx.vout.emplace_back(50000, CScript() << OP_1);
    mtx.vout.emplace_back(0, profile.pair->carrier_script);
    return mtx;
}

//! A bundle the chunk encoder accepts. Its content is not verified here.
QSAVEBundle SmallBundle(const QSAVEProductionProfile& profile, size_t proof_bytes = 100)
{
    QSAVEBundle b;
    b.version = 1;
    b.proof_system_id = profile.proof_systems.front().proof_system_id;
    b.activation_id = profile.activation_id;
    QSAVEClaim claim;
    claim.input_index = 0;
    b.claims = {claim};
    QSAVEProofDescriptor d;
    d.proof_payload_index = 0;
    d.claim_count = 1;
    b.proof_descriptors = {d};
    b.proofs = {std::vector<unsigned char>(proof_bytes, 0x5a)};
    b.binding_header.claims_root = BindingClaimsRoot(b.claims);
    b.binding_header.proof_descriptor_root = ProofDescriptorRoot(b.proof_descriptors);
    b.binding_header.metadata_hash = BundleMetadataHash(b.metadata);
    return b;
}

std::vector<std::vector<unsigned char>> Stack(const QSAVEProductionProfile& profile, const QSAVEBundle& b)
{
    std::vector<std::vector<unsigned char>> stack;
    const char* reason = nullptr;
    const bool built = BuildPairWitnessStack(b, profile.spend_magic, profile.consensus_limits, stack, reason);
    BOOST_REQUIRE_MESSAGE(built, (reason ? reason : "?"));
    return stack;
}

CMutableTransaction ProofFor(const QSAVEProductionProfile& profile, const CMutableTransaction& spend)
{
    return BuildPairProofTx(CTransaction{spend}.GetHash(), static_cast<uint32_t>(spend.vout.size() - 1),
                            *profile.pair, Stack(profile, SmallBundle(profile)));
}

CMutableTransaction Coinbase()
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].prevout.SetNull();
    mtx.vin[0].scriptSig = CScript() << 1 << OP_0;
    mtx.vout.emplace_back(50 * COIN, CScript() << OP_1);
    return mtx;
}

std::vector<CTransactionRef> Block(std::initializer_list<CMutableTransaction> txs)
{
    std::vector<CTransactionRef> vtx;
    for (const CMutableTransaction& m : txs) vtx.push_back(MakeTransactionRef(m));
    return vtx;
}

std::string PairingReason(const std::vector<CTransactionRef>& vtx, const QSAVEProductionProfile& profile,
                          BlockPairing* out = nullptr)
{
    BlockPairing pairing;
    const char* reason = nullptr;
    size_t bad = 0;
    const bool ok = CheckBlockPairing(vtx, profile, pairing, reason, bad);
    if (out) *out = pairing;
    return ok ? "" : std::string(reason ? reason : "?");
}

std::string OutputsReason(const CMutableTransaction& mtx, const QSAVEProductionProfile& profile,
                          bool* has = nullptr)
{
    bool has_carrier = false;
    const char* reason = nullptr;
    const bool ok = CheckPairCarrierOutputs(CTransaction{mtx}, profile, has_carrier, reason);
    if (has) *has = has_carrier;
    return ok ? "" : std::string(reason ? reason : "?");
}

std::string WitnessReason(const CMutableTransaction& proof, const QSAVEProductionProfile& profile)
{
    std::vector<QSAVECarrier> carriers;
    const char* reason = nullptr;
    const bool ok = ReadPairWitnessCarriers(CTransaction{proof}, profile.spend_magic,
                                            profile.consensus_limits, carriers, reason);
    return ok ? "" : std::string(reason ? reason : "?");
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_pair_carrier_tests, PairCarrierSetup)

BOOST_AUTO_TEST_CASE(profile_values)
{
    const QSAVEProductionProfile profile = PairProfile();
    BOOST_CHECK(profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX);
    BOOST_REQUIRE(profile.pair.has_value());
    // An undefined witness version, and not the BIP 360 draft's (2, earlier 3).
    BOOST_CHECK_EQUAL(profile.pair->witness_version, 14);
    BOOST_CHECK_EQUAL(profile.pair->program.size(), 32U);
    int version = -1;
    std::vector<unsigned char> program;
    BOOST_CHECK(profile.pair->carrier_script.IsWitnessProgram(version, program));
    BOOST_CHECK_EQUAL(version, 14);
    BOOST_CHECK(program == profile.pair->program);
    BOOST_CHECK(profile.pair->proof_output_script.IsUnspendable());

    // The OP_RETURN profile is the default and has no pair values.
    const auto base = qsave_test::BuildRecoveryProfile(0, 0);
    BOOST_REQUIRE(base.has_value());
    BOOST_CHECK(base->carrier_kind == CarrierKind::OUTPUT_OP_RETURN);
    BOOST_CHECK(!base->pair.has_value());
    // A different carrier is a different format id, magic and program.
    BOOST_CHECK(base->carrier_format_id != profile.carrier_format_id);
    BOOST_CHECK(base->spend_magic != profile.spend_magic);
    const QSAVEProductionProfile later = PairProfile(PairPlacement::ANYWHERE_LATER);
    BOOST_CHECK(later.carrier_format_id != profile.carrier_format_id);
    BOOST_CHECK(later.pair->carrier_script != profile.pair->carrier_script);

    // Witness versions that are defined or spoken for are refused.
    for (uint8_t v : {uint8_t{0}, uint8_t{1}, uint8_t{2}, uint8_t{3}, uint8_t{17}}) {
        QSAVEPairCarrierProfile bad = *profile.pair;
        bad.witness_version = v;
        BOOST_CHECK_MESSAGE(!FinalizePairCarrierProfile(bad, profile.spend_magic), "version " << int{v});
    }
    QSAVEPairCarrierProfile short_program = *profile.pair;
    short_program.program.resize(1);
    BOOST_CHECK(!FinalizePairCarrierProfile(short_program, profile.spend_magic));

    // The proof transaction is 66 bytes without its witness.
    const CMutableTransaction spend = Spend(profile, 1);
    const CMutableTransaction proof = ProofFor(profile, spend);
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_NO_WITNESS(CTransaction{proof})), 66U);
}

BOOST_AUTO_TEST_CASE(rule1_carrier_output)
{
    const QSAVEProductionProfile profile = PairProfile();
    bool has = false;

    CMutableTransaction good = Spend(profile, 1);
    BOOST_CHECK_EQUAL(OutputsReason(good, profile, &has), "");
    BOOST_CHECK(has);

    CMutableTransaction none = Spend(profile, 1);
    none.vout.pop_back();
    BOOST_CHECK_EQUAL(OutputsReason(none, profile, &has), "");
    BOOST_CHECK(!has);

    CMutableTransaction nonzero = Spend(profile, 1);
    nonzero.vout.back().nValue = 1;
    BOOST_CHECK_EQUAL(OutputsReason(nonzero, profile), "qsave-pair-carrier-value-nonzero");

    CMutableTransaction not_last = Spend(profile, 1);
    std::swap(not_last.vout[0], not_last.vout[1]);
    BOOST_CHECK_EQUAL(OutputsReason(not_last, profile), "qsave-pair-carrier-not-last");

    CMutableTransaction two = Spend(profile, 1);
    two.vout.emplace_back(0, profile.pair->carrier_script);
    BOOST_CHECK_EQUAL(OutputsReason(two, profile), "qsave-pair-carrier-not-last");

    // Another program, or another version of the same program, is an ordinary output.
    CMutableTransaction other = Spend(profile, 1);
    other.vout.back().scriptPubKey = CScript() << OP_13 << profile.pair->program;
    other.vout.back().nValue = 7;
    BOOST_CHECK_EQUAL(OutputsReason(other, profile, &has), "");
    BOOST_CHECK(!has);

    // The OP_RETURN spend namespace has no meaning under this carrier.
    CMutableTransaction opret = Spend(profile, 1);
    std::vector<unsigned char> data{0x10};
    data.insert(data.end(), profile.spend_magic.begin(), profile.spend_magic.end());
    data.push_back(0xde);
    opret.vout.insert(opret.vout.begin(), CTxOut{0, CScript() << OP_RETURN << data});
    BOOST_CHECK_EQUAL(OutputsReason(opret, profile), "qsave-pair-opreturn-carrier");
}

BOOST_AUTO_TEST_CASE(rule3_fixed_shape_every_free_field)
{
    const QSAVEProductionProfile profile = PairProfile();
    const CMutableTransaction spend = Spend(profile, 1);
    const COutPoint carrier{CTransaction{spend}.GetHash(), 1};
    const CMutableTransaction good = ProofFor(profile, spend);
    BOOST_CHECK(HasPairProofTxShape(CTransaction{good}, carrier, *profile.pair));

    const auto bad = [&](const char* what, auto&& change) {
        CMutableTransaction m = good;
        change(m);
        BOOST_CHECK_MESSAGE(!HasPairProofTxShape(CTransaction{m}, carrier, *profile.pair), what);
    };
    bad("version 1", [](CMutableTransaction& m) { m.version = 1; });
    bad("version 3", [](CMutableTransaction& m) { m.version = 3; });
    bad("locktime", [](CMutableTransaction& m) { m.nLockTime = 1; });
    bad("sequence", [](CMutableTransaction& m) { m.vin[0].nSequence = 0xfffffffe; });
    bad("scriptSig", [](CMutableTransaction& m) { m.vin[0].scriptSig = CScript() << OP_0; });
    bad("second input", [](CMutableTransaction& m) { m.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{9}), 0}); });
    bad("other outpoint index", [](CMutableTransaction& m) { m.vin[0].prevout.n = 0; });
    bad("other outpoint txid", [](CMutableTransaction& m) { m.vin[0].prevout.hash = Txid::FromUint256(uint256{9}); });
    bad("no output", [](CMutableTransaction& m) { m.vout.clear(); });
    bad("second output", [](CMutableTransaction& m) { m.vout.emplace_back(0, CScript() << OP_RETURN); });
    bad("output value", [](CMutableTransaction& m) { m.vout[0].nValue = 1; });
    bad("output script", [](CMutableTransaction& m) { m.vout[0].scriptPubKey = CScript() << OP_RETURN; });
    bad("output script, one tag byte changed", [](CMutableTransaction& m) {
        m.vout[0].scriptPubKey[2] ^= 1;
    });
}

BOOST_AUTO_TEST_CASE(rule3_witness_has_one_encoding)
{
    const QSAVEProductionProfile profile = PairProfile();
    const CMutableTransaction spend = Spend(profile, 1);
    const CMutableTransaction good = ProofFor(profile, spend);
    // Binding data and proof payload: two items.
    BOOST_CHECK_EQUAL(good.vin[0].scriptWitness.stack.size(), 2U);
    BOOST_CHECK_EQUAL(WitnessReason(good, profile), "");

    // Round trip through the chunk parser the OP_RETURN carrier uses.
    {
        std::vector<QSAVECarrier> carriers;
        const char* reason = nullptr;
        BOOST_REQUIRE(ReadPairWitnessCarriers(CTransaction{good}, profile.spend_magic,
                                              profile.consensus_limits, carriers, reason));
        BOOST_CHECK(EnforceSingleLogicalBundle(carriers, reason));
        QSAVEBundle parsed;
        const bool parsed_ok = ParseCanonicalQSAVEBundle(carriers, parsed, reason);
        BOOST_REQUIRE_MESSAGE(parsed_ok, (reason ? reason : "?"));
        BOOST_CHECK(parsed.proofs == SmallBundle(profile).proofs);
        BOOST_CHECK_EQUAL(carriers[0].carrier_output_index, 0U);
        BOOST_CHECK_EQUAL(carriers[1].carrier_output_index, 1U);
    }

    const auto reason_after = [&](auto&& change) {
        CMutableTransaction m = good;
        change(m.vin[0].scriptWitness.stack);
        return WitnessReason(m, profile);
    };
    using StackT = std::vector<std::vector<unsigned char>>;
    BOOST_CHECK_EQUAL(reason_after([](StackT& s) { s.clear(); }), "qsave-pair-witness-noncanonical");
    BOOST_CHECK_EQUAL(reason_after([](StackT& s) { s[1].push_back(0); }), "qsave-pair-witness-noncanonical");
    BOOST_CHECK_EQUAL(reason_after([](StackT& s) { s.push_back({}); }), "malformed-qsave-carrier");
    BOOST_CHECK_EQUAL(reason_after([](StackT& s) { s.insert(s.begin(), std::vector<unsigned char>{}); }),
                      "malformed-qsave-carrier");
    BOOST_CHECK_EQUAL(reason_after([](StackT& s) { std::swap(s[0], s[1]); }), "qsave-pair-witness-noncanonical");
    BOOST_CHECK_EQUAL(reason_after([](StackT& s) { s.pop_back(); s.push_back(s[0]); }),
                      "qsave-pair-witness-noncanonical");
    BOOST_CHECK_EQUAL(reason_after([](StackT& s) { s[0][1] ^= 1; }), "malformed-qsave-carrier"); // magic
    BOOST_CHECK_EQUAL(reason_after([](StackT& s) { s[1].resize(s[1].size() - 1); }), "malformed-qsave-carrier");

    // The same bundle split another way: encode it under a smaller chunk
    // ceiling, then read it under the profile's. The pieces are not full.
    {
        QSAVEConsensusLimits small = profile.consensus_limits;
        small.max_chunk_payload_bytes = 60;
        std::vector<std::vector<unsigned char>> resplit;
        const char* reason = nullptr;
        BOOST_REQUIRE(BuildPairWitnessStack(SmallBundle(profile), profile.spend_magic, small, resplit, reason));
        BOOST_CHECK_GT(resplit.size(), 2U);
        CMutableTransaction m = good;
        m.vin[0].scriptWitness.stack = resplit;
        BOOST_CHECK_EQUAL(WitnessReason(m, profile), "qsave-pair-witness-noncanonical");
    }
}

BOOST_AUTO_TEST_CASE(rules2_and_4_block_pairing)
{
    const QSAVEProductionProfile adjacent = PairProfile(PairPlacement::IMMEDIATELY_AFTER);
    const QSAVEProductionProfile later = PairProfile(PairPlacement::ANYWHERE_LATER);

    for (const QSAVEProductionProfile* profile : {&adjacent, &later}) {
        const bool is_later = profile == &later;
        const CMutableTransaction spend_a = Spend(*profile, 1);
        const CMutableTransaction spend_b = Spend(*profile, 2);
        const CMutableTransaction proof_a = ProofFor(*profile, spend_a);
        const CMutableTransaction proof_b = ProofFor(*profile, spend_b);
        CMutableTransaction plain;
        plain.vin.resize(1);
        plain.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{7}), 0};
        plain.vout.emplace_back(1000, CScript() << OP_1);

        // No pairs at all.
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), plain}), *profile), "");

        // One pair, two pairs.
        BlockPairing pairing;
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, proof_a}), *profile, &pairing), "");
        BOOST_CHECK_EQUAL(pairing.proof_of[1], 2);
        BOOST_CHECK_EQUAL(pairing.spend_of[2], 1);
        BOOST_CHECK_EQUAL(pairing.spend_of[1], -1);
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, proof_a, plain, spend_b, proof_b}), *profile), "");

        // Spend without its proof transaction (also: carrier output left unspent).
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a}), *profile), "qsave-pair-proof-tx-missing");
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, proof_a, spend_b}), *profile),
                          "qsave-pair-proof-tx-missing");

        // The proof transaction of a spend that is not in the block pairs with
        // nothing; its input does not exist, which the node rejects on its own.
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), proof_a}), *profile, &pairing), "");
        BOOST_CHECK_EQUAL(pairing.spend_of[1], -1);

        // Placement.
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, plain, proof_a}), *profile),
                          is_later ? "" : "qsave-pair-proof-tx-order");
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, spend_b, proof_a, proof_b}), *profile),
                          is_later ? "" : "qsave-pair-proof-tx-order");
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), proof_a, spend_a}), *profile),
                          "qsave-pair-proof-tx-order");

        // Whatever spends the carrier output must have the fixed shape.
        CMutableTransaction fat = proof_a;
        fat.vout.emplace_back(0, CScript() << OP_RETURN);
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, fat}), *profile), "qsave-pair-proof-tx-shape");
        CMutableTransaction sweeping = plain;
        sweeping.vin.push_back(proof_a.vin[0]);
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, sweeping}), *profile),
                          "qsave-pair-proof-tx-shape");
        // Two transactions spending the same carrier output.
        CMutableTransaction twin = proof_a;
        twin.vin[0].scriptWitness.stack[1].push_back(0);
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, proof_a, twin}), *profile),
                          is_later ? "qsave-pair-proof-tx-shape" : "qsave-pair-proof-tx-order");

        // A transaction spending the spend's payment output is not a proof transaction.
        CMutableTransaction child = plain;
        child.vin[0].prevout = COutPoint{CTransaction{spend_a}.GetHash(), 0};
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), spend_a, proof_a, child}), *profile, &pairing), "");
        BOOST_CHECK_EQUAL(pairing.spend_of[3], -1);

        // Rule 1 is applied to every transaction of the block, the coinbase included.
        CMutableTransaction cb = Coinbase();
        cb.vout.emplace_back(0, profile->pair->carrier_script);
        BOOST_CHECK_EQUAL(PairingReason(Block({cb}), *profile), "qsave-pair-carrier-in-coinbase");
        CMutableTransaction cb_value = Coinbase();
        cb_value.vout.emplace_back(1, profile->pair->carrier_script);
        BOOST_CHECK_EQUAL(PairingReason(Block({cb_value}), *profile), "qsave-pair-carrier-value-nonzero");
        CMutableTransaction two = spend_a;
        two.vout.emplace_back(0, profile->pair->carrier_script);
        BOOST_CHECK_EQUAL(PairingReason(Block({Coinbase(), two}), *profile), "qsave-pair-carrier-not-last");
    }
}

//! The carrier interface for readers outside Phase A (decode RPC, relay
//! policy), for both carrier kinds: the consensus recognisers, nothing more
//! lenient.
BOOST_AUTO_TEST_CASE(carrier_interface_for_readers)
{
    const QSAVEProductionProfile pair_profile = PairProfile();
    const int window = 10; // next block height, with optional height 0

    // ---- paired proof transaction ----
    const CMutableTransaction spend = Spend(pair_profile, 1);
    const CMutableTransaction proof = ProofFor(pair_profile, spend);
    const CTransaction spend_tx{spend};
    const CTransaction proof_tx{proof};
    CarriedChunks carried;
    const char* reason = nullptr;

    // The spend alone: a carrier output, chunks elsewhere.
    BOOST_REQUIRE(ReadCarriedChunks(spend_tx, nullptr, pair_profile, carried, reason));
    BOOST_CHECK_EQUAL(carried.carrier_outputs, 1U);
    BOOST_CHECK(!carried.chunks_read);
    // With its proof transaction: two chunks (binding data, proof payload).
    BOOST_REQUIRE(ReadCarriedChunks(spend_tx, &proof_tx, pair_profile, carried, reason));
    BOOST_CHECK(carried.chunks_read);
    BOOST_CHECK_EQUAL(carried.chunks.size(), 2U);
    // The proof transaction of another spend.
    const CTransaction other_proof{ProofFor(pair_profile, Spend(pair_profile, 2))};
    BOOST_CHECK(!ReadCarriedChunks(spend_tx, &other_proof, pair_profile, carried, reason));
    BOOST_CHECK_EQUAL(std::string(reason), errors::QSAVE_PAIR_PROOF_TX_SHAPE);
    // A proof transaction offered for a transaction with no carrier output.
    CMutableTransaction plain = spend;
    plain.vout.pop_back();
    BOOST_CHECK(!ReadCarriedChunks(CTransaction{plain}, &proof_tx, pair_profile, carried, reason));
    BOOST_CHECK_EQUAL(std::string(reason), errors::QSAVE_PAIR_PROOF_TX_SHAPE);
    // A witness with a byte after the chunk.
    CMutableTransaction padded = proof;
    padded.vin[0].scriptWitness.stack[1].push_back(0x00);
    const CTransaction padded_tx{padded};
    BOOST_CHECK(!ReadCarriedChunks(spend_tx, &padded_tx, pair_profile, carried, reason));
    BOOST_CHECK_EQUAL(std::string(reason), errors::QSAVE_PAIR_WITNESS_NONCANONICAL);

    // Relay policy on the spend: the -qsavecarrier toggle.
    std::string policy_reason;
    BOOST_CHECK(PolicyQSAVECarrierChecks(spend_tx, &pair_profile, window, 0, /*accept_qsave_carrier=*/true, policy_reason));
    BOOST_CHECK(!PolicyQSAVECarrierChecks(spend_tx, &pair_profile, window, 0, /*accept_qsave_carrier=*/false, policy_reason));
    BOOST_CHECK_EQUAL(policy_reason, errors::QSAVE_POLICY_SIZE_EXCEEDED);
    // An OP_RETURN carrier under the pair profile is refused by policy with
    // the consensus reason.
    {
        CMutableTransaction with_op = spend;
        std::vector<unsigned char> data{static_cast<unsigned char>(pair_profile.spend_magic.size())};
        data.insert(data.end(), pair_profile.spend_magic.begin(), pair_profile.spend_magic.end());
        data.push_back(0xde);
        with_op.vout.insert(with_op.vout.begin(), CTxOut{0, CScript() << OP_RETURN << data});
        BOOST_CHECK(!PolicyQSAVECarrierChecks(CTransaction{with_op}, &pair_profile, window, 0, true, policy_reason));
        BOOST_CHECK_EQUAL(policy_reason, errors::QSAVE_PAIR_OPRETURN_CARRIER);
    }

    // Relay policy on the proof transaction: toggle, canonical witness, ceilings.
    BOOST_CHECK(PolicyQSAVEPairProofChecks(proof_tx, pair_profile, true, policy_reason));
    BOOST_CHECK(!PolicyQSAVEPairProofChecks(proof_tx, pair_profile, false, policy_reason));
    BOOST_CHECK_EQUAL(policy_reason, errors::QSAVE_POLICY_SIZE_EXCEEDED);
    BOOST_CHECK(!PolicyQSAVEPairProofChecks(padded_tx, pair_profile, true, policy_reason));
    BOOST_CHECK_EQUAL(policy_reason, errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
    {
        QSAVEProductionProfile tight = pair_profile;
        tight.policy_limits.max_bundle_bytes = 50;
        BOOST_CHECK(!PolicyQSAVEPairProofChecks(proof_tx, tight, true, policy_reason));
        BOOST_CHECK_EQUAL(policy_reason, errors::QSAVE_POLICY_SIZE_EXCEEDED);
        tight = pair_profile;
        tight.policy_limits.max_chunk_payload_bytes = 50;
        BOOST_CHECK(!PolicyQSAVEPairProofChecks(proof_tx, tight, true, policy_reason));
        tight = pair_profile;
        tight.policy_limits.max_spend_chunks_per_tx = 1;
        BOOST_CHECK(!PolicyQSAVEPairProofChecks(proof_tx, tight, true, policy_reason));
    }

    // ---- OP_RETURN carrier ----
    QSAVEProductionProfile op_profile = pair_profile;
    op_profile.carrier_kind = CarrierKind::OUTPUT_OP_RETURN;
    // An output in the reserved namespace that is not a canonical chunk: the
    // magic as a byte vector, then bytes that are not a chunk.
    std::vector<unsigned char> junk{static_cast<unsigned char>(op_profile.spend_magic.size())};
    junk.insert(junk.end(), op_profile.spend_magic.begin(), op_profile.spend_magic.end());
    junk.insert(junk.end(), {0xde, 0xad, 0xbe, 0xef});
    CMutableTransaction malformed;
    malformed.vin.resize(1);
    malformed.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{9}), 0};
    malformed.vout.emplace_back(50000, CScript() << OP_1);
    malformed.vout.emplace_back(0, CScript() << OP_RETURN << junk);
    const CTransaction malformed_tx{malformed};
    BOOST_REQUIRE(IsInQSAVESpendNamespace(malformed.vout[1].scriptPubKey, op_profile.spend_magic));
    // The lenient extraction does not see it at all ...
    BOOST_CHECK(ExtractQSAVECarriers(malformed_tx, op_profile.spend_magic).empty());
    // ... the interface refuses it, and so does relay policy now.
    BOOST_CHECK(!ReadCarriedChunks(malformed_tx, nullptr, op_profile, carried, reason));
    BOOST_CHECK_EQUAL(std::string(reason), errors::MALFORMED_QSAVE_CARRIER);
    BOOST_CHECK(!PolicyQSAVECarrierChecks(malformed_tx, &op_profile, window, 0, true, policy_reason));
    BOOST_CHECK_EQUAL(policy_reason, errors::MALFORMED_QSAVE_CARRIER);
    // Before the window the namespace is not reserved.
    BOOST_CHECK(PolicyQSAVECarrierChecks(malformed_tx, &op_profile, /*next_block_height=*/5, /*optional=*/6, true, policy_reason));
    // A transaction with no carrier.
    BOOST_REQUIRE(ReadCarriedChunks(CTransaction{plain}, nullptr, op_profile, carried, reason));
    BOOST_CHECK_EQUAL(carried.carrier_outputs, 0U);
    BOOST_CHECK(carried.chunks_read);
    BOOST_CHECK(PolicyQSAVECarrierChecks(CTransaction{plain}, &op_profile, window, 0, false, policy_reason));
}

//! Seeds for the fuzz targets in src/test/fuzz/qsave_pair.cpp, in their plain
//! input format. Writes files only when QSAVE_PAIR_FUZZ_SEED_DIR is set;
//! otherwise it checks that the seeds are what the readers accept.
BOOST_AUTO_TEST_CASE(fuzz_seeds)
{
    const char* dir = std::getenv("QSAVE_PAIR_FUZZ_SEED_DIR");
    const QSAVEProductionProfile base = PairProfile();
    static constexpr uint32_t CHUNK[4]{80, 400, 100000, 400000};
    static constexpr uint32_t COUNT[4]{2, 8, 2000, 8000};
    int written = 0;
    int n = 0;
    for (uint8_t sel : {uint8_t{0x0b}, uint8_t{0x08}, uint8_t{0x0d}, uint8_t{0x03}, uint8_t{0x06}}) {
        for (size_t proof_bytes : {size_t{1}, size_t{65}, size_t{300}, size_t{5000}}) {
            QSAVEProductionProfile profile = base;
            profile.consensus_limits.max_bundle_bytes = 400000;
            profile.consensus_limits.max_chunk_payload_bytes = CHUNK[sel & 3];
            profile.consensus_limits.max_spend_chunks_per_tx = COUNT[(sel >> 2) & 3];
            QSAVEBundle bundle = SmallBundle(profile, proof_bytes);
            if (n % 3 == 1) {
                // Two claims under one descriptor.
                QSAVEClaim second;
                second.input_index = 1;
                second.aggregate_claim_index = 1;
                bundle.claims.push_back(second);
                bundle.proof_descriptors[0].claim_count = 2;
                bundle.binding_header.claims_root = BindingClaimsRoot(bundle.claims);
                bundle.binding_header.proof_descriptor_root = ProofDescriptorRoot(bundle.proof_descriptors);
            }
            ++n;
            std::vector<std::vector<unsigned char>> stack;
            const char* reason = nullptr;
            if (!BuildPairWitnessStack(bundle, profile.spend_magic, profile.consensus_limits, stack, reason)) {
                continue; // does not fit these ceilings
            }
            // The fuzz targets use this same regtest pair profile.
            const QSAVEPairCarrierProfile& pair = *profile.pair;
            const COutPoint outpoint{Txid::FromUint256(uint256{static_cast<uint8_t>(n)}), 1};
            const CTransaction proof_tx{BuildPairProofTx(outpoint.hash, outpoint.n, pair, stack)};
            BOOST_CHECK(HasPairProofTxShape(proof_tx, outpoint, pair));
            std::vector<QSAVECarrier> carriers;
            BOOST_CHECK(ReadPairWitnessCarriers(proof_tx, profile.spend_magic, profile.consensus_limits, carriers, reason));
            // A seed is a bundle consensus accepts as a layout, so the fuzz
            // targets reach their round-trip check from it.
            QSAVEBundle parsed;
            BOOST_CHECK(EnforceSingleLogicalBundle(carriers, reason) && ParseCanonicalQSAVEBundle(carriers, parsed, reason));
            BOOST_CHECK_MESSAGE(ValidateCarrierLayout(parsed, carriers, profile, reason), (reason ? reason : "?"));
            if (dir == nullptr) continue;

            std::vector<unsigned char> head(profile.spend_magic.begin(), profile.spend_magic.end());
            std::vector<unsigned char> a = head;
            a.push_back(static_cast<unsigned char>(sel | 0x10));
            {
                VectorWriter w{a, a.size()};
                w << TX_WITH_WITNESS(proof_tx);
            }
            std::vector<unsigned char> b = head;
            b.push_back(sel);
            for (const auto& item : stack) {
                b.push_back(item.size() & 0xff);
                b.push_back((item.size() >> 8) & 0xff);
                b.push_back((item.size() >> 16) & 0xff);
                b.insert(b.end(), item.begin(), item.end());
            }
            for (const auto& [sub, bytes] : {std::pair<const char*, const std::vector<unsigned char>&>{"proof_tx", a}, {"witness_bundle", b}}) {
                const fs::path folder = fs::PathFromString(dir) / sub;
                fs::create_directories(folder);
                std::ofstream out{fs::PathToString(folder / fs::u8path(strprintf("seed_%02x_%u", sel, proof_bytes))), std::ios::binary};
                out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
                ++written;
            }
        }
    }
    BOOST_TEST_MESSAGE("fuzz seeds written: " << written);
    BOOST_CHECK(n > 0);
}

//! Measured weights of real transactions. One signed input of each
//! of three script types, one P2WPKH payment output, the carrier output, and
//! the proof transaction that carries a bundle with one claim, one descriptor
//! and one proof item of the given size. The proof bytes are a test double
//! (constant bytes); every other byte is what the node would see. Numbers are
//! printed (run with --log_level=message) and bounded here.
BOOST_AUTO_TEST_CASE(measured_weights)
{
    QSAVEProductionProfile profile = PairProfile();
    // Room for the largest proof item (the unit-test profile's bundle ceiling is 100,000).
    profile.consensus_limits.max_bundle_bytes = 400000;
    profile.consensus_limits.max_chunk_payload_bytes = 400000;

    const CKey key = GenerateRandomKey();
    const CPubKey pub = key.GetPubKey();
    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(key));
    const CScript p2wpkh = GetScriptForDestination(WitnessV0KeyHash(pub));
    BOOST_REQUIRE(keystore.AddCScript(p2wpkh));
    struct Kind { const char* name; CScript spk; };
    const std::vector<Kind> kinds{
        {"P2WPKH", p2wpkh},
        {"P2PKH", GetScriptForDestination(PKHash(pub))},
        {"P2SH-P2WPKH", GetScriptForDestination(ScriptHash(p2wpkh))},
    };
    const std::vector<size_t> proof_sizes{275000, 317332, 8308};

    for (const Kind& kind : kinds) {
        // The coin being spent.
        CMutableTransaction funding;
        funding.vin.resize(1);
        funding.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{3}), 0};
        funding.vout.emplace_back(1 * COIN, kind.spk);
        const CTransaction funding_tx{funding};

        // The spend: one input, one payment, the carrier output. Signed.
        CMutableTransaction spend;
        spend.version = 2;
        spend.vin.resize(1);
        spend.vin[0].prevout = COutPoint{funding_tx.GetHash(), 0};
        spend.vout.emplace_back(COIN - 10000, p2wpkh);
        spend.vout.emplace_back(0, profile.pair->carrier_script);
        SignatureData sigdata;
        BOOST_REQUIRE_MESSAGE(SignSignature(keystore, funding_tx, spend, 0, SIGHASH_ALL, sigdata), kind.name);
        ScriptError serror;
        BOOST_REQUIRE_MESSAGE(VerifyScript(spend.vin[0].scriptSig, kind.spk, &spend.vin[0].scriptWitness,
                                           STANDARD_SCRIPT_VERIFY_FLAGS,
                                           MutableTransactionSignatureChecker(&spend, 0, funding.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL),
                                           &serror),
                              kind.name);
        const CTransaction spend_tx{spend};
        const int64_t spend_weight = GetTransactionWeight(spend_tx);
        // The same spend without the carrier output, for the cost of the output.
        CMutableTransaction plain = spend;
        plain.vout.pop_back();
        const int64_t carrier_output_weight = spend_weight - GetTransactionWeight(CTransaction{plain});
        BOOST_CHECK_EQUAL(carrier_output_weight, 4 * (8 + 1 + 34));

        for (size_t proof_bytes : proof_sizes) {
            const QSAVEBundle bundle = SmallBundle(profile, proof_bytes);
            const CMutableTransaction proof = BuildPairProofTx(
                spend_tx.GetHash(), 1, *profile.pair, Stack(profile, bundle));
            const CTransaction proof_tx{proof};
            BOOST_REQUIRE(HasPairProofTxShape(proof_tx, COutPoint{spend_tx.GetHash(), 1}, *profile.pair));
            BOOST_CHECK_EQUAL(WitnessReason(proof, profile), "");
            const int64_t proof_weight = GetTransactionWeight(proof_tx);
            const int64_t total = spend_weight + proof_weight;
            const size_t item0 = proof.vin[0].scriptWitness.stack[0].size();
            const size_t item1 = proof.vin[0].scriptWitness.stack[1].size();
            BOOST_TEST_MESSAGE("MEASURED " << kind.name << " proof_item=" << proof_bytes
                               << " spend_weight=" << spend_weight
                               << " proof_tx_weight=" << proof_weight
                               << " pair_weight=" << total
                               << " pair_vbytes=" << (total + 3) / 4
                               << " witness_items=" << item0 << "," << item1
                               << " spend_bytes=" << GetSerializeSize(TX_WITH_WITNESS(spend_tx))
                               << " proof_tx_bytes=" << GetSerializeSize(TX_WITH_WITNESS(proof_tx)));
            // The proof transaction is 66 bytes at 4 weight units and its
            // witness at 1: marker and flag, the stack count, two length
            // prefixes and two items.
            BOOST_CHECK_EQUAL(proof_weight, static_cast<int64_t>(
                66 * 4 + 2 + 1 + GetSizeOfCompactSize(item0) + item0 + GetSizeOfCompactSize(item1) + item1));
            // The carried proof costs its own bytes plus a fixed overhead.
            BOOST_CHECK_LT(proof_weight, static_cast<int64_t>(proof_bytes) + 1200);
            // One proof transaction stays inside the standard weight limit.
            BOOST_CHECK_LT(proof_weight, MAX_STANDARD_TX_WEIGHT);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
