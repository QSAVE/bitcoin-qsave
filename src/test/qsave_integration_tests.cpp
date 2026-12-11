// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: full-consensus-path integration test. Builds a spend of a registered
// P2WPKH coin with a REAL second factor (the registered route: a QD4 record
// under QD5 Profile S and an SLH-DSA-SHA2-128s signature over the input's
// transaction message), runs it through the two-phase pipeline
// (CheckQSAVEStructureAndCost -> VerifyQSAVEProofs), and asserts ACCEPT, plus
// REJECT for each variant that breaks one rule.
//
// The profile is the regtest test profile on the OP_RETURN carrier with the
// registered route as its proof system (test/util/qsave_recovery_doubles.h).
// The carrier cases (a carrier moved, re-chunked, given value, malformed in the
// reserved namespace) are rules of that carrier. The registry is the fixed
// test registry (one SLH-DSA-SHA2-128s entry; the parameter set is this test's
// choice). The anchor index is an in-memory one that holds the coin's record.
//
// The producer follows the order the rule allows:
// claims -> qsave_messages -> factor (signs the message) -> descriptor ->
// binding_header -> carriers. All non-carrier outputs (recipient) are fixed
// before the message is computed, because the message binds them. Carrier
// outputs are outside the message, so the factor can be made before they exist.
//
// This file needs the wallet library (the registration and signing code) and
// is compiled only when the wallet is enabled.

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/message.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/template.h>
#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/registered/spend_verifier.h>
#include <consensus/qsave/verifier_iface.h>
#include <consensus/qsave/verify.h>

#include <chainparams.h>           // Params()
#include <coins.h>                 // CCoinsViewCache, CoinsViewEmpty, Coin
#include <consensus/validation.h>  // TxValidationState
#include <crypto/sha256.h>         // CSHA256
#include <crypto/slhdsa.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

using namespace QSAVE;

namespace {

using Bytes = std::vector<unsigned char>;
using wallet::qsave::qd5::Registration;

// BIP39 test vector: 24 words "abandon" x23 + "art", passphrase "TREZOR".
// Published; not a wallet. The seed qsave_registered_spend_tests uses.
const char* const TEST_WALLET_SEED_HEX =
    "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971"
    "70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8";

//! The height the coin's record is anchored at: at or below the test
//! registry's height at which advance registration ends
//! (qsave_test::TEST_REGISTRY_CUTOFF) and below the spend.
constexpr int ANCHOR_HEIGHT{5};
//! The height every case validates at.
constexpr int SPEND_HEIGHT{100};

//! The fixture: the test registry in force on regtest for the suite.
struct RegisteredSpendSetup : RegTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
};

//! A store with nothing in it; the index keeps what it connects in memory.
struct MemoryStore final : registered::AnchorStore {
    std::optional<registered::Anchor> ReadAnchor(const uint256&) const override { return std::nullopt; }
};

//! 32-byte fill of `b` (uint256 has only a single-byte integer ctor). // QSAVE
uint256 Fill(unsigned char b)
{
    return uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, b)}};
}

//! SHA256(data) as a uint256 (the P2WSH program is SHA256(witness_script)). // QSAVE
uint256 Sha256Of(const Bytes& data)
{
    uint256 h;
    CSHA256().Write(data.data(), data.size()).Finalize(h.begin());
    return h;
}

//! A normal (non-QSAVE) recipient output so the tx is realistic. // QSAVE
CTxOut RecipientOutput(CAmount value)
{
    return CTxOut{value, CScript() << OP_0 << Bytes(20, 0xAB)};
}

//! A block whose coinbase carries registration records.
CBlock BlockWithRecords(const std::vector<Bytes>& records)
{
    CBlock b;
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vout.emplace_back(50, CScript() << OP_TRUE);
    for (const Bytes& r : records) cb.vout.emplace_back(0, qsave_registered_test::RecordScript(r));
    b.vtx.push_back(MakeTransactionRef(cb));
    return b;
}

//! The registration of the test seed's P2WPKH address `index` under the test
//! registry's entry. Made once a process: the SLH-DSA-SHA2-128s key generation
//! is the slow part, and the result is a function of the seed and the index.
const Registration& TestRegistration(uint32_t index)
{
    static std::map<uint32_t, Registration> cache;
    const auto it = cache.find(index);
    if (it != cache.end()) return it->second;
    Registration r;
    const wallet::qsave::qd5::RegistrationRequest req{
        slhdsa::ParamSet::SHA2_128S, wallet::qsave::qd5::PROFILE_S_SUGGESTED_AUTHORITY_PROFILE,
        /*format_id=*/0x41, /*network_id=*/3, /*source_family=*/0x02 /*P2WPKH*/,
        /*account=*/0, /*change=*/0, index, /*revision=*/0};
    BOOST_REQUIRE(wallet::qsave::qd5::BuildRegistration(ParseHex(TEST_WALLET_SEED_HEX), req, r));
    return cache.emplace(index, std::move(r)).first->second;
}

//! The factor of `reg` for a transaction message: the record, the blind, the
//! source proof, the SLH-DSA public key and the signature over the
//! authorization message. Signing is deterministic (no added randomness), so a
//! (registration, message) pair is signed once a process.
Bytes FactorFor(const registered::RegistryEntry& entry, uint32_t reg_index, const uint256& message)
{
    static std::map<std::pair<uint32_t, uint256>, Bytes> cache;
    const auto key = std::make_pair(reg_index, message);
    const auto it = cache.find(key);
    if (it != cache.end()) return it->second;
    const Registration& reg = TestRegistration(reg_index);
    const wallet::qsave::qd5::Hash32 am = wallet::qsave::qd5::AuthorizationMessage(
        entry.factor_id, entry.factor_version, std::span<const unsigned char>{message.begin(), 32});
    Bytes sig;
    BOOST_REQUIRE(wallet::qsave::qd5::SignAuthorization(slhdsa::ParamSet::SHA2_128S, reg.key.sk, am, /*addrnd=*/{}, sig));
    Bytes factor = registered::EncodeFactor(reg.record, reg.commitment_blind, reg.bip322_full_signature, reg.key.pk, sig);
    cache.emplace(key, factor);
    return factor;
}

//! An input the bundle does NOT claim (used by the unclaimed-input tests): it
//! is part of the transaction the message binds, and it carries no factor.
using ExtraInput = std::pair<COutPoint, CTxOut>;

ExtraInput UnclaimedP2WPKHInput()
{
    return {COutPoint{Txid::FromUint256(Fill(0x22)), 0},
            CTxOut{30000, CScript() << OP_0 << Bytes(20, 0x77)}};
}

//! The transaction message of the one claim, over the transaction without its
//! carriers. Carrier outputs are outside the message, so this is the value
//! Phase B computes over the final transaction.
uint256 ClaimMessage(const QSAVEProductionProfile& profile, const QSAVEClaim& claim,
                     const COutPoint& prevout, const CTxOut& spent, const CTxOut& recipient,
                     const std::vector<ExtraInput>& extra_inputs)
{
    CMutableTransaction skel;
    skel.vin.emplace_back(prevout); // nSequence defaults to SEQUENCE_FINAL
    for (const ExtraInput& e : extra_inputs) skel.vin.emplace_back(e.first);
    skel.vout.push_back(recipient);
    const CTransaction skel_tx{skel};

    const QSAVETransactionView skel_view = BuildQSAVETransactionView(
        skel_tx, registered::REGISTERED_LANE_PROOF_SYSTEM_ID, profile.activation_id,
        QSAVEBindingHeader{}, QSAVETransportHeader{}, profile.spend_magic);
    std::vector<CTxOut> spent_by_input{spent};
    for (const ExtraInput& e : extra_inputs) spent_by_input.push_back(e.second);
    const std::vector<uint256> messages = ComputeQSAVEMessages(
        skel_view, skel_tx, spent_by_input, {claim},
        ConsensusDomain(profile.network_id, profile.activation_id,
                        profile.canonical_encoding_id, profile.carrier_format_id,
                        profile.cost_table_id),
        profile.network_id, profile.activation_id, /*bundle_version=*/1,
        registered::REGISTERED_LANE_PROOF_SYSTEM_ID, AggregationMode::PER_TRANSACTION,
        SpendTxidBindingForCarrier(profile.carrier_kind));
    BOOST_REQUIRE_EQUAL(messages.size(), 1U);
    return messages[0];
}

//! A bundle of the registered lane for one claim: one PER_TRANSACTION
//! descriptor covering it, and `factor` as that descriptor's proof payload.
QSAVEBundle LaneBundle(const QSAVEProductionProfile& profile, const QSAVEClaim& claim,
                       const uint256& message, const Bytes& factor)
{
    const ProofSystemProfile* ps = profile.FindProofSystem(registered::REGISTERED_LANE_PROOF_SYSTEM_ID);
    BOOST_REQUIRE(ps != nullptr);
    const std::vector<QSAVEClaim> claims{claim};

    QSAVEProofDescriptor desc;
    desc.proof_payload_index = 0;
    desc.aggregation_mode = AggregationMode::PER_TRANSACTION;
    desc.first_claim_index = 0;
    desc.claim_count = 1;
    desc.claims_root = ClaimsRoot(claims);
    desc.qsave_messages_root = QsaveMessagesRoot({message});
    desc.verifier_id = ps->verifier_id;
    desc.proof_shape_id = ps->proof_shape_id;
    desc.proof_public_inputs_hash = ProofPublicInputsHash(
        profile.network_id, profile.activation_id, registered::REGISTERED_LANE_PROOF_SYSTEM_ID,
        ps->verifier_id, ps->proof_shape_id, AggregationMode::PER_TRANSACTION,
        /*first_claim_index=*/0, /*claim_count=*/1, desc.claims_root, desc.qsave_messages_root,
        DirectStarkAuthorizationProofsRoot(), DirectAuthorizationPublicInputsRoot(claims));

    QSAVEBundle bundle;
    bundle.version = 1;
    bundle.proof_system_id = registered::REGISTERED_LANE_PROOF_SYSTEM_ID;
    bundle.activation_id = profile.activation_id;
    bundle.aggregation_mode = AggregationMode::PER_TRANSACTION;
    bundle.claims = claims;
    bundle.proof_descriptors = {desc};
    bundle.proofs = {factor};
    bundle.metadata = {};
    bundle.binding_header.claims_root = BindingClaimsRoot(bundle.claims);
    bundle.binding_header.proof_descriptor_root = ProofDescriptorRoot(bundle.proof_descriptors);
    bundle.binding_header.metadata_hash = BundleMetadataHash(bundle.metadata);
    bundle.binding_header.binding_flags = 0;
    return bundle;
}

//! Everything a test needs to assemble the spending transaction the bundle was
//! built for. // QSAVE
struct BuiltSpend {
    QSAVEBundle bundle;
    CScript prevout_spk;
    CAmount prevout_amount{0};
    COutPoint prevout;
    CTxOut recipient;   //!< the single non-carrier output the message binds
    uint256 message;    //!< the transaction message the factor signs
};

//! A one-claim spend of the registered P2WPKH coin of TestRegistration(0),
//! with its real factor. The recipient is fixed here (the message binds every
//! non-carrier output); the caller reuses `recipient` and the prevout
//! verbatim, appending only the zero-value carriers. // QSAVE
BuiltSpend BuildRegisteredSpend(const QSAVEProductionProfile& profile, const registered::Registry& registry,
                                const std::vector<ExtraInput>& extra_inputs = {})
{
    const Registration& reg = TestRegistration(0);
    BuiltSpend out;
    out.prevout_spk = CScript(reg.script_pub_key.begin(), reg.script_pub_key.end());
    out.prevout_amount = 500000;
    out.prevout = COutPoint{Txid::FromUint256(Fill(0x11)), 0};
    out.recipient = RecipientOutput(400000);

    // The claim of the lane: HD_WALLET_ROOT, commitment_id = the record's
    // commitment root (registered/lane.h).
    QSAVEClaim claim;
    claim.input_index = 0;
    claim.prevout = out.prevout;
    claim.prevout_script_type = PrevoutScriptType::P2WPKH;
    claim.auth_mode = AuthMode::HD_WALLET_ROOT;
    claim.commitment_id = uint256{std::span<const unsigned char>{reg.leaf_hash}};
    claim.policy_id = uint256{};
    claim.proof_descriptor_index = 0;
    claim.aggregate_claim_index = 0;
    claim.claim_metadata_hash = EmptyClaimMetadataHash();

    out.message = ClaimMessage(profile, claim, out.prevout, CTxOut{out.prevout_amount, out.prevout_spk},
                               out.recipient, extra_inputs);
    BOOST_REQUIRE(!registry.entries.empty());
    out.bundle = LaneBundle(profile, claim, out.message, FactorFor(registry.entries[0], 0, out.message));
    return out;
}

//! Encode `bundle` into zero-value OP_RETURN carrier outputs at vout[first_carrier_vout ...]. // QSAVE
bool MakeCarrierOutputs(const QSAVEBundle& bundle, const QSAVEProductionProfile& profile,
                        uint32_t first_carrier_vout, std::vector<CTxOut>& carriers_out,
                        const char*& reason)
{
    return BuildQSAVECarrierOutputs(bundle, profile.spend_magic, first_carrier_vout,
                                    profile.consensus_limits, carriers_out, reason);
}

//! Assemble the spending tx: vin[0] spends the registered coin, vout[0] is the
//! recipient (the caller may override it to test mutation), vout[1..] are the
//! carriers. The first-factor signature is not part of these checks. // QSAVE
CTransaction AssembleSpendTx(const COutPoint& prevout, const std::vector<CTxOut>& carriers,
                             const CTxOut& recipient,
                             const std::vector<ExtraInput>& extra_inputs = {})
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(prevout);
    for (const ExtraInput& e : extra_inputs) mtx.vin.emplace_back(e.first);
    mtx.vout.push_back(recipient);
    for (const CTxOut& c : carriers) mtx.vout.push_back(c);
    return CTransaction{mtx};
}

struct Run {
    bool phase_a{false};
    bool phase_b{false};
    bool has_job{false};
    std::string reason;
    int64_t cost{0};
};

//! Phase A, then Phase B if Phase A left a job. `chain` is what a caller that
//! holds the chain state passes: the registry and the anchor index.
Run RunBoth(const CTransaction& tx, const CCoinsViewCache& view, const QSAVEProductionProfile& profile,
            const ChainContext* chain, bool mandatory = true, bool optional = true)
{
    Run r;
    DeploymentState dep;
    dep.optional_active = optional;
    dep.mandatory_active = mandatory;
    TxValidationState a_state;
    std::optional<PendingVerify> job;
    r.phase_a = CheckQSAVEStructureAndCost(tx, view, SPEND_HEIGHT, dep, profile, a_state, job, r.cost,
                                           /*proof_tx=*/nullptr, chain);
    if (!r.phase_a) {
        r.reason = a_state.GetRejectReason();
        return r;
    }
    if (!job.has_value()) {
        r.phase_b = true;
        return r;
    }
    r.has_job = true;
    TxValidationState b_state;
    r.phase_b = VerifyQSAVEProofs(*job, tx, profile, GetGlobalQSAVEVerifierRegistry(), b_state);
    if (!r.phase_b) r.reason = b_state.GetRejectReason();
    return r;
}

//! The accepted spend and what it is checked against. Each case starts from
//! this and breaks one thing.
struct Accepted {
    std::optional<QSAVEProductionProfile> profile;
    std::shared_ptr<const registered::Registry> registry;
    MemoryStore store;
    registered::AnchorIndex anchors{store};
    ChainContext chain;
    BuiltSpend bb;
    std::vector<CTxOut> carriers;
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    std::vector<ExtraInput> extra;

    explicit Accepted(std::vector<ExtraInput> extra_inputs = {}) : extra(std::move(extra_inputs))
    {
        std::string error;
        profile = qsave_test::BuildRecoveryProfile(/*optional_height=*/1, /*mandatory_height=*/std::numeric_limits<int>::max(), {}, &error);
        BOOST_REQUIRE_MESSAGE(profile.has_value(), error);
        BOOST_REQUIRE(profile->carrier_kind == CarrierKind::OUTPUT_OP_RETURN);
        registry = registered::ActiveRegistry(ChainType::REGTEST);
        BOOST_REQUIRE(registry != nullptr);
        BOOST_REQUIRE(ANCHOR_HEIGHT <= registry->watermark_cutoff_height);
        // The coin's record, mined before advance registration ends.
        BOOST_REQUIRE_EQUAL(anchors.ConnectBlock(BlockWithRecords({TestRegistration(0).record}), ANCHOR_HEIGHT, *registry), 1U);
        chain.lane = registered::LaneContext{registry, &anchors};

        bb = BuildRegisteredSpend(*profile, *registry, extra);
        const char* r = nullptr;
        BOOST_REQUIRE_MESSAGE(MakeCarrierOutputs(bb.bundle, *profile, /*first_carrier_vout=*/1, carriers, r),
                              "carrier encode failed: " << (r ? r : "?"));
        BOOST_REQUIRE(!carriers.empty());
        view.AddCoin(bb.prevout, Coin{CTxOut{bb.prevout_amount, bb.prevout_spk}, /*nHeight=*/1, /*coinbase=*/false}, false);
        for (const ExtraInput& e : extra) view.AddCoin(e.first, Coin{e.second, 1, false}, false);
    }
    Accepted(const Accepted&) = delete; // `chain` points into this object

    CTransaction Tx() const { return AssembleSpendTx(bb.prevout, carriers, bb.recipient, extra); }

    //! Re-derive the binding header for an edited bundle and re-encode it, so
    //! every carrier self-commitment is consistent and only the edited rule
    //! can fail.
    CTransaction TxFor(QSAVEBundle bundle, uint32_t first_carrier_vout = 1) const
    {
        bundle.binding_header.claims_root = BindingClaimsRoot(bundle.claims);
        bundle.binding_header.proof_descriptor_root = ProofDescriptorRoot(bundle.proof_descriptors);
        std::vector<CTxOut> c;
        const char* r = nullptr;
        BOOST_REQUIRE(MakeCarrierOutputs(bundle, *profile, first_carrier_vout, c, r));
        return AssembleSpendTx(bb.prevout, c, bb.recipient, extra);
    }

    Run Check(const CTransaction& tx, bool mandatory = true, bool optional = true) const
    {
        return RunBoth(tx, view, *profile, &chain, mandatory, optional);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_integration_tests, RegisteredSpendSetup)

// =====================================================================
// FULL ACCEPT PATH: a spend of a registered coin with its real factor passes
// Phase A (CheckQSAVEStructureAndCost) AND Phase B (VerifyQSAVEProofs).
// =====================================================================
BOOST_AUTO_TEST_CASE(full_accept_path)
{
    Accepted a;
    const CTransaction tx = a.Tx();

    DeploymentState dep;
    dep.optional_active = true;
    dep.mandatory_active = true;

    // Phase A: structure + cost. Must ACCEPT and emit a Phase-B job that holds
    // what the index said about the factor's record.
    TxValidationState a_state;
    std::optional<PendingVerify> job;
    int64_t cost = -1;
    const bool a_ok = CheckQSAVEStructureAndCost(tx, a.view, SPEND_HEIGHT, dep, *a.profile, a_state, job, cost,
                                                 /*proof_tx=*/nullptr, &a.chain);
    BOOST_CHECK_MESSAGE(a_ok, "Phase A rejected: " << a_state.GetRejectReason());
    BOOST_CHECK(a_state.IsValid());
    BOOST_REQUIRE(job.has_value());
    BOOST_REQUIRE(job->registered_lane.has_value());
    BOOST_REQUIRE_EQUAL(job->registered_lane->anchors.size(), 1U);
    BOOST_REQUIRE(job->registered_lane->anchors[0].has_value());
    BOOST_CHECK_EQUAL(job->registered_lane->spend_height, SPEND_HEIGHT);
    BOOST_CHECK_EQUAL(cost, registered::LanePerClaimCost(*a.registry));

    // Phase B: the six steps of the registered factor against the signed
    // transaction message. Must ACCEPT.
    TxValidationState b_state;
    const bool b_ok = VerifyQSAVEProofs(*job, tx, *a.profile, GetGlobalQSAVEVerifierRegistry(), b_state);
    BOOST_CHECK_MESSAGE(b_ok, "Phase B rejected: " << b_state.GetRejectReason() << " " << b_state.GetDebugMessage());
    BOOST_CHECK(b_state.IsValid());

    // The same in the optional window.
    const Run o = a.Check(tx, /*mandatory=*/false);
    BOOST_CHECK_MESSAGE(o.phase_a && o.has_job && o.phase_b, o.reason);
}

// =====================================================================
// REJECT: a factor with one byte of its signature changed, same length, is
// rejected by Phase B (the accept path's negative twin through the full
// pipeline). Phase A checks structure, cost and the index only.
// =====================================================================
BOOST_AUTO_TEST_CASE(accept_path_rejects_tampered_proof)
{
    Accepted a;
    QSAVEBundle b = a.bb.bundle;
    BOOST_REQUIRE(b.proofs[0].size() > 40);
    b.proofs[0].back() ^= 0xFF;

    const Run r = a.Check(a.TxFor(b));
    BOOST_CHECK(r.phase_a);
    BOOST_CHECK(r.has_job);
    BOOST_CHECK(!r.phase_b);
    BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
}

// =====================================================================
// REJECT: mutating a non-carrier output (recipient value) AFTER the factor was
// made makes Phase B recompute qsave_messages_root over the live tx, which no
// longer matches the descriptor -> reject. The message binds the non-carrier
// outputs.
// =====================================================================
BOOST_AUTO_TEST_CASE(accept_path_rejects_mutated_recipient)
{
    Accepted a;
    // A DIFFERENT recipient value than the one the message was computed over.
    const CTransaction tx = AssembleSpendTx(a.bb.prevout, a.carriers, RecipientOutput(399999));
    const Run r = a.Check(tx);
    BOOST_CHECK(r.phase_a);
    BOOST_CHECK(r.has_job);
    BOOST_CHECK(!r.phase_b);
    // qsave_messages_root recomputed over the mutated output != desc.qsave_messages_root.
    BOOST_CHECK_EQUAL(r.reason, errors::MALFORMED_QSAVE_BUNDLE);

    // With the descriptor recomputed for the mutated transaction (anyone can
    // do that), the factor signs another message: invalid.
    QSAVEBundle b = a.bb.bundle;
    const uint256 other_message = ClaimMessage(*a.profile, b.claims[0], a.bb.prevout,
                                               CTxOut{a.bb.prevout_amount, a.bb.prevout_spk}, RecipientOutput(399999), {});
    BOOST_REQUIRE(other_message != a.bb.message);
    b = LaneBundle(*a.profile, b.claims[0], other_message, b.proofs[0]);
    std::vector<CTxOut> c;
    const char* reason = nullptr;
    BOOST_REQUIRE(MakeCarrierOutputs(b, *a.profile, 1, c, reason));
    const Run s = a.Check(AssembleSpendTx(a.bb.prevout, c, RecipientOutput(399999)));
    BOOST_CHECK(s.phase_a);
    BOOST_CHECK(!s.phase_b);
    BOOST_CHECK_EQUAL(s.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
}

// =====================================================================
// The registered factor is checked against the chain state Phase A was given
// and against nothing else.
// =====================================================================
BOOST_AUTO_TEST_CASE(registered_factor_needs_the_registry_and_the_anchor)
{
    Accepted a;
    const CTransaction tx = a.Tx();
    // No chain state (the caller cannot read the index): refused in Phase A.
    for (const bool mandatory : {true, false}) {
        const Run r = RunBoth(tx, a.view, *a.profile, /*chain=*/nullptr, mandatory);
        BOOST_CHECK(!r.phase_a);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    }
    // Another registry than the one the profile's lane was built for.
    {
        ChainContext other;
        other.lane = registered::LaneContext{
            std::make_shared<const registered::Registry>(
                qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, qsave_test::TEST_REGISTRY_CUTOFF + 1)),
            &a.anchors};
        const Run r = RunBoth(tx, a.view, *a.profile, &other);
        BOOST_CHECK(!r.phase_a);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    }
    // An index that does not hold the record: the factor is not a factor.
    {
        const MemoryStore store;
        const registered::AnchorIndex empty{store};
        ChainContext unanchored;
        unanchored.lane = registered::LaneContext{a.registry, &empty};
        const Run r = RunBoth(tx, a.view, *a.profile, &unanchored);
        BOOST_CHECK(r.phase_a);
        BOOST_CHECK(!r.phase_b);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    }
    // A record mined after advance registration ends is not indexed, and the spend is invalid.
    {
        const MemoryStore store;
        registered::AnchorIndex late{store};
        BOOST_CHECK_EQUAL(late.ConnectBlock(BlockWithRecords({TestRegistration(0).record}),
                                            a.registry->watermark_cutoff_height + 1, *a.registry), 0U);
        ChainContext ctx;
        ctx.lane = registered::LaneContext{a.registry, &late};
        const Run r = RunBoth(tx, a.view, *a.profile, &ctx);
        BOOST_CHECK(r.phase_a);
        BOOST_CHECK(!r.phase_b);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    }
    // A claim whose commitment is not the record's commitment root. The
    // commitment is in the message, so the descriptor is recomputed; the
    // factor is the accepted one.
    {
        QSAVEClaim claim = a.bb.bundle.claims[0];
        claim.commitment_id = Fill(0x55);
        const uint256 message = ClaimMessage(*a.profile, claim, a.bb.prevout,
                                             CTxOut{a.bb.prevout_amount, a.bb.prevout_spk}, a.bb.recipient, {});
        const Run r = a.Check(a.TxFor(LaneBundle(*a.profile, claim, message, a.bb.bundle.proofs[0])));
        BOOST_CHECK(r.phase_a);
        BOOST_CHECK(!r.phase_b);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    }
}

// =====================================================================
// A SCRIPT_POLICY_ROOT claim is refused in Phase A: the claim
// is carried by a bundle of the registered lane, the proof system this
// profile has, and no proof system of the profile declares the mode.
// =====================================================================
BOOST_AUTO_TEST_CASE(rejects_policy_not_committing_cx)
{
    Accepted a; // for the profile, the chain context and a well-formed factor
    const uint256 cx = Fill(0x5C);
    for (const bool bind_cx : {false, true}) {
        // bind_cx: PUSH32(Cx) OP_DROP <policy>. Otherwise plain OP_1, which
        // does not commit Cx, yet the claim asserts commitment_id = Cx.
        const CScript witness_script = bind_cx ? (CScript() << Bytes(cx.begin(), cx.end()) << OP_DROP << OP_1)
                                               : (CScript() << OP_1);
        const Bytes witness_bytes(witness_script.begin(), witness_script.end());
        const uint256 ws_sha = Sha256Of(witness_bytes);
        const CScript prevout_spk = CScript() << OP_0 << Bytes(ws_sha.begin(), ws_sha.end());
        const COutPoint prevout{Txid::FromUint256(Fill(0x33)), 0};
        const CTxOut spent{500000, prevout_spk};
        const CTxOut recipient = RecipientOutput(400000);

        QSAVEClaim claim;
        claim.input_index = 0;
        claim.prevout = prevout;
        claim.prevout_script_type = PrevoutScriptType::P2WSH;
        claim.auth_mode = AuthMode::SCRIPT_POLICY_ROOT;
        claim.commitment_id = cx;
        claim.policy_id = Fill(0x66);
        claim.proof_descriptor_index = 0;
        claim.aggregate_claim_index = 0;
        claim.claim_metadata_hash = EmptyClaimMetadataHash();
        claim.script_matching.present = true;
        claim.script_matching.script_hash = ws_sha;

        const uint256 message = ClaimMessage(*a.profile, claim, prevout, spent, recipient, {});
        const QSAVEBundle bundle = LaneBundle(*a.profile, claim, message, a.bb.bundle.proofs[0]);
        std::vector<CTxOut> carriers;
        const char* enc_reason = nullptr;
        BOOST_REQUIRE(MakeCarrierOutputs(bundle, *a.profile, 1, carriers, enc_reason));
        CMutableTransaction mtx{AssembleSpendTx(prevout, carriers, recipient)};
        mtx.vin[0].scriptWitness.stack.push_back(witness_bytes);
        const CTransaction tx{mtx};

        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        view.AddCoin(prevout, Coin{spent, 1, false}, false);

        const Run r = RunBoth(tx, view, *a.profile, &a.chain);
        BOOST_TEST_CONTEXT("bind_cx=" << bind_cx)
        {
            // The lane declares HD_WALLET_ROOT
            // alone, so a SCRIPT_POLICY_ROOT claim in a bundle of the lane is
            // refused in Phase A, bound or not, and no job is made. (The
            // cross-check itself is tested in qsave_crosscheck_tests.)
            BOOST_CHECK(!r.phase_a);
            BOOST_CHECK(!r.has_job);
            BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_UNSUPPORTED_AUTH_MODE);
        }
    }
}

// A P2PK coin has no automatic factor: the table permits no auth mode for the
// class, so a P2PK claim is refused in Phase A. And a claim whose auth mode
// the bundle's proof system does not declare is refused in Phase A, whatever
// the table permits for its class.
BOOST_AUTO_TEST_CASE(p2pk_claim_and_undeclared_mode_are_refused_in_phase_a)
{
    Accepted a;
    const auto run_claim = [&](const CScript& prevout_spk, PrevoutScriptType type, AuthMode mode) {
        const COutPoint prevout{Txid::FromUint256(Fill(0x34)), 0};
        const CTxOut spent{500000, prevout_spk};
        const CTxOut recipient = RecipientOutput(400000);
        QSAVEClaim claim = a.bb.bundle.claims[0];
        claim.prevout = prevout;
        claim.prevout_script_type = type;
        claim.auth_mode = mode;
        const uint256 message = ClaimMessage(*a.profile, claim, prevout, spent, recipient, {});
        const QSAVEBundle bundle = LaneBundle(*a.profile, claim, message, a.bb.bundle.proofs[0]);
        std::vector<CTxOut> carriers;
        const char* enc_reason = nullptr;
        BOOST_REQUIRE(MakeCarrierOutputs(bundle, *a.profile, 1, carriers, enc_reason));
        const CTransaction tx{AssembleSpendTx(prevout, carriers, recipient)};
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        view.AddCoin(prevout, Coin{spent, 1, false}, false);
        return std::vector<Run>{RunBoth(tx, view, *a.profile, &a.chain, /*mandatory=*/true),
                                RunBoth(tx, view, *a.profile, &a.chain, /*mandatory=*/false)};
    };
    const Bytes pubkey33 = [] { Bytes k(33, 0x02); k[1] = 0x79; return k; }();
    const CScript p2pk = CScript() << pubkey33 << OP_CHECKSIG;
    BOOST_REQUIRE(ClassifyPrevout(CTxOut{1, p2pk}, CTxIn{}) == PrevoutScriptType::P2PK);
    // P2PK, with each mode; the first is the one the lane declares.
    for (const AuthMode mode : {AuthMode::HD_WALLET_ROOT, AuthMode::ACCOUNT_ROOT, AuthMode::SCRIPT_POLICY_ROOT}) {
        for (const Run& r : run_claim(p2pk, PrevoutScriptType::P2PK, mode)) {
            BOOST_CHECK(!r.phase_a);
            BOOST_CHECK(!r.has_job);
            BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_UNSUPPORTED_AUTH_MODE);
        }
    }
    // A P2WPKH coin (the accepted spend's own script) with ACCOUNT_ROOT: the
    // table permits the mode for the class; the lane does not declare it.
    BOOST_REQUIRE(ValidateAuthModeForScriptType(PrevoutScriptType::P2WPKH, AuthMode::ACCOUNT_ROOT));
    for (const Run& r : run_claim(a.bb.prevout_spk, PrevoutScriptType::P2WPKH, AuthMode::ACCOUNT_ROOT)) {
        BOOST_CHECK(!r.phase_a);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_UNSUPPORTED_AUTH_MODE);
    }
    // Control: the same builder with the declared mode passes Phase A (the
    // factor is for another message, so Phase B refuses it).
    for (const Run& r : run_claim(a.bb.prevout_spk, PrevoutScriptType::P2WPKH, AuthMode::HD_WALLET_ROOT)) {
        BOOST_CHECK_MESSAGE(r.phase_a, r.reason);
        BOOST_CHECK(!r.phase_b);
    }
}

// =====================================================================
// Each case starts from the
// transaction full_accept_path accepts and breaks one thing.
// =====================================================================

BOOST_AUTO_TEST_CASE(m5_baseline_is_accepted)
{
    Accepted a;
    const Run r = a.Check(a.Tx());
    BOOST_CHECK_MESSAGE(r.phase_a && r.has_job && r.phase_b, r.reason);
    BOOST_CHECK(a.carriers.size() > 2); // the split is exercised
    // Sizes of the carriers, logged for reference.
    size_t binding_bytes = 0, proof_region_bytes = 0, carrier_output_bytes = 0;
    for (const CTxOut& c : a.carriers) carrier_output_bytes += GetSerializeSize(c);
    for (const QSAVECarrier& c : ExtractQSAVECarriers(a.Tx(), a.profile->spend_magic)) {
        (c.chunk.chunk_role == ChunkRole::BINDING_DATA ? binding_bytes : proof_region_bytes) +=
            c.chunk.chunk_payload.size();
    }
    BOOST_TEST_MESSAGE("carrier sizes: carriers=" << a.carriers.size() << " binding_data_bytes=" << binding_bytes
                       << " proof_region_bytes=" << proof_region_bytes
                       << " factor_bytes=" << a.bb.bundle.proofs[0].size()
                       << " carrier_output_bytes=" << carrier_output_bytes
                       << " tx_weight=" << GetTransactionWeight(a.Tx()));
}

// 3.4: moving a carrier.
BOOST_AUTO_TEST_CASE(moving_a_carrier_invalidates_the_spend)
{
    Accepted a;
    // (a) The outputs reordered as they stand: the carriers still say where
    // they were, so the layout commitment no longer matches.
    {
        CMutableTransaction mtx{a.Tx()};
        std::rotate(mtx.vout.begin(), mtx.vout.begin() + 1, mtx.vout.end()); // recipient last
        const Run r = a.Check(CTransaction{mtx});
        BOOST_CHECK(!r.phase_a);
        BOOST_CHECK_EQUAL(r.reason, errors::MALFORMED_QSAVE_BUNDLE);
    }
    // (b) The carriers re-encoded for their new position, every commitment
    // recomputed (anyone can do this; nothing in a carrier is secret). Only
    // the placement rule stands in the way.
    {
        std::vector<CTxOut> moved;
        const char* reason = nullptr;
        BOOST_REQUIRE(MakeCarrierOutputs(a.bb.bundle, *a.profile, /*first_carrier_vout=*/0, moved, reason));
        CMutableTransaction mtx{a.Tx()};
        mtx.vout.clear();
        for (const CTxOut& c : moved) mtx.vout.push_back(c);
        mtx.vout.push_back(a.bb.recipient);
        const Run r = a.Check(CTransaction{mtx});
        BOOST_CHECK(!r.phase_a);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
        // The same in the optional window.
        const Run o = a.Check(CTransaction{mtx}, /*mandatory=*/false);
        BOOST_CHECK(!o.phase_a);
        BOOST_CHECK_EQUAL(o.reason, errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
    }
}

// 3.4: re-chunking.
BOOST_AUTO_TEST_CASE(rechunking_a_carrier_invalidates_the_spend)
{
    Accepted a;
    QSAVEConsensusLimits smaller = a.profile->consensus_limits;
    smaller.max_chunk_payload_bytes = a.profile->consensus_limits.max_chunk_payload_bytes - 1;
    std::vector<CTxOut> rechunked;
    const char* reason = nullptr;
    BOOST_REQUIRE(BuildQSAVECarrierOutputs(a.bb.bundle, a.profile->spend_magic, 1, smaller, rechunked, reason));
    BOOST_REQUIRE(rechunked.size() >= a.carriers.size());
    BOOST_REQUIRE(rechunked.size() <= a.profile->consensus_limits.max_spend_chunks_per_tx);
    const Run r = a.Check(AssembleSpendTx(a.bb.prevout, rechunked, a.bb.recipient));
    BOOST_CHECK(!r.phase_a);
    BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
}

// 3.4: value in a carrier.
BOOST_AUTO_TEST_CASE(value_in_a_carrier_invalidates_the_spend)
{
    Accepted a;
    for (size_t i : {size_t{0}, a.carriers.size() - 1}) {
        std::vector<CTxOut> c = a.carriers;
        c[i].nValue = 1;
        const Run r = a.Check(AssembleSpendTx(a.bb.prevout, c, a.bb.recipient));
        BOOST_CHECK(!r.phase_a);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CARRIER_VALUE_NONZERO);
    }
}

// 3.4: claim.prevout must be the outpoint of the claimed input.
BOOST_AUTO_TEST_CASE(claim_prevout_must_equal_the_input_outpoint)
{
    Accepted a;
    QSAVEBundle b = a.bb.bundle;
    b.claims[0].prevout = COutPoint{Txid::FromUint256(Fill(0x12)), 0};
    Run r = a.Check(a.TxFor(b));
    BOOST_CHECK(!r.phase_a);
    BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CLAIM_PREVOUT_MISMATCH);
    b.claims[0].prevout = COutPoint{a.bb.prevout.hash, 1}; // right txid, wrong index
    r = a.Check(a.TxFor(b));
    BOOST_CHECK(!r.phase_a);
    BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CLAIM_PREVOUT_MISMATCH);
    // And in the optional window.
    r = a.Check(a.TxFor(b), /*mandatory=*/false);
    BOOST_CHECK(!r.phase_a);
    BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CLAIM_PREVOUT_MISMATCH);
}

// 3.4 and 3.6: a malformed carrier in the reserved namespace.
BOOST_AUTO_TEST_CASE(malformed_carrier_in_the_reserved_namespace)
{
    Accepted a;
    const QSAVEProductionProfile& profile = *a.profile;
    const std::vector<unsigned char>& magic = profile.spend_magic;

    // The serialized magic field, then bytes that are not a chunk.
    std::vector<unsigned char> garbage{static_cast<unsigned char>(magic.size())};
    garbage.insert(garbage.end(), magic.begin(), magic.end());
    garbage.insert(garbage.end(), {0xDE, 0xAD, 0xBE, 0xEF});

    // A well-formed chunk, for the framing variants.
    const CScript good = a.carriers[0].scriptPubKey;
    qsave_spend_chunk chunk0;
    {
        std::vector<unsigned char> push;
        opcodetype op;
        CScript::const_iterator pc = good.begin();
        BOOST_REQUIRE(good.GetOp(pc, op) && op == OP_RETURN);
        BOOST_REQUIRE(good.GetOp(pc, op, push));
        SpanReader{push} >> chunk0;
    }
    DataStream chunk_stream;
    chunk_stream << chunk0;
    const std::vector<unsigned char> chunk_bytes(UCharCast(chunk_stream.data()),
                                                 UCharCast(chunk_stream.data()) + chunk_stream.size());

    struct Variant { const char* label; CScript spk; };
    std::vector<Variant> variants;
    variants.push_back({"magic then garbage", CScript() << OP_RETURN << garbage});
    {
        CScript s = good;
        s << OP_1; // a well-formed chunk followed by another opcode
        variants.push_back({"trailing opcode", s});
    }
    {
        std::vector<unsigned char> longer = chunk_bytes;
        longer.push_back(0x00); // trailing byte after the chunk
        variants.push_back({"trailing byte in the push", CScript() << OP_RETURN << longer});
    }
    {
        // Non-minimal push: OP_PUSHDATA2 for a payload a shorter form carries.
        BOOST_REQUIRE(chunk_bytes.size() < 0xFFFF);
        CScript s;
        s << OP_RETURN;
        s.push_back(OP_PUSHDATA2);
        s.push_back(chunk_bytes.size() & 0xFF);
        s.push_back(chunk_bytes.size() >> 8);
        s.insert(s.end(), chunk_bytes.begin(), chunk_bytes.end());
        if (chunk_bytes.size() <= 0xFF) variants.push_back({"non-minimal push", s});
    }
    {
        // Truncated push: the length says more than is there.
        CScript s;
        s << OP_RETURN;
        s.push_back(OP_PUSHDATA1);
        s.push_back(0xF0);
        s.insert(s.end(), garbage.begin(), garbage.end());
        variants.push_back({"truncated push", s});
    }

    for (const Variant& v : variants) {
        BOOST_TEST_CONTEXT(v.label)
        {
            BOOST_REQUIRE(IsInQSAVESpendNamespace(v.spk, magic));
            // On a transaction that is otherwise the accepted spend.
            CMutableTransaction mtx{a.Tx()};
            mtx.vout.insert(mtx.vout.begin(), CTxOut{0, v.spk});
            Run r = a.Check(CTransaction{mtx}, /*mandatory=*/true);
            BOOST_CHECK(!r.phase_a);
            BOOST_CHECK_EQUAL(r.reason, errors::MALFORMED_QSAVE_CARRIER);
            // Optional window: invalid by consensus.
            r = a.Check(CTransaction{mtx}, /*mandatory=*/false);
            BOOST_CHECK(!r.phase_a);
            BOOST_CHECK_EQUAL(r.reason, errors::MALFORMED_QSAVE_CARRIER);
            // Alone on a transaction with no bundle, optional window: invalid.
            CMutableTransaction lone;
            lone.vin.emplace_back(a.bb.prevout);
            lone.vout.push_back(a.bb.recipient);
            lone.vout.emplace_back(0, v.spk);
            r = a.Check(CTransaction{lone}, /*mandatory=*/false);
            BOOST_CHECK(!r.phase_a);
            BOOST_CHECK_EQUAL(r.reason, errors::MALFORMED_QSAVE_CARRIER);
            // Before the optional height QSAVE has no meaning: valid.
            r = a.Check(CTransaction{lone}, /*mandatory=*/false, /*optional=*/false);
            BOOST_CHECK(r.phase_a);
        }
    }

    // One bit off the magic is outside the namespace and is ignored.
    std::vector<unsigned char> other = garbage;
    other[1] ^= 0x01;
    const CScript outside = CScript() << OP_RETURN << other;
    BOOST_CHECK(!IsInQSAVESpendNamespace(outside, magic));
    CMutableTransaction lone;
    lone.vin.emplace_back(a.bb.prevout);
    lone.vout.push_back(a.bb.recipient);
    lone.vout.emplace_back(0, outside);
    BOOST_CHECK(a.Check(CTransaction{lone}, /*mandatory=*/false).phase_a);
}

// 3.5: factor stripping.
BOOST_AUTO_TEST_CASE(stripped_or_corrupted_factor_never_becomes_recovery)
{
    Accepted a;
    // Carriers removed: the spender-selected output has no valid form.
    const Run stripped = a.Check(AssembleSpendTx(a.bb.prevout, {}, a.bb.recipient));
    BOOST_CHECK(!stripped.phase_a);
    BOOST_CHECK_EQUAL(stripped.reason, errors::QSAVE_RECOVERY_RECORD_MISSING);
    // Factor payload carriers removed, binding data kept.
    {
        std::vector<CTxOut> partial(a.carriers.begin(), a.carriers.begin() + 1);
        const Run r = a.Check(AssembleSpendTx(a.bb.prevout, partial, a.bb.recipient));
        BOOST_CHECK(!r.phase_a);
        BOOST_CHECK_EQUAL(r.reason, errors::MALFORMED_QSAVE_BUNDLE);
    }
    // Factor corrupted, same length.
    {
        QSAVEBundle b = a.bb.bundle;
        b.proofs[0].back() ^= 0xFF;
        const Run r = a.Check(a.TxFor(b));
        BOOST_CHECK(r.phase_a);
        BOOST_CHECK(!r.phase_b);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    }
    // Factor replaced by bytes that do not frame as one, and by nothing.
    for (const Bytes& junk : {Bytes{0x01, 0x02}, Bytes{}}) {
        QSAVEBundle b = a.bb.bundle;
        b.proofs[0] = junk;
        const Run r = a.Check(a.TxFor(b));
        BOOST_CHECK(!(r.phase_a && r.phase_b));
        if (r.phase_a) BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    }
}

// 3.5: the "bundle plus entry record" row.
BOOST_AUTO_TEST_CASE(bundle_plus_entry_record_is_rejected)
{
    Accepted a;
    const recovery::QSAVERecoveryProfile& rec = *a.profile->recovery;
    recovery::RecoveryRecord record;
    record.network_id = a.profile->network_id;
    record.activation_id = a.profile->activation_id;
    record.conditional_profile_hash = rec.conditional_profile_hash;
    record.automatic_factor_registry_hash = rec.automatic_factor_registry_hash;
    record.post_quantum_native_registry_hash = rec.post_quantum_native_registry_hash;
    record.recovery_profile_id = rec.recovery_profile_id;
    record.recovery_profile_hash = rec.recovery_profile_hash;
    record.recovery_policy_id = rec.recovery_policy_id;
    record.recovery_nonce = uint256{55};
    record.recovery_id = recovery::ComputeRecoveryId(record);
    record.record_hash = recovery::ComputeRecordHash(record);
    const auto record_scripts = recovery::BuildRecoveryCarrierScripts(
        rec.recovery_magic, recovery::RecordKind::ENTRY, recovery::EncodeEntryRecord(record), 400);

    // Spender-selected output, the record, then the bundle's carriers.
    const uint32_t first = 1 + static_cast<uint32_t>(record_scripts.size());
    std::vector<CTxOut> carriers;
    const char* reason = nullptr;
    BOOST_REQUIRE(MakeCarrierOutputs(a.bb.bundle, *a.profile, first, carriers, reason));
    CMutableTransaction mtx;
    mtx.vin.emplace_back(a.bb.prevout);
    mtx.vout.push_back(a.bb.recipient);
    for (const auto& s : record_scripts) mtx.vout.emplace_back(0, CScript(s.begin(), s.end()));
    for (const CTxOut& c : carriers) mtx.vout.push_back(c);
    const Run r = a.Check(CTransaction{mtx});
    BOOST_CHECK(!r.phase_a);
    BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_RECOVERY_BUNDLE_INVALID);
    // The same in the optional window: an entry
    // record beside a factor carrier is refused from the optional height.
    const Run o = a.Check(CTransaction{mtx}, /*mandatory=*/false);
    BOOST_CHECK(!o.phase_a);
    BOOST_CHECK_EQUAL(o.reason, errors::QSAVE_RECOVERY_BUNDLE_INVALID);
}

// 3.5 and 3.6: one factored input and one factorless input.
BOOST_AUTO_TEST_CASE(factored_plus_factorless_input)
{
    Accepted a{{UnclaimedP2WPKHInput()}};
    // Mandatory window: the unclaimed input is in scope, so spender-selected
    // outputs are invalid. The transaction's only valid form is a redirection.
    const Run m = a.Check(a.Tx(), /*mandatory=*/true);
    BOOST_CHECK(!m.phase_a);
    BOOST_CHECK_EQUAL(m.reason, errors::QSAVE_CLAIM_MISSING);
    // Optional window: no input is required to carry a factor; the bundle is
    // verified for the input it claims, against the whole transaction.
    const Run o = a.Check(a.Tx(), /*mandatory=*/false);
    BOOST_CHECK_MESSAGE(o.phase_a && o.has_job && o.phase_b, o.reason);
    // Optional window, factor corrupted: invalid by consensus.
    QSAVEBundle b = a.bb.bundle;
    b.proofs[0].back() ^= 0xFF;
    const Run c = a.Check(a.TxFor(b), /*mandatory=*/false);
    BOOST_CHECK(c.phase_a && !c.phase_b);
    BOOST_CHECK_EQUAL(c.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    // Optional window: the factor made for the one-input transaction, carried
    // by this two-input one (descriptor recomputed for it). The message
    // covers every input, so the signature is over another message: invalid.
    {
        const Accepted single;
        BOOST_REQUIRE(single.bb.message != a.bb.message);
        const QSAVEBundle replay = LaneBundle(*a.profile, a.bb.bundle.claims[0], a.bb.message, single.bb.bundle.proofs[0]);
        const Run r = a.Check(a.TxFor(replay), /*mandatory=*/false);
        BOOST_CHECK(r.phase_a && !r.phase_b);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    }
}

// 3.8: claim coverage, one test per reject reason.
BOOST_AUTO_TEST_CASE(phase_a_claim_negatives)
{
    // qsave-claim-missing is factored_plus_factorless_input above.
    {
        // Duplicate: the same claim twice.
        Accepted a;
        QSAVEBundle b = a.bb.bundle;
        b.claims.push_back(b.claims[0]);
        for (const bool mandatory : {true, false}) {
            const Run r = a.Check(a.TxFor(b), mandatory);
            BOOST_CHECK(!r.phase_a);
            BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CLAIM_DUPLICATE);
        }
    }
    {
        // Reordered: two in-scope inputs, claims in descending input order.
        // (The code has no separate reason for an unsorted list; it reports
        // the non-canonical set as qsave-claim-duplicate.)
        Accepted a{{UnclaimedP2WPKHInput()}};
        QSAVEBundle b = a.bb.bundle;
        QSAVEClaim second = b.claims[0];
        second.input_index = 1;
        second.prevout = a.extra[0].first;
        b.claims = {second, b.claims[0]};
        for (const bool mandatory : {true, false}) {
            const Run r = a.Check(a.TxFor(b), mandatory);
            BOOST_CHECK(!r.phase_a);
            BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CLAIM_DUPLICATE);
        }
    }
    {
        // Extra: a claim for an input the transaction does not have.
        Accepted a;
        QSAVEBundle b = a.bb.bundle;
        QSAVEClaim extra = b.claims[0];
        extra.input_index = 5;
        b.claims.push_back(extra);
        for (const bool mandatory : {true, false}) {
            const Run r = a.Check(a.TxFor(b), mandatory);
            BOOST_CHECK(!r.phase_a);
            BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CLAIM_EXTRA);
        }
    }
}

// 3.8 and 3.9: cost ceilings.
BOOST_AUTO_TEST_CASE(cost_ceilings)
{
    Accepted a;
    const Run base = a.Check(a.Tx());
    BOOST_REQUIRE(base.phase_a && base.cost > 0);
    // One claim of the lane: the registry's per-claim cost, no fixed part.
    BOOST_CHECK_EQUAL(base.cost, registered::LanePerClaimCost(*a.registry));

    // Consensus, per transaction: at the cost it passes, one below it fails.
    QSAVEProductionProfile p = *a.profile;
    p.consensus_limits.max_verify_cost_per_tx = base.cost;
    BOOST_CHECK(RunBoth(a.Tx(), a.view, p, &a.chain).phase_a);
    p.consensus_limits.max_verify_cost_per_tx = base.cost - 1;
    for (const bool mandatory : {true, false}) {
        const Run r = RunBoth(a.Tx(), a.view, p, &a.chain, mandatory);
        BOOST_CHECK(!r.phase_a);
        BOOST_CHECK_EQUAL(r.reason, errors::QSAVE_CONSENSUS_COST_EXCEEDED);
    }

    // Consensus, per block: the predicate ConnectBlock applies to the running sum.
    {
        BlockValidationState ok, bad;
        BOOST_CHECK(CheckQSAVEBlockCost(a.profile->consensus_limits.max_verify_cost_per_block, *a.profile, ok));
        BOOST_CHECK(!CheckQSAVEBlockCost(a.profile->consensus_limits.max_verify_cost_per_block + 1, *a.profile, bad));
        BOOST_CHECK_EQUAL(bad.GetRejectReason(), errors::QSAVE_CONSENSUS_COST_EXCEEDED);
        BOOST_CHECK(bad.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
    }

    // Policy, per transaction (3.9): the predicate mempool admission applies.
    {
        QSAVEProductionProfile q = *a.profile;
        q.policy_limits.max_verify_cost_per_tx = base.cost;
        TxValidationState ok, bad;
        BOOST_CHECK(CheckQSAVEPolicyCost(base.cost, q, ok));
        q.policy_limits.max_verify_cost_per_tx = base.cost - 1;
        BOOST_CHECK(!CheckQSAVEPolicyCost(base.cost, q, bad));
        BOOST_CHECK_EQUAL(bad.GetRejectReason(), errors::QSAVE_POLICY_COST_EXCEEDED);
        BOOST_CHECK(bad.GetResult() == TxValidationResult::TX_MEMPOOL_POLICY);
        // It is policy: the same transaction is still valid by consensus.
        BOOST_CHECK(RunBoth(a.Tx(), a.view, q, &a.chain).phase_a);
    }
}

BOOST_AUTO_TEST_SUITE_END()
