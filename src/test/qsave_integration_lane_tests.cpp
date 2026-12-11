// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE integration: the registered route as a lane of the profile
// (consensus/qsave/registered/lane.h). The end-to-end spends are in
// test/functional/feature_qsave_registered_spend.py; this file holds the
// profile side and the fail-closed edges that need no signature.

#include <chainparams.h>
#include <script/script.h>
#include <primitives/transaction.h>
#include <consensus/validation.h>
#include <consensus/qsave/seedproof/unified_stark_engine.h>
#include <consensus/qsave/verify.h>
#include <consensus/qsave/pair.h>
#include <consensus/qsave/message.h>
#include <coins.h>
#include <common/args.h>
#include <kernel/chainparams.h>
#include <node/qsave_args.h>
#include <consensus/qsave/bundle.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/pool.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/recovery/routes/seed_release.h>
#include <consensus/qsave/seedproof/seedproof_adapter.h>
#include <consensus/qsave/deployment.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/seedproof/seedproof_adapter.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <consensus/qsave/verifier_iface.h>
#include <key.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <memory>
#include <optional>
#include <set>

using namespace QSAVE;
using namespace QSAVE::registered;

namespace {

struct LaneSetup : RegTestingSetup {
    ~LaneSetup() { SetActiveRegistry(ChainType::REGTEST, nullptr); }
    std::shared_ptr<const Registry> Force(int cutoff, slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128S)
    {
        auto r = std::make_shared<const Registry>(qsave_registered_test::MakeRegistry(ps, cutoff));
        BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, r));
        return r;
    }
};

//! A store with nothing in it.
class EmptyStore final : public AnchorStore
{
public:
    std::optional<Anchor> ReadAnchor(const uint256&) const override { return std::nullopt; }
};

QSAVEBundle LaneBundle(size_t claims, bool one_descriptor_per_claim)
{
    QSAVEBundle b;
    b.proof_system_id = REGISTERED_LANE_PROOF_SYSTEM_ID;
    for (uint32_t k = 0; k < claims; ++k) {
        QSAVEClaim c;
        c.input_index = k;
        b.claims.push_back(c);
    }
    if (one_descriptor_per_claim) {
        for (uint32_t k = 0; k < claims; ++k) {
            QSAVEProofDescriptor d;
            d.first_claim_index = k;
            d.claim_count = 1;
            d.proof_payload_index = k;
            b.proof_descriptors.push_back(d);
            b.proofs.push_back({0x01, 0x02}); // not a framed factor
        }
    } else {
        QSAVEProofDescriptor d;
        d.first_claim_index = 0;
        d.claim_count = static_cast<uint32_t>(claims);
        d.proof_payload_index = 0;
        b.proof_descriptors.push_back(d);
        b.proofs.push_back({0x01});
    }
    return b;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_integration_lane_tests, LaneSetup)

// The profile has the lane exactly when a registry is in force, carries that
// registry's height at which advance registration ends, and its deployment profile hash commits to the registry.
BOOST_AUTO_TEST_CASE(lane_follows_the_registry)
{
    const CChainParams& params = Params();
    // The regtest default with no registry: no lane.
    const node::QSAVEArgs saved_args{node::GetQSAVEArgs()};
    const auto none = LoadQSAVEProfile(params);
    BOOST_REQUIRE(none.has_value());
    // The registries below are tried on the test profile: the regtest default
    // takes SLH-DSA-SHA2-128s registries only, and one of them is 128f. The
    // test profile has the registered lane and nothing else; with no registry
    // it has no proof system and does not load.
    {
        node::QSAVEArgs a{saved_args};
        a.enabled = true;
        a.profile_name = "regtest-recovery-v01";
        node::SetQSAVEArgs(a);
    }
    struct RestoreArgs {
        const node::QSAVEArgs& saved;
        ~RestoreArgs() { node::SetQSAVEArgs(saved); }
    } restore_args{saved_args};
    BOOST_CHECK(!LoadQSAVEProfile(params).has_value());
    BOOST_CHECK(none->FindProofSystem(REGISTERED_LANE_PROOF_SYSTEM_ID) == nullptr);
    BOOST_CHECK_EQUAL(none->watermark_cutoff_height, 0);

    std::set<uint256> deployment_hashes{none->recovery->conditional_profile_hash};
    std::set<uint256> cost_ids{none->cost_table_id};
    for (const auto& [cutoff, ps] : {std::pair{500, slhdsa::ParamSet::SHA2_128S}, std::pair{501, slhdsa::ParamSet::SHA2_128S},
                                     std::pair{500, slhdsa::ParamSet::SHA2_128F}}) {
        const auto registry = Force(cutoff, ps);
        const auto with = LoadQSAVEProfile(params);
        BOOST_REQUIRE(with.has_value());
        const ProofSystemProfile* lane = with->FindProofSystem(REGISTERED_LANE_PROOF_SYSTEM_ID);
        BOOST_REQUIRE(lane != nullptr);
        BOOST_CHECK(IsLaneOf(*lane, *registry));
        BOOST_CHECK(lane->verifier_id == LaneVerifierId(registry->hash));
        BOOST_CHECK_EQUAL(with->watermark_cutoff_height, cutoff);
        // Two cost rows, one per aggregation mode, at the registry's cost.
        int rows{0};
        for (const QSAVECostTableEntry& e : with->cost_table) {
            if (e.verifier_id != lane->verifier_id) continue;
            ++rows;
            BOOST_CHECK_EQUAL(e.fixed_cost, 0);
            BOOST_CHECK_EQUAL(e.per_claim_cost, LanePerClaimCost(*registry));
            BOOST_CHECK(e.proof_shape_id == LaneProofShapeId(registry->hash));
        }
        BOOST_CHECK_EQUAL(rows, 2);
        BOOST_CHECK(LanePerClaimCost(*registry) > 0);
        // Another registry is another profile.
        BOOST_CHECK(deployment_hashes.insert(with->recovery->conditional_profile_hash).second);
        BOOST_CHECK(cost_ids.insert(with->cost_table_id).second);
        // The lane is the test profile's one proof system.
        BOOST_CHECK_EQUAL(with->proof_systems.size(), 1U);
    }
    // On the regtest default the lane is added to the seed lanes.
    node::SetQSAVEArgs(saved_args);
    Force(500);
    const auto default_with = LoadQSAVEProfile(params);
    BOOST_REQUIRE(default_with.has_value());
    BOOST_CHECK_EQUAL(default_with->proof_systems.size(), none->proof_systems.size() + 1);
    BOOST_CHECK(deployment_hashes.insert(default_with->recovery->conditional_profile_hash).second);
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));
    const auto again = LoadQSAVEProfile(params);
    BOOST_REQUIRE(again.has_value());
    BOOST_CHECK(again->recovery->conditional_profile_hash == none->recovery->conditional_profile_hash);
}

// Fixed in the shipping profiles
// (regtest-qsave-lanes-v01 here; the devnet profile takes the same checks):
// the paired carrier, the optional stage as consensus, the confirmed
// veto (option C), SLH-DSA-SHA2-128s registries. The
// loader fails closed on each; the arg parser refuses them with a message.
BOOST_AUTO_TEST_CASE(shipping_profile_rulings)
{
    const CChainParams& params = Params();
    const node::QSAVEArgs saved{node::GetQSAVEArgs()};
    const auto load = [&](const std::function<void(node::QSAVEArgs&)>& tweak) {
        node::QSAVEArgs a{saved};
        a.enabled = true;
        a.profile_name = "regtest-qsave-lanes-v01";
        tweak(a);
        node::SetQSAVEArgs(a);
        auto p = LoadQSAVEProfile(params);
        node::SetQSAVEArgs(saved);
        return p;
    };
    BOOST_CHECK(node::IsShippingQSAVEProfileName("regtest-qsave-lanes-v01"));
    BOOST_CHECK(node::IsShippingQSAVEProfileName(QSAVEDevnet::PROFILE_NAME));
    BOOST_CHECK(!node::IsShippingQSAVEProfileName("regtest-stk1-v06"));
    BOOST_CHECK(!node::IsShippingQSAVEProfileName("regtest-recovery-v01"));

    Force(500);
    const auto base = load([](node::QSAVEArgs&) {});
    BOOST_REQUIRE(base.has_value());
    BOOST_CHECK(base->carrier_kind == CarrierKind::PAIRED_PROOF_TX); // the paired carrier, even with the switch off
    BOOST_CHECK(base->optional_stage_mode != OptionalStageMode::RELAY_ONLY_BEFORE_ENFORCEMENT);
    BOOST_CHECK(!load([](node::QSAVEArgs& a) { a.optional_relay_only = true; }).has_value()); // the optional stage is consensus
    // Placement "later" is not a value of a shipping profile.
    BOOST_REQUIRE(base->pair.has_value());
    BOOST_CHECK(base->pair->placement == PairPlacement::IMMEDIATELY_AFTER);
    BOOST_CHECK(!load([](node::QSAVEArgs& a) { a.pair_placement_later = true; }).has_value());
    BOOST_CHECK(!load([](node::QSAVEArgs& a) { a.carrier_pair = true; a.pair_placement_later = true; }).has_value());
    // The test profile keeps the switch.
    {
        node::QSAVEArgs a{saved};
        a.enabled = true;
        a.profile_name = "regtest-recovery-v01";
        a.carrier_pair = true;
        a.pair_placement_later = true;
        node::SetQSAVEArgs(a);
        const auto later = LoadQSAVEProfile(params);
        node::SetQSAVEArgs(saved);
        BOOST_REQUIRE(later.has_value());
        BOOST_REQUIRE(later->pair.has_value());
        BOOST_CHECK(later->pair->placement == PairPlacement::ANYWHERE_LATER);
    }

    // The confirmed veto: a pool with veto holders.
    recovery::PoolControl control{recovery::RegtestDefaultPoolControl()};
    // Two veto holders of their own (a key may hold one role), and a delay on
    // the level, which veto holders need.
    for (uint8_t i = 1; i <= 2; ++i) {
        CKey k;
        k.MakeNewKey(/*fCompressed=*/true);
        control.veto_holders.push_back(recovery::PoolMember{k.GetPubKey(), uint256{i}});
    }
    control.levels[0].delay_blocks = 6;
    control.veto_fix = recovery::VetoFix::NONE;
    const auto with_control = [&](const recovery::PoolControl& c) {
        return load([&](node::QSAVEArgs& a) { a.pool_control = c.Encode(); });
    };
    BOOST_CHECK(!with_control(control).has_value());
    control.veto_fix = recovery::VetoFix::LAPSE_UNLESS_CONFIRMED;
    control.veto_confirm_blocks = 6;
    // Owner beats pending is required as well.
    BOOST_CHECK(!with_control(control).has_value());
    control.owner_beats_pending = 1;
    BOOST_CHECK(with_control(control).has_value());
    control.owner_beats_pending = 0;
    // The same control under a regtest test profile is not held to the fixed values.
    control.veto_fix = recovery::VetoFix::NONE;
    control.veto_confirm_blocks = 0;
    {
        node::QSAVEArgs a{saved};
        a.enabled = true;
        a.profile_name = "regtest-recovery-v01";
        a.pool_control = control.Encode();
        node::SetQSAVEArgs(a);
        BOOST_CHECK(LoadQSAVEProfile(params).has_value());
        node::SetQSAVEArgs(saved);
    }

    // SLH-DSA-SHA2-128s registries: a 128f registry does not load the shipping profile.
    Force(500, slhdsa::ParamSet::SHA2_128F);
    BOOST_CHECK(!load([](node::QSAVEArgs&) {}).has_value());
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));
    BOOST_CHECK(!load([](node::QSAVEArgs&) {}).has_value()); // and none without a registry
}

// The Taproot key path is a seed lane of its own (proof
// system 12), with the 2^17 shape, its own cost row and its own size cap. The
// per-block ceiling is not changed by it: a block holds fewer Taproot proofs.
BOOST_AUTO_TEST_CASE(taproot_seed_lane_row_and_cap)
{
    const CChainParams& params = Params();
    const node::QSAVEArgs saved{node::GetQSAVEArgs()};
    Force(500);
    node::QSAVEArgs a{saved};
    a.enabled = true;
    a.profile_name = "regtest-qsave-lanes-v01";
    node::SetQSAVEArgs(a);
    const auto profile = LoadQSAVEProfile(params);
    node::SetQSAVEArgs(saved);
    BOOST_REQUIRE(profile.has_value());

    const struct {
        uint16_t id;
        seedproof::SourceFamily family;
        int64_t cost;
    } rows[] = {
        {SEED_LANE_PROOF_SYSTEM_ID_P2WPKH, seedproof::SourceFamily::P2WPKH, SEED_LANE_PROOF_COST_P2WPKH},
        {SEED_LANE_PROOF_SYSTEM_ID_P2PKH, seedproof::SourceFamily::P2PKH, SEED_LANE_PROOF_COST_P2PKH},
        {SEED_LANE_PROOF_SYSTEM_ID_P2SH_P2WPKH, seedproof::SourceFamily::P2SH_P2WPKH, SEED_LANE_PROOF_COST_P2SH_P2WPKH},
        {SEED_LANE_PROOF_SYSTEM_ID_P2TR, seedproof::SourceFamily::P2TR_KEY_PATH, SEED_LANE_PROOF_COST_P2TR},
    };
    std::set<uint256> shapes;
    for (const auto& row : rows) {
        const ProofSystemProfile* ps = profile->FindProofSystem(row.id);
        BOOST_REQUIRE(ps != nullptr);
        BOOST_CHECK(ps->verifier_id == QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId());
        BOOST_CHECK(ps->proof_shape_id == *QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(row.family));
        shapes.insert(ps->proof_shape_id);
        bool found{false};
        for (const QSAVECostTableEntry& e : profile->cost_table) {
            if (e.verifier_id != ps->verifier_id || e.proof_shape_id != ps->proof_shape_id) continue;
            found = true;
            BOOST_CHECK_EQUAL(e.fixed_cost, 0);
            BOOST_CHECK_EQUAL(e.per_claim_cost, row.cost);
        }
        BOOST_CHECK(found);
    }
    BOOST_CHECK_EQUAL(shapes.size(), 4U);
    // The Taproot row is its own value, not the 2^16 figure.
    BOOST_CHECK_GT(SEED_LANE_PROOF_COST_P2TR, SEED_LANE_PROOF_COST);
    // One Taproot proof fits a transaction and a relay package; the block ceiling is the profile value.
    BOOST_CHECK_GE(profile->consensus_limits.max_verify_cost_per_tx, SEED_LANE_PROOF_COST_P2TR);
    BOOST_CHECK_GE(profile->policy_limits.max_verify_cost_per_tx, SEED_LANE_PROOF_COST_P2TR);
    BOOST_CHECK_GE(profile->policy_limits.max_verify_cost_per_package, SEED_LANE_PROOF_COST_P2TR);
    BOOST_CHECK_EQUAL(profile->consensus_limits.max_verify_cost_per_block, SEED_LANE_MAX_BLOCK_COST);
    BOOST_CHECK_EQUAL(SEED_LANE_MAX_BLOCK_COST, 400'000'000);
    BOOST_CHECK_GE(SEED_LANE_MAX_BLOCK_COST / SEED_LANE_PROOF_COST_P2TR, 1);
    // The size cap per family; the largest with its wire prefix fits the bundle ceiling.
    using seedproof::unified::UnifiedMaxProofBytes;
    BOOST_CHECK_EQUAL(UnifiedMaxProofBytes(seedproof::SourceFamily::P2TR_KEY_PATH), 326548U);
    BOOST_CHECK_EQUAL(UnifiedMaxProofBytes(seedproof::SourceFamily::P2WPKH), 317332U);
    BOOST_CHECK_EQUAL(UnifiedMaxProofBytes(seedproof::SourceFamily::P2PKH), 317332U);
    BOOST_CHECK_EQUAL(UnifiedMaxProofBytes(seedproof::SourceFamily::P2SH_P2WPKH), 317332U);
    BOOST_CHECK_GE(profile->consensus_limits.max_bundle_bytes, 326548U + QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES);
    BOOST_CHECK_GE(profile->policy_limits.max_bundle_bytes, 326548U + QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES);
}

// A release from recovery by seed proof is charged the
// cost row of its proof's shape, the row a spend of the same source family is
// charged, not a flat figure. A source script of no seed-proof family has no
// row (and no proof): P2PK, P2WSH, a bare script.
BOOST_AUTO_TEST_CASE(release_by_seed_proof_is_charged_its_shape_row)
{
    const CChainParams& params = Params();
    const node::QSAVEArgs saved{node::GetQSAVEArgs()};
    Force(500);
    node::QSAVEArgs a{saved};
    a.enabled = true;
    a.profile_name = "regtest-qsave-lanes-v01";
    node::SetQSAVEArgs(a);
    const auto profile = LoadQSAVEProfile(params);
    node::SetQSAVEArgs(saved);
    BOOST_REQUIRE(profile.has_value());

    using Script = std::vector<unsigned char>;
    const auto with = [](std::initializer_list<unsigned char> head, size_t fill, std::initializer_list<unsigned char> tail) {
        Script s{head};
        s.insert(s.end(), fill, 0x5a);
        s.insert(s.end(), tail);
        return s;
    };
    const Script p2wpkh = with({0x00, 0x14}, 20, {});
    const Script p2pkh = with({0x76, 0xa9, 0x14}, 20, {0x88, 0xac});
    const Script p2sh = with({0xa9, 0x14}, 20, {0x87});
    const Script p2tr = with({0x51, 0x20}, 32, {});
    using recovery::SeedReleaseProofCost;
    BOOST_CHECK(SeedReleaseProofCost(*profile, p2wpkh) == std::optional<int64_t>{SEED_LANE_PROOF_COST_P2WPKH});
    BOOST_CHECK(SeedReleaseProofCost(*profile, p2pkh) == std::optional<int64_t>{SEED_LANE_PROOF_COST_P2PKH});
    BOOST_CHECK(SeedReleaseProofCost(*profile, p2sh) == std::optional<int64_t>{SEED_LANE_PROOF_COST_P2SH_P2WPKH});
    BOOST_CHECK(SeedReleaseProofCost(*profile, p2tr) == std::optional<int64_t>{SEED_LANE_PROOF_COST_P2TR});
    BOOST_CHECK_EQUAL(*SeedReleaseProofCost(*profile, p2wpkh), 50'000'000);
    BOOST_CHECK_EQUAL(*SeedReleaseProofCost(*profile, p2tr), 100'000'000);
    // Far above the flat row any other route's release is charged.
    BOOST_REQUIRE(profile->recovery.has_value());
    BOOST_CHECK_GT(*SeedReleaseProofCost(*profile, p2wpkh), 1000 * profile->recovery->release_proof_cost_per_item);
    // One release fits a transaction, and a release with its proof transaction fits a relay package.
    BOOST_CHECK_LE(*SeedReleaseProofCost(*profile, p2tr), profile->consensus_limits.max_verify_cost_per_tx);
    BOOST_CHECK_LE(*SeedReleaseProofCost(*profile, p2tr), profile->policy_limits.max_verify_cost_per_tx);
    BOOST_CHECK_LE(*SeedReleaseProofCost(*profile, p2tr), profile->policy_limits.max_verify_cost_per_package);

    const Script p2pk = with({0x21, 0x02}, 32, {0xac});
    const Script p2wsh = with({0x00, 0x20}, 32, {});
    const Script bare{0x51};
    BOOST_CHECK(!SeedReleaseProofCost(*profile, p2pk).has_value());
    BOOST_CHECK(!SeedReleaseProofCost(*profile, p2wsh).has_value());
    BOOST_CHECK(!SeedReleaseProofCost(*profile, bare).has_value());
    BOOST_CHECK(!SeedReleaseProofCost(*profile, Script{}).has_value());

    // A profile with no row for the shape: nothing is charged by default, the release is refused.
    QSAVEProductionProfile no_rows{*profile};
    no_rows.cost_table.clear();
    BOOST_CHECK(!SeedReleaseProofCost(no_rows, p2wpkh).has_value());
}

// The generic proof branch of Phase B on the lanes
// profile, without making a proof. A seed-lane bundle (proof system 9) whose
// claim, descriptor, roots and public-inputs hash are all right, and whose
// proof is cut off after its first bytes, passes the structure check, is
// charged the P2WPKH row, and is refused by VerifyQSAVEProofs with
// qsave-proof-invalid: the verifier's answer, not a structural reason.
BOOST_AUTO_TEST_CASE(seed_lane_truncated_proof_is_refused_by_the_verifier)
{
    const CChainParams& params = Params();
    const node::QSAVEArgs saved{node::GetQSAVEArgs()};
    Force(500);
    node::QSAVEArgs a{saved};
    a.enabled = true;
    a.profile_name = "regtest-qsave-lanes-v01";
    node::SetQSAVEArgs(a);
    const auto profile = LoadQSAVEProfile(params);
    const bool registered_verifier = RegisterQSAVEUnifiedSeedProofVerifier(params);
    node::SetQSAVEArgs(saved);
    BOOST_REQUIRE(profile.has_value());
    BOOST_REQUIRE(registered_verifier);
    BOOST_REQUIRE(profile->carrier_kind == CarrierKind::PAIRED_PROOF_TX);
    const ProofSystemProfile* ps = profile->FindProofSystem(SEED_LANE_PROOF_SYSTEM_ID_P2WPKH);
    BOOST_REQUIRE(ps != nullptr);

    // The spend: a P2WPKH coin, one payment output, the carrier output.
    const COutPoint prevout{Txid::FromUint256(uint256{0x11}), 0};
    const CTxOut spent{500000, CScript() << OP_0 << std::vector<unsigned char>(20, 0x77)};
    CMutableTransaction mtx;
    mtx.vin.emplace_back(prevout);
    mtx.vout.emplace_back(400000, CScript() << OP_0 << std::vector<unsigned char>(20, 0x33));
    mtx.vout.emplace_back(0, profile->pair->carrier_script);
    const CTransaction tx{mtx};

    QSAVEClaim claim;
    claim.input_index = 0;
    claim.prevout = prevout;
    claim.prevout_script_type = PrevoutScriptType::P2WPKH;
    claim.auth_mode = AuthMode::HD_WALLET_ROOT;
    claim.commitment_id = uint256{0x42}; // Cx: named by the spender
    claim.proof_descriptor_index = 0;
    claim.aggregate_claim_index = 0;
    claim.claim_metadata_hash = EmptyClaimMetadataHash();
    const std::vector<QSAVEClaim> claims{claim};

    // The message Phase B computes for the claim (verify.cpp, steps 1 and 2).
    const QSAVETransactionView view = BuildQSAVETransactionView(
        tx, ps->proof_system_id, profile->activation_id, QSAVEBindingHeader{}, QSAVETransportHeader{}, profile->spend_magic);
    const std::vector<uint256> messages = ComputeQSAVEMessages(
        view, tx, {spent}, claims,
        ConsensusDomain(profile->network_id, profile->activation_id, profile->canonical_encoding_id,
                        profile->carrier_format_id, profile->cost_table_id),
        profile->network_id, profile->activation_id, /*bundle_version=*/1, ps->proof_system_id,
        AggregationMode::PER_TRANSACTION, SpendTxidBindingForCarrier(profile->carrier_kind));
    BOOST_REQUIRE_EQUAL(messages.size(), 1U);

    QSAVEProofDescriptor desc;
    desc.proof_payload_index = 0;
    desc.aggregation_mode = AggregationMode::PER_TRANSACTION;
    desc.first_claim_index = 0;
    desc.claim_count = 1;
    desc.claims_root = ClaimsRoot(claims);
    desc.qsave_messages_root = QsaveMessagesRoot(messages);
    desc.verifier_id = ps->verifier_id;
    desc.proof_shape_id = ps->proof_shape_id;
    desc.proof_public_inputs_hash = ProofPublicInputsHash(
        profile->network_id, profile->activation_id, ps->proof_system_id, ps->verifier_id, ps->proof_shape_id,
        AggregationMode::PER_TRANSACTION, 0, 1, desc.claims_root, desc.qsave_messages_root,
        DirectStarkAuthorizationProofsRoot(), DirectAuthorizationPublicInputsRoot(claims));

    // The wire form's 20-byte prefix, the proof's magic, and then nothing a proof has.
    std::vector<unsigned char> truncated(QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES, 0x00);
    truncated.insert(truncated.end(), std::begin(seedproof::ustark::USTARK_MAGIC), std::end(seedproof::ustark::USTARK_MAGIC));
    truncated.insert(truncated.end(), 64, 0x5a);

    const auto run = [&](const std::vector<unsigned char>& proof, std::string& reason, int64_t& cost, bool& phase_a) {
        QSAVEBundle bundle;
        bundle.version = 1;
        bundle.proof_system_id = ps->proof_system_id;
        bundle.activation_id = profile->activation_id;
        bundle.aggregation_mode = AggregationMode::PER_TRANSACTION;
        bundle.claims = claims;
        bundle.proof_descriptors = {desc};
        bundle.proofs = {proof};
        bundle.binding_header.claims_root = BindingClaimsRoot(bundle.claims);
        bundle.binding_header.proof_descriptor_root = ProofDescriptorRoot(bundle.proof_descriptors);
        bundle.binding_header.metadata_hash = BundleMetadataHash(bundle.metadata);
        std::vector<std::vector<unsigned char>> stack;
        const char* why = nullptr;
        BOOST_REQUIRE_MESSAGE(BuildPairWitnessStack(bundle, profile->spend_magic, profile->consensus_limits, stack, why), (why ? why : "?"));
        const CTransaction proof_tx{BuildPairProofTx(tx.GetHash(), 1, *profile->pair, stack)};

        CCoinsViewCache coins{&CoinsViewEmpty::Get()};
        coins.AddCoin(prevout, Coin{spent, 1, false}, false);
        DeploymentState dep;
        dep.optional_active = true;
        dep.mandatory_active = true;
        TxValidationState a_state;
        std::optional<PendingVerify> job;
        phase_a = CheckQSAVEStructureAndCost(tx, coins, 100, dep, *profile, a_state, job, cost, &proof_tx, nullptr);
        if (!phase_a) {
            reason = a_state.GetRejectReason();
            return false;
        }
        BOOST_REQUIRE(job.has_value());
        TxValidationState b_state;
        const bool ok = VerifyQSAVEProofs(*job, tx, *profile, GetGlobalQSAVEVerifierRegistry(), b_state);
        reason = b_state.GetRejectReason();
        return ok;
    };

    std::string reason;
    int64_t cost{0};
    bool phase_a{false};
    BOOST_CHECK(!run(truncated, reason, cost, phase_a));
    BOOST_CHECK(phase_a);
    BOOST_CHECK_EQUAL(cost, SEED_LANE_PROOF_COST_P2WPKH);
    BOOST_CHECK_EQUAL(reason, errors::QSAVE_PROOF_INVALID);

    // The prefix alone, and bytes that are no proof at all: the same answer.
    BOOST_CHECK(!run(std::vector<unsigned char>(QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES, 0x00), reason, cost, phase_a));
    BOOST_CHECK(phase_a);
    BOOST_CHECK_EQUAL(reason, errors::QSAVE_PROOF_INVALID);
    BOOST_CHECK(!run(std::vector<unsigned char>(4096, 0xa5), reason, cost, phase_a));
    BOOST_CHECK(phase_a);
    BOOST_CHECK_EQUAL(reason, errors::QSAVE_PROOF_INVALID);
}

// The regtest default, regtest-qsave-default-v01. It is
// what a regtest node loads with no -qsaveprofile. Composed as the lanes
// profile is (the seed lanes always, the registered lane with a registry, the
// paired carrier, no STK1, no fake verifier, no placeholder route) and held
// to the same fixed values. It differs in one thing: it loads with no
// registry, and then recovery route 1 is pinned to a verifier that refuses
// every release.
BOOST_AUTO_TEST_CASE(regtest_default_profile)
{
    const CChainParams& params = Params();
    const node::QSAVEArgs saved{node::GetQSAVEArgs()};
    const auto load = [&](const std::string& name, const std::function<void(node::QSAVEArgs&)>& tweak) {
        node::QSAVEArgs a{saved};
        a.enabled = true;
        a.profile_name = name;
        tweak(a);
        node::SetQSAVEArgs(a);
        auto p = LoadQSAVEProfile(params);
        node::SetQSAVEArgs(saved);
        return p;
    };
    const auto none = [](node::QSAVEArgs&) {};
    const auto ids = [](const QSAVEProductionProfile& p) {
        std::vector<uint16_t> out;
        for (const ProofSystemProfile& ps : p.proof_systems) out.push_back(ps.proof_system_id);
        return out;
    };
    BOOST_CHECK(!node::IsShippingQSAVEProfileName(REGTEST_DEFAULT_PROFILE_NAME));

    // No registry: it loads; the lanes profile does not.
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));
    const auto bare = load("", none);
    BOOST_REQUIRE(bare.has_value());
    BOOST_CHECK(!load("regtest-qsave-lanes-v01", none).has_value());
    const auto named = load(REGTEST_DEFAULT_PROFILE_NAME, none);
    BOOST_REQUIRE(named.has_value());
    BOOST_CHECK(ComputeDeploymentProfileHash(BuildDeploymentProfile(*bare, *bare->recovery)) ==
                ComputeDeploymentProfileHash(BuildDeploymentProfile(*named, *named->recovery)));
    BOOST_CHECK((ids(*bare) == std::vector<uint16_t>{9, 10, 11, 12}));
    BOOST_CHECK(bare->carrier_kind == CarrierKind::PAIRED_PROOF_TX);
    BOOST_CHECK(bare->optional_stage_mode != OptionalStageMode::RELAY_ONLY_BEFORE_ENFORCEMENT);
    for (const ProofSystemProfile& ps : bare->proof_systems) {
        BOOST_CHECK(ps.verifier_id == QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId());
    }
    BOOST_REQUIRE(bare->recovery.has_value());
    BOOST_REQUIRE_EQUAL(bare->recovery->routes.size(), 2U);
    BOOST_CHECK(bare->recovery->routes[0].verifier_id == LaneReleaseGuardVerifierId());
    BOOST_CHECK(bare->recovery->routes[1].verifier_id == recovery::SeedReleaseVerifierId());
    // The guard refuses everything, whatever it is given.
    BOOST_REQUIRE(RegisterLaneReleaseGuardVerifier(ChainType::REGTEST));
    BOOST_CHECK(!RegisterLaneReleaseGuardVerifier(ChainType::MAIN));
    const recovery::IRecoveryProofVerifier* guard = recovery::GetRecoveryProofVerifier(LaneReleaseGuardVerifierId());
    BOOST_REQUIRE(guard != nullptr);
    recovery::RecoveryProofInputs in;
    in.interface_version = recovery::RECOVERY_PROOF_INTERFACE_VERSION;
    in.verifier_id = LaneReleaseGuardVerifierId();
    BOOST_CHECK(!guard->CheckStructure(in));
    BOOST_CHECK(!guard->Verify(in));

    // The fixed values: the loader fails closed on each.
    BOOST_CHECK(!load("", [](node::QSAVEArgs& a) { a.optional_relay_only = true; }).has_value());
    BOOST_CHECK(load("", [](node::QSAVEArgs& a) { a.carrier_pair = false; })->carrier_kind == CarrierKind::PAIRED_PROOF_TX);
    // Placement "later" is not one of them.
    BOOST_REQUIRE(bare->pair.has_value());
    BOOST_CHECK(bare->pair->placement == PairPlacement::IMMEDIATELY_AFTER);
    BOOST_CHECK(!load("", [](node::QSAVEArgs& a) { a.pair_placement_later = true; }).has_value());
    BOOST_CHECK(!load(REGTEST_DEFAULT_PROFILE_NAME, [](node::QSAVEArgs& a) { a.carrier_pair = true; a.pair_placement_later = true; }).has_value());
    recovery::PoolControl control{recovery::RegtestDefaultPoolControl()};
    for (uint8_t i = 1; i <= 2; ++i) {
        CKey k;
        k.MakeNewKey(/*fCompressed=*/true);
        control.veto_holders.push_back(recovery::PoolMember{k.GetPubKey(), uint256{i}});
    }
    control.levels[0].delay_blocks = 6;
    control.veto_fix = recovery::VetoFix::NONE;
    BOOST_CHECK(!load("", [&](node::QSAVEArgs& a) { a.pool_control = control.Encode(); }).has_value());
    control.veto_fix = recovery::VetoFix::LAPSE_UNLESS_CONFIRMED;
    control.veto_confirm_blocks = 6;
    // Option C alone is refused while owner beats
    // pending is off, and loads with it on.
    BOOST_CHECK(!load("", [&](node::QSAVEArgs& a) { a.pool_control = control.Encode(); }).has_value());
    control.owner_beats_pending = 1;
    BOOST_CHECK(load("", [&](node::QSAVEArgs& a) { a.pool_control = control.Encode(); }).has_value());

    // With a registry: the registered lane, and route 1 on its release verifier.
    Force(500);
    const auto with_registry = load("", none);
    BOOST_REQUIRE(with_registry.has_value());
    BOOST_CHECK((ids(*with_registry) == std::vector<uint16_t>{8, 9, 10, 11, 12}));
    BOOST_CHECK(with_registry->recovery->routes[0].verifier_id ==
                LaneReleaseVerifierId(ActiveRegistry(ChainType::REGTEST)->hash));
    BOOST_CHECK(with_registry->recovery->routes[1].verifier_id == recovery::SeedReleaseVerifierId());
    // Not the lanes profile under another name.
    const auto lanes = load("regtest-qsave-lanes-v01", none);
    BOOST_REQUIRE(lanes.has_value());
    BOOST_CHECK(lanes->network_id == with_registry->network_id);
    BOOST_CHECK(lanes->activation_id != with_registry->activation_id);
    // A 128f registry does not load it.
    Force(500, slhdsa::ParamSet::SHA2_128F);
    BOOST_CHECK(!load("", none).has_value());
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));

    // The arg parser: the same refusals, with a message, and the paired
    // carrier resolved for a regtest node with no profile argument.
    const auto parse = [&](std::vector<const char*> argv) {
        ArgsManager am;
        am.AddArg("-qsaveprofile", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        am.AddArg("-qsavecarrierkind", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        am.AddArg("-qsaveoptionalmode", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        am.AddArg("-qsavepairplacement", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        argv.insert(argv.begin(), "bitcoind");
        std::string error;
        BOOST_REQUIRE(am.ParseParameters(static_cast<int>(argv.size()), argv.data(), error));
        return node::ParseQSAVEArgs(am, params);
    };
    {
        const auto r = parse({});
        BOOST_REQUIRE(r);
        BOOST_CHECK(r->carrier_pair);
        BOOST_CHECK(r->profile_name.empty());
    }
    BOOST_CHECK(parse({"-qsaveprofile=regtest-qsave-default-v01"}));
    BOOST_CHECK(parse({"-qsavecarrierkind=pair"}));
    BOOST_CHECK(!parse({"-qsavecarrierkind=opreturn"}));
    BOOST_CHECK(!parse({"-qsaveprofile=regtest-qsave-default-v01", "-qsavecarrierkind=opreturn"}));
    BOOST_CHECK(!parse({"-qsaveoptionalmode=relay"}));
    // The test profile keeps the switches.
    BOOST_CHECK(parse({"-qsaveprofile=regtest-recovery-v01", "-qsavecarrierkind=opreturn", "-qsaveoptionalmode=relay"}));
    // -qsavepairplacement=later is refused, with its own
    // message, on each regtest profile with the fixed values, and kept on the
    // test profile.
    for (const std::vector<const char*>& argv : std::vector<std::vector<const char*>>{
             {"-qsavepairplacement=later"},
             {"-qsavecarrierkind=pair", "-qsavepairplacement=later"},
             {"-qsaveprofile=regtest-qsave-default-v01", "-qsavepairplacement=later"},
             {"-qsaveprofile=regtest-qsave-lanes-v01", "-qsavepairplacement=later"},
         }) {
        const auto r = parse(argv);
        BOOST_REQUIRE(!r);
        BOOST_CHECK_MESSAGE(util::ErrorString(r).original.find("-qsavepairplacement=later cannot be combined with -qsaveprofile=regtest-qsave-") != std::string::npos,
                            util::ErrorString(r).original);
    }
    BOOST_CHECK(parse({"-qsavepairplacement=adjacent"}));
    BOOST_CHECK(parse({"-qsaveprofile=regtest-qsave-lanes-v01", "-qsavepairplacement=adjacent"}));
    {
        const auto r = parse({"-qsaveprofile=regtest-recovery-v01", "-qsavecarrierkind=pair", "-qsavepairplacement=later"});
        BOOST_REQUIRE(r);
        BOOST_CHECK(r->carrier_pair);
        BOOST_CHECK(r->pair_placement_later);
    }
}

// A shipping profile takes option C and NOTHING else: option A (removal of a
// veto holder by the others) may not ride along with C, because it would let
// a captured majority disarm the remaining veto holders. Every
// structure below is a valid pool control (ValidatePoolControl passes), so a
// refusal is the shipping rule's and no other check's; the loader fails
// closed and the arg parser refuses at startup with a message. The test
// profile keeps every switch.
BOOST_AUTO_TEST_CASE(shipping_profile_veto_option_c_only)
{
    const CChainParams& params = Params();
    const node::QSAVEArgs saved{node::GetQSAVEArgs()};
    Force(500);

    const auto loads = [&](const std::string& profile_name, const recovery::PoolControl& c) {
        node::QSAVEArgs a{saved};
        a.enabled = true;
        a.profile_name = profile_name;
        a.pool_control = c.Encode();
        node::SetQSAVEArgs(a);
        const bool ok{LoadQSAVEProfile(params).has_value()};
        node::SetQSAVEArgs(saved);
        return ok;
    };
    // The startup path: node::ParseQSAVEArgs, as init.cpp calls it.
    const auto parse_error = [&](const std::string& profile_name, const std::string& control_hex) -> std::optional<std::string> {
        ArgsManager args;
        for (const char* name : {"-qsaveprofile", "-qsavepoolcontrol", "-qsavemandatoryheight"}) {
            args.AddArg(name, "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        }
        const std::string a1{"-qsaveprofile=" + profile_name}, a2{"-qsavepoolcontrol=" + control_hex};
        const char* argv[] = {"testbitcoin", a1.c_str(), a2.c_str(), "-qsavemandatoryheight=120"};
        std::string error;
        BOOST_REQUIRE(args.ParseParameters(4, argv, error));
        const auto res = node::ParseQSAVEArgs(args, params);
        if (res) return std::nullopt;
        return util::ErrorString(res).original;
    };

    recovery::PoolControl base{recovery::RegtestDefaultPoolControl()};
    for (uint8_t i = 1; i <= 3; ++i) {
        CKey k;
        k.MakeNewKey(/*fCompressed=*/true);
        base.veto_holders.push_back(recovery::PoolMember{k.GetPubKey(), uint256{i}});
    }
    for (auto& level : base.levels) level.delay_blocks = 6;
    // Owner beats pending is on in a shipping
    // profile. The veto cases below have it on, so that the veto rule is what
    // decides them; the switch has its own cases after them.
    base.owner_beats_pending = 1;

    struct Case {
        recovery::VetoFix fix;
        uint32_t confirm;
        uint8_t floor;
        uint32_t effect_delay;
        bool shipping_accepts;
        bool removal; //!< the parser names option A
    };
    const Case cases[] = {
        {recovery::VetoFix::NONE, 0, 0, 0, false, false},                       // veto holders and no fix
        {recovery::VetoFix::REMOVAL_BY_OTHERS, 0, 2, 0, false, true},           // A, certificate
        {recovery::VetoFix::LAPSE_UNLESS_CONFIRMED, 6, 0, 0, true, false},      // C: the shipping value
        {recovery::VetoFix::REMOVAL_BY_OTHERS_AND_LAPSE, 6, 2, 0, false, true}, // A with C: refused
        {recovery::VetoFix::TWO_HOLDERS, 0, 0, 0, false, false},                // B
        {recovery::VetoFix::REMOVAL_RECORDED, 0, 2, 3, false, true},            // A, recorded
        {recovery::VetoFix::REMOVAL_RECORDED_AND_LAPSE, 6, 2, 3, false, true},  // A recorded with C: refused
    };
    for (const Case& t : cases) {
        recovery::PoolControl c{base};
        c.veto_fix = t.fix;
        c.veto_confirm_blocks = t.confirm;
        c.min_veto_holders = t.floor;
        c.removal_effect_delay_blocks = t.effect_delay;
        const std::string what{"veto_fix " + std::to_string(static_cast<unsigned>(t.fix))};
        std::string why;
        BOOST_REQUIRE_MESSAGE(recovery::ValidatePoolControl(c, why), what + ": " + why);
        BOOST_CHECK_MESSAGE(c.ShippingVetoRule() == t.shipping_accepts, what);

        // The loader, shipping profile: fail closed.
        BOOST_CHECK_MESSAGE(loads("regtest-qsave-lanes-v01", c) == t.shipping_accepts, what + " (loader)");
        // Startup, shipping profile.
        const auto err = parse_error("regtest-qsave-lanes-v01", HexStr(c.Encode()));
        BOOST_CHECK_MESSAGE(err.has_value() != t.shipping_accepts, what + " (startup)");
        if (err.has_value()) {
            const bool names_a{err->find("removal of a veto holder by the others") != std::string::npos};
            const bool names_c{err->find("option C only") != std::string::npos};
            BOOST_CHECK_MESSAGE(names_c, what + ": " + *err);
            BOOST_CHECK_MESSAGE(names_a == t.removal, what + ": " + *err);
        }
        // The test profile keeps its switches: loader and startup.
        BOOST_CHECK_MESSAGE(loads("regtest-recovery-v01", c), what + " (test profile, loader)");
        BOOST_CHECK_MESSAGE(!parse_error("regtest-recovery-v01", HexStr(c.Encode())).has_value(), what + " (test profile, startup)");
    }

    // No veto holders and no fix: no veto at all, accepted (the default pool
    // control, with owner beats pending on as a shipping profile has it).
    BOOST_CHECK(recovery::RegtestDefaultPoolControl().ShippingVetoRule());
    {
        recovery::PoolControl on{recovery::RegtestDefaultPoolControl()};
        on.owner_beats_pending = 1;
        BOOST_CHECK(loads("regtest-qsave-lanes-v01", on));
    }

    // Owner beats pending is required in a shipping
    // profile. With the switch off the loader gives no profile and startup
    // refuses with a message that names the switch; the test profile takes
    // either value.
    {
        // The default control structure, as RegtestDefaultPoolControl gives
        // it, has the switch off: a test value.
        const recovery::PoolControl off{recovery::RegtestDefaultPoolControl()};
        BOOST_CHECK_EQUAL(off.owner_beats_pending, 0);
        BOOST_CHECK(!off.ShippingOwnerRule());
        BOOST_CHECK(!loads("regtest-qsave-lanes-v01", off));
        BOOST_CHECK(!loads("regtest-qsave-default-v01", off));
        BOOST_CHECK(loads("regtest-recovery-v01", off));
        // Option C with the switch off, and with it on.
        recovery::PoolControl c{base};
        c.veto_fix = recovery::VetoFix::LAPSE_UNLESS_CONFIRMED;
        c.veto_confirm_blocks = 6;
        c.owner_beats_pending = 0;
        std::string why;
        BOOST_REQUIRE_MESSAGE(recovery::ValidatePoolControl(c, why), why);
        BOOST_CHECK(c.ShippingVetoRule() && !c.ShippingOwnerRule());
        for (const char* name : {"regtest-qsave-lanes-v01", "regtest-qsave-default-v01"}) {
            BOOST_CHECK_MESSAGE(!loads(name, c), name);
            const auto err = parse_error(name, HexStr(c.Encode()));
            BOOST_REQUIRE_MESSAGE(err.has_value(), name);
            BOOST_CHECK_MESSAGE(err->find("owner_beats_pending on") != std::string::npos, *err);
            BOOST_CHECK_MESSAGE(err->find("option C only") == std::string::npos, *err);
        }
        BOOST_CHECK(loads("regtest-recovery-v01", c));
        BOOST_CHECK(!parse_error("regtest-recovery-v01", HexStr(c.Encode())).has_value());
        c.owner_beats_pending = 1;
        for (const char* name : {"regtest-qsave-lanes-v01", "regtest-qsave-default-v01", "regtest-recovery-v01"}) {
            BOOST_CHECK_MESSAGE(loads(name, c), name);
            BOOST_CHECK_MESSAGE(!parse_error(name, HexStr(c.Encode())).has_value(), name);
        }
    }

    // Bytes that are not a pool control: refused at startup with a shipping profile (fail closed).
    const auto junk = parse_error("regtest-qsave-lanes-v01", "00ff00ff");
    BOOST_REQUIRE(junk.has_value());
    BOOST_CHECK(junk->find("does not decode") != std::string::npos);
    {
        node::QSAVEArgs a{saved};
        a.enabled = true;
        a.profile_name = "regtest-qsave-lanes-v01";
        a.pool_control = {0x00, 0xff, 0x00, 0xff};
        node::SetQSAVEArgs(a);
        BOOST_CHECK(!LoadQSAVEProfile(params).has_value());
        node::SetQSAVEArgs(saved);
    }
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));
}

// The guard registered under the lane's verifier id refuses everything.
BOOST_AUTO_TEST_CASE(guard_verifier_refuses)
{
    BOOST_CHECK(!RegisterLaneGuardVerifier(ChainType::REGTEST)); // no registry: nothing registered
    const auto registry = Force(500);
    BOOST_REQUIRE(RegisterLaneGuardVerifier(ChainType::REGTEST));
    const IQSAVEVerifier* guard = GetQSAVEVerifier(LaneVerifierId(registry->hash));
    BOOST_REQUIRE(guard != nullptr);
    QSAVEProofVerifyInputs inputs;
    BOOST_CHECK(!guard->Verify(inputs));
    BOOST_CHECK(guard->SupportedAuthModes() == std::vector<AuthMode>{AuthMode::HD_WALLET_ROOT});
    BOOST_CHECK(!RegisterLaneGuardVerifier(ChainType::MAIN));
    BOOST_CHECK(!RegisterLaneGuardVerifier(ChainType::SIGNET));
}

// Phase A fails closed: no context, no registry, no index, another registry's
// lane, or a bundle that is not one descriptor per claim.
BOOST_AUTO_TEST_CASE(snapshot_fails_closed)
{
    const auto registry = Force(500);
    const auto profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());
    const ProofSystemProfile* lane = profile->FindProofSystem(REGISTERED_LANE_PROOF_SYSTEM_ID);
    BOOST_REQUIRE(lane != nullptr);
    const EmptyStore store;
    const AnchorIndex anchors{store};
    const QSAVEBundle good = LaneBundle(2, true);
    LaneSnapshot snap;
    const char* reason{nullptr};

    BOOST_CHECK(!SnapshotLane(good, *lane, nullptr, 600, snap, reason));
    BOOST_CHECK_EQUAL(std::string{reason}, errors::QSAVE_REGISTERED_FACTOR_INVALID);
    LaneContext ctx;
    BOOST_CHECK(!SnapshotLane(good, *lane, &ctx, 600, snap, reason)); // no registry, no index
    ctx.registry = registry;
    BOOST_CHECK(!SnapshotLane(good, *lane, &ctx, 600, snap, reason)); // no index
    ctx.anchors = &anchors;
    BOOST_CHECK(SnapshotLane(good, *lane, &ctx, 600, snap, reason));
    BOOST_CHECK_EQUAL(snap.anchors.size(), 2U);
    BOOST_CHECK(!snap.anchors[0].has_value() && !snap.anchors[1].has_value());
    BOOST_CHECK_EQUAL(snap.spend_height, 600);

    // A registry that is not the one the profile's lane was built for.
    LaneContext other{std::make_shared<const Registry>(qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, 501)), &anchors};
    BOOST_CHECK(!SnapshotLane(good, *lane, &other, 600, snap, reason));

    // One descriptor over two claims.
    BOOST_CHECK(!SnapshotLane(LaneBundle(2, false), *lane, &ctx, 600, snap, reason));
    // Fewer descriptors than claims.
    QSAVEBundle fewer = good;
    fewer.proof_descriptors.pop_back();
    BOOST_CHECK(!SnapshotLane(fewer, *lane, &ctx, 600, snap, reason));
    // A descriptor that names a payload that is not there.
    QSAVEBundle missing = good;
    missing.proof_descriptors[1].proof_payload_index = 7;
    BOOST_CHECK(!SnapshotLane(missing, *lane, &ctx, 600, snap, reason));
}

// The registry may be put in force on a signet only after startup said the
// node is the development network.
BOOST_AUTO_TEST_CASE(signet_registry_only_on_the_development_network)
{
    BOOST_CHECK(!ChainMayHaveRegistry(ChainType::SIGNET));
    BOOST_CHECK(!ChainMayHaveRegistry(ChainType::MAIN));
    SetSignetIsQSAVEDevnet(true);
    BOOST_CHECK(ChainMayHaveRegistry(ChainType::SIGNET));
    BOOST_CHECK(!ChainMayHaveRegistry(ChainType::MAIN));
    BOOST_CHECK(!ChainMayHaveRegistry(ChainType::TESTNET));
    BOOST_CHECK(!ChainMayHaveRegistry(ChainType::TESTNET4));
    SetSignetIsQSAVEDevnet(false);
    BOOST_CHECK(!ChainMayHaveRegistry(ChainType::SIGNET));
}

BOOST_AUTO_TEST_SUITE_END()
