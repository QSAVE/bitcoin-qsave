// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for the chain-specific production profile loader and the
// fail-closed startup self-check (profile.h). LoadQSAVEProfile returns a
// loaded, internally consistent profile on regtest only (and for the
// development network's custom signet, which has its own suite); every other
// chain gets std::nullopt. StartupCheckQSAVEProfile re-asserts the height
// ordering, the agreement of the heights with the chain's, policy <= consensus
// and the resolvability of every verifier the profile pins.
//
// The profiles under test are the ones a node loads: the regtest default
// (regtest-qsave-default-v01: the seed-proof lanes always, the registered lane
// when a registry is in force), regtest-qsave-lanes-v01 and, with a registry
// in force, regtest-recovery-v01. No case here verifies a proof.

#include <consensus/qsave/profile.h>

#include <consensus/qsave/bundle.h> // QSAVE::AuthMode
#include <consensus/qsave/carrier.h> // QSAVE_SPEND_MAGIC_BYTES
#include <consensus/qsave/deployment.h> // ComputeCostTableId
#include <consensus/qsave/recovery/profile.h> // ValidateRecoveryProfile
#include <consensus/qsave/recovery/routes/seed_release.h> // RegisterSeedProofReleaseVerifier
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/verifier_iface.h> // RegisterQSAVEVerifier
#include <consensus/qsave/verify.h> // UniversalScopeScriptTypes

#include <chainparams.h> // Params()
#include <kernel/chainparams.h>
#include <node/qsave_args.h> // node::SetQSAVEArgs: the profile name and heights the loader reads
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace QSAVE;

namespace {

//! RegTestingSetup selects the regtest chain. Every loaded profile carries the
//! recovery extension, so the startup check resolves the recovery route
//! verifier ids; the fixture registers the ones the node registers at startup
//! for the profiles loaded here (init.cpp): the release verifier that refuses
//! everything (route 1 of the default with no registry), the seed-proof
//! release verifier (route 2 with the seed lanes) and, when a case puts a
//! registry in force, the registered lane's guard and release verifier.
struct QSAVEProfileTestingSetup : RegTestingSetup {
    const node::QSAVEArgs saved_args{node::GetQSAVEArgs()};

    QSAVEProfileTestingSetup()
    {
        BOOST_REQUIRE(registered::SetActiveRegistry(ChainType::REGTEST, nullptr));
        BOOST_REQUIRE(registered::RegisterLaneReleaseGuardVerifier(ChainType::REGTEST));
        BOOST_REQUIRE(recovery::RegisterSeedProofReleaseVerifier(Params()));
    }
    ~QSAVEProfileTestingSetup()
    {
        node::SetQSAVEArgs(saved_args);
        registered::SetActiveRegistry(ChainType::REGTEST, nullptr);
    }

    //! Put a one-entry SLH-DSA-SHA2-128s registry in force, as -qsaveregistry does.
    std::shared_ptr<const registered::Registry> ForceRegistry(int cutoff)
    {
        auto r = std::make_shared<const registered::Registry>(
            qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, cutoff));
        BOOST_REQUIRE(registered::SetActiveRegistry(ChainType::REGTEST, r));
        BOOST_REQUIRE(registered::RegisterLaneGuardVerifier(ChainType::REGTEST));
        BOOST_REQUIRE(registered::RegisterLaneReleaseVerifier(ChainType::REGTEST));
        return r;
    }

    //! Load under a profile name ("" = the compiled default for the chain).
    std::optional<QSAVEProductionProfile> Load(const std::string& profile_name,
                                               std::optional<int> optional_height = std::nullopt,
                                               std::optional<int> mandatory_height = std::nullopt)
    {
        node::QSAVEArgs a{saved_args};
        a.enabled = true;
        a.profile_name = profile_name;
        a.optional_height = optional_height;
        a.mandatory_height = mandatory_height;
        node::SetQSAVEArgs(a);
        std::optional<QSAVEProductionProfile> p = LoadQSAVEProfile(Params());
        node::SetQSAVEArgs(saved_args);
        return p;
    }
};

//! A spend-side verifier that refuses every proof and declares one auth mode.
class RefusingVerifier final : public IQSAVEVerifier
{
public:
    explicit RefusingVerifier(std::vector<AuthMode> modes) : m_modes{std::move(modes)} {}
    bool Verify(const QSAVEProofVerifyInputs&) const override { return false; }
    uint64_t ExpectedProofLength(const uint256&, const uint256&, AggregationMode, uint32_t) const override { return 0; }
    std::vector<AuthMode> SupportedAuthModes() const override { return m_modes; }

private:
    const std::vector<AuthMode> m_modes;
};

std::vector<uint16_t> ProofSystemIds(const QSAVEProductionProfile& p)
{
    std::vector<uint16_t> out;
    for (const ProofSystemProfile& ps : p.proof_systems) out.push_back(ps.proof_system_id);
    return out;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_profile_tests, QSAVEProfileTestingSetup)

BOOST_AUTO_TEST_CASE(regtest_profile_loads_and_finalizes)
{
    // No profile name: the compiled regtest default.
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());
    BOOST_CHECK(profile->loaded);
    BOOST_CHECK_EQUAL(profile->profile_version, 1);
    // spend_magic is cached at load and must be the canonical 16-byte length.
    BOOST_CHECK_EQUAL(profile->spend_magic.size(), QSAVE_SPEND_MAGIC_BYTES);
    // At least one proof system and a non-empty cost table (loader invariants).
    BOOST_CHECK(!profile->proof_systems.empty());
    BOOST_CHECK(!profile->cost_table.empty());
    // The default by its name is the same profile.
    const std::optional<QSAVEProductionProfile> named = Load(REGTEST_DEFAULT_PROFILE_NAME);
    BOOST_REQUIRE(named.has_value());
    BOOST_CHECK(named->spend_magic == profile->spend_magic);
    BOOST_CHECK(named->activation_id == profile->activation_id);
    BOOST_CHECK(named->cost_table_id == profile->cost_table_id);
    // With no registry in force: the four seed-proof lanes and nothing else,
    // no height at which advance registration ends, the paired carrier.
    BOOST_CHECK((ProofSystemIds(*profile) == std::vector<uint16_t>{9, 10, 11, 12}));
    BOOST_CHECK_EQUAL(profile->watermark_cutoff_height, 0);
    BOOST_CHECK(profile->carrier_kind == CarrierKind::PAIRED_PROOF_TX);
    BOOST_CHECK(profile->pair.has_value());
}

BOOST_AUTO_TEST_CASE(startup_check_passes_for_loaded_profile)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    std::string error;
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(Params(), profile, error), error);
    BOOST_CHECK(error.empty());

    // With a registry in force the default has the registered lane as well,
    // carries the height at which the registry ends advance registration, and passes the same check.
    ForceRegistry(/*cutoff=*/40);
    const std::optional<QSAVEProductionProfile> with_registry = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(with_registry.has_value());
    BOOST_CHECK((ProofSystemIds(*with_registry) == std::vector<uint16_t>{8, 9, 10, 11, 12}));
    BOOST_CHECK_EQUAL(with_registry->watermark_cutoff_height, 40);
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(Params(), with_registry, error), error);
    BOOST_CHECK(error.empty());

    // The lanes profile needs a registry; with one it loads and passes.
    const std::optional<QSAVEProductionProfile> lanes = Load("regtest-qsave-lanes-v01");
    BOOST_REQUIRE(lanes.has_value());
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(Params(), lanes, error), error);
    BOOST_REQUIRE(registered::SetActiveRegistry(ChainType::REGTEST, nullptr));
    BOOST_CHECK(!Load("regtest-qsave-lanes-v01").has_value());
}

BOOST_AUTO_TEST_CASE(startup_check_passes_for_no_profile)
{
    // No profile (the fail-closed default) means mandatory QSAVE is disabled;
    // the startup check has nothing to assert and must succeed.
    std::string error;
    BOOST_CHECK(StartupCheckQSAVEProfile(Params(), std::nullopt, error));

    // QSAVE switched off: the loader returns nothing, whatever the name.
    node::QSAVEArgs off{saved_args};
    off.enabled = false;
    for (const char* name : {"", REGTEST_DEFAULT_PROFILE_NAME, "regtest-qsave-lanes-v01", "regtest-recovery-v01"}) {
        off.profile_name = name;
        node::SetQSAVEArgs(off);
        BOOST_CHECK_MESSAGE(!LoadQSAVEProfile(Params()).has_value(), name);
    }
    node::SetQSAVEArgs(saved_args);
}

BOOST_AUTO_TEST_CASE(startup_check_rejects_bad_height_ordering)
{
    std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    // Violate the ordering invariant: mandatory_height < optional_spend_height.
    profile->qsave_optional_spend_height = 100;
    profile->qsave_mandatory_height = 50;

    std::string error;
    BOOST_CHECK(!StartupCheckQSAVEProfile(Params(), profile, error));
    BOOST_CHECK_EQUAL(error, "QSAVE qsave_mandatory_height must be >= qsave_optional_spend_height");

    // A negative optional height.
    profile = LoadQSAVEProfile(Params());
    profile->qsave_optional_spend_height = -1;
    error.clear();
    BOOST_CHECK(!StartupCheckQSAVEProfile(Params(), profile, error));
    BOOST_CHECK_EQUAL(error, "QSAVE qsave_optional_spend_height must be non-negative");

    // The loader itself fails closed on the same ordering (heights from the
    // argument surface).
    BOOST_CHECK(!Load("", /*optional_height=*/100, /*mandatory_height=*/50).has_value());
}

BOOST_AUTO_TEST_CASE(startup_check_rejects_unfinalized_profile)
{
    std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    // A profile that did not finalize (loaded == false) must be rejected.
    profile->loaded = false;

    std::string error;
    BOOST_CHECK(!StartupCheckQSAVEProfile(Params(), profile, error));
    BOOST_CHECK_EQUAL(error, "QSAVE profile failed to load (not finalized); refusing to start with QSAVE enabled");
}

BOOST_AUTO_TEST_CASE(heights_come_from_the_argument_surface)
{
    // With no height arguments the profile carries the chain's compiled
    // heights, and the startup check (which requires the two to agree) passes.
    const Consensus::Params& consensus = Params().GetConsensus();
    const std::optional<QSAVEProductionProfile> compiled = Load("");
    BOOST_REQUIRE(compiled.has_value());
    BOOST_CHECK_EQUAL(compiled->qsave_optional_spend_height, consensus.qsave_optional_spend_height);
    BOOST_CHECK_EQUAL(compiled->qsave_mandatory_height, consensus.qsave_mandatory_height);

    // Explicit heights are the profile's heights, and they are committed: the
    // deployment profile hash differs.
    const std::optional<QSAVEProductionProfile> explicit_heights = Load("", /*optional_height=*/7, /*mandatory_height=*/77);
    BOOST_REQUIRE(explicit_heights.has_value());
    BOOST_CHECK_EQUAL(explicit_heights->qsave_optional_spend_height, 7);
    BOOST_CHECK_EQUAL(explicit_heights->qsave_mandatory_height, 77);
    BOOST_REQUIRE(compiled->recovery.has_value() && explicit_heights->recovery.has_value());
    BOOST_CHECK(explicit_heights->recovery->conditional_profile_hash != compiled->recovery->conditional_profile_hash);

    // A profile whose heights are not the chain's is refused at startup; the
    // same profile against chain parameters built with those heights passes.
    std::string error;
    std::optional<QSAVEProductionProfile> mismatched = explicit_heights;
    BOOST_CHECK(!StartupCheckQSAVEProfile(Params(), mismatched, error));
    BOOST_CHECK_EQUAL(error, "QSAVE profile activation heights disagree with Consensus::Params");
    CChainParams::RegTestOptions opts;
    opts.qsave_optional_spend_height = 7;
    opts.qsave_mandatory_height = 77;
    const std::unique_ptr<const CChainParams> pinned = CChainParams::RegTest(opts);
    error.clear();
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(*pinned, mismatched, error), error);
}

BOOST_AUTO_TEST_CASE(policy_limits_are_within_consensus_limits)
{
    for (const bool with_registry : {false, true}) {
        if (with_registry) ForceRegistry(/*cutoff=*/40);
        const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
        BOOST_REQUIRE(profile.has_value());
        const QSAVEConsensusLimits& c = profile->consensus_limits;
        const QSAVEPolicyLimits& p = profile->policy_limits;
        BOOST_CHECK_LE(p.max_bundle_bytes, c.max_bundle_bytes);
        BOOST_CHECK_LE(p.max_inputs_per_tx, c.max_inputs_per_tx);
        BOOST_CHECK_LE(p.max_proofs_per_tx, c.max_proofs_per_tx);
        BOOST_CHECK_LE(p.max_chunk_payload_bytes, c.max_chunk_payload_bytes);
        BOOST_CHECK_LE(p.max_spend_chunks_per_tx, c.max_spend_chunks_per_tx);
        BOOST_CHECK_LE(p.max_verify_cost_per_tx, c.max_verify_cost_per_tx);
        BOOST_CHECK_LE(p.max_verify_cost_per_package, c.max_verify_cost_per_block);

        // Each policy limit raised one above its consensus counterpart is
        // refused by the startup check.
        const std::vector<void (*)(QSAVEProductionProfile&)> breaches{
            [](QSAVEProductionProfile& q) { q.policy_limits.max_bundle_bytes = q.consensus_limits.max_bundle_bytes + 1; },
            [](QSAVEProductionProfile& q) { q.policy_limits.max_inputs_per_tx = q.consensus_limits.max_inputs_per_tx + 1; },
            [](QSAVEProductionProfile& q) { q.policy_limits.max_proofs_per_tx = q.consensus_limits.max_proofs_per_tx + 1; },
            [](QSAVEProductionProfile& q) { q.policy_limits.max_chunk_payload_bytes = q.consensus_limits.max_chunk_payload_bytes + 1; },
            [](QSAVEProductionProfile& q) { q.policy_limits.max_spend_chunks_per_tx = q.consensus_limits.max_spend_chunks_per_tx + 1; },
            [](QSAVEProductionProfile& q) { q.policy_limits.max_verify_cost_per_tx = q.consensus_limits.max_verify_cost_per_tx + 1; },
            [](QSAVEProductionProfile& q) { q.policy_limits.max_verify_cost_per_package = q.consensus_limits.max_verify_cost_per_block + 1; },
        };
        for (const auto& breach : breaches) {
            std::optional<QSAVEProductionProfile> bad = profile;
            breach(*bad);
            std::string error;
            BOOST_CHECK(!StartupCheckQSAVEProfile(Params(), bad, error));
            BOOST_CHECK_EQUAL(error, "QSAVE policy limits exceed consensus limits");
        }
    }
}

BOOST_AUTO_TEST_CASE(cost_table_is_complete_and_its_id_is_its_content_hash)
{
    for (const bool with_registry : {false, true}) {
        if (with_registry) ForceRegistry(/*cutoff=*/40);
        const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
        BOOST_REQUIRE(profile.has_value());
        BOOST_CHECK(profile->cost_table_id == ComputeCostTableId(*profile));
        const uint32_t max_inputs = profile->consensus_limits.max_inputs_per_tx;
        BOOST_CHECK_GT(max_inputs, 0U);
        // Every (proof system, aggregation mode) the profile declares has a row.
        for (const ProofSystemProfile& ps : profile->proof_systems) {
            for (const AggregationMode mode : ps.aggregation_modes) {
                const auto row = std::find_if(profile->cost_table.begin(), profile->cost_table.end(), [&](const QSAVECostTableEntry& e) {
                    return e.verifier_id == ps.verifier_id && e.proof_shape_id == ps.proof_shape_id && e.aggregation_mode == mode;
                });
                BOOST_CHECK_MESSAGE(row != profile->cost_table.end(),
                                    "no cost row for proof system " << ps.proof_system_id << " mode " << static_cast<int>(mode));
            }
        }
        // Every row: non-negative costs, and ranges that cover
        // [1, max_inputs_per_tx] with no gap and no overlap.
        for (const QSAVECostTableEntry& row : profile->cost_table) {
            BOOST_CHECK_GE(row.fixed_cost, 0);
            BOOST_CHECK_GE(row.per_claim_cost, 0);
            BOOST_REQUIRE(!row.piecewise_surcharge.empty());
            uint32_t expected_first = 1;
            for (const QSAVECostTableEntry::SurchargeRange& r : row.piecewise_surcharge) {
                BOOST_CHECK_EQUAL(r.first_claim_count, expected_first);
                BOOST_CHECK_GE(r.last_claim_count, r.first_claim_count);
                BOOST_CHECK_GE(r.surcharge, 0);
                expected_first = r.last_claim_count + 1;
            }
            BOOST_CHECK_EQUAL(row.piecewise_surcharge.back().last_claim_count, max_inputs);
        }
        // The registered lane's rows carry the registry's worst-case
        // verification cost for each claim, and no fixed cost.
        if (with_registry) {
            const std::shared_ptr<const registered::Registry> registry = registered::ActiveRegistry(ChainType::REGTEST);
            const ProofSystemProfile* lane = profile->FindProofSystem(registered::REGISTERED_LANE_PROOF_SYSTEM_ID);
            BOOST_REQUIRE(lane != nullptr && registry != nullptr);
            int lane_rows{0};
            for (const QSAVECostTableEntry& row : profile->cost_table) {
                if (row.verifier_id != lane->verifier_id) continue;
                ++lane_rows;
                BOOST_CHECK_EQUAL(row.fixed_cost, 0);
                BOOST_CHECK_EQUAL(row.per_claim_cost, registered::LanePerClaimCost(*registry));
            }
            BOOST_CHECK_EQUAL(lane_rows, 2);
        }
    }
}

BOOST_AUTO_TEST_CASE(default_profile_advertises_only_hd_wallet_root)
{
    // The profile-level auth modes are the union of the modes its proof
    // systems declare. Every proof system of the default (the seed-proof
    // lanes, and the registered lane with a registry) declares HD_WALLET_ROOT
    // and nothing else.
    for (const bool with_registry : {false, true}) {
        if (with_registry) ForceRegistry(/*cutoff=*/40);
        const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
        BOOST_REQUIRE(profile.has_value());

        BOOST_REQUIRE_EQUAL(profile->direct_auth_modes.size(), 1U);
        BOOST_CHECK(profile->direct_auth_modes[0] == AuthMode::HD_WALLET_ROOT);
        BOOST_CHECK(std::find(profile->direct_auth_modes.begin(), profile->direct_auth_modes.end(),
                              AuthMode::SCRIPT_POLICY_ROOT) == profile->direct_auth_modes.end());
        BOOST_CHECK(std::find(profile->direct_auth_modes.begin(), profile->direct_auth_modes.end(),
                              AuthMode::ACCOUNT_ROOT) == profile->direct_auth_modes.end());
        std::set<AuthMode> declared;
        for (const ProofSystemProfile& ps : profile->proof_systems) {
            BOOST_CHECK(!ps.direct_auth_modes.empty());
            declared.insert(ps.direct_auth_modes.begin(), ps.direct_auth_modes.end());
        }
        BOOST_CHECK(declared == std::set<AuthMode>(profile->direct_auth_modes.begin(), profile->direct_auth_modes.end()));
        // One public-input layout for each declared mode.
        BOOST_REQUIRE_EQUAL(profile->public_input_layouts.size(), 1U);
        BOOST_CHECK(profile->public_input_layouts[0].auth_mode == AuthMode::HD_WALLET_ROOT);

        // The classes with no factor path are recomputed from what the
        // profile's verifiers take, not declared: the registered lane takes
        // P2PKH, P2WPKH, the Taproot key path and P2SH-P2WPKH. P2PK and the
        // other seven universal-scope classes take the recovery path.
        const std::vector<PrevoutScriptType> expected_recovery_only{
            PrevoutScriptType::P2PK,
            PrevoutScriptType::P2SH_LEGACY_SCRIPT, PrevoutScriptType::P2WSH,
            PrevoutScriptType::BARE_MULTISIG, PrevoutScriptType::BARE_SCRIPT,
            PrevoutScriptType::UNKNOWN_STANDARD, PrevoutScriptType::UNKNOWN_NONSTANDARD,
            PrevoutScriptType::P2SH_P2WSH};
        BOOST_CHECK(ScriptTypesWithoutFactorPath(*profile) == expected_recovery_only);
        for (const PrevoutScriptType type : UniversalScopeScriptTypes()) {
            BOOST_CHECK(HasRecoveryPath(*profile, type));
        }
    }
}

BOOST_AUTO_TEST_CASE(auth_mode_cross_check_fails_closed)
{
    // A proof system must never declare an auth mode its pinned verifier
    // cannot prove. The loader cross-checks each proof system's modes against
    // the verifier registered under its verifier id and returns no profile on
    // a mismatch; the startup check does the same on a chain other than
    // regtest once the enforcement height is set.
    static const RefusingVerifier script_policy_only{{AuthMode::SCRIPT_POLICY_ROOT}};

    // (1) At load. A registry of its own, so that the verifier id replaced
    // below is no other case's. The lane declares HD_WALLET_ROOT; its guard
    // verifier supports HD_WALLET_ROOT: loads.
    const std::shared_ptr<const registered::Registry> registry = ForceRegistry(/*cutoff=*/41);
    const uint256 lane_verifier_id = registered::LaneVerifierId(registry->hash);
    BOOST_REQUIRE(GetQSAVEVerifier(lane_verifier_id) != nullptr);
    BOOST_REQUIRE(GetQSAVEVerifier(lane_verifier_id)->SupportedAuthModes() == std::vector<AuthMode>{AuthMode::HD_WALLET_ROOT});
    BOOST_REQUIRE(Load("").has_value());
    BOOST_REQUIRE(Load("regtest-qsave-lanes-v01").has_value());
    // The same id resolving to a verifier that supports SCRIPT_POLICY_ROOT
    // only: no profile with the lane loads.
    RegisterQSAVEVerifier(lane_verifier_id, &script_policy_only);
    BOOST_CHECK(!Load("").has_value());
    BOOST_CHECK(!Load("regtest-qsave-lanes-v01").has_value());
    BOOST_CHECK(!Load("regtest-recovery-v01").has_value());
    // The guard back in place: loads again.
    BOOST_REQUIRE(registered::RegisterLaneGuardVerifier(ChainType::REGTEST));
    const std::optional<QSAVEProductionProfile> loaded = Load("");
    BOOST_REQUIRE(loaded.has_value());

    // (2) At startup, on a public test chain (no profile loads there through
    // the loader; the check is for a profile obtained any other way). The
    // chain's heights are the profile's, and the enforcement height counts as
    // set.
    const auto testnet4 = CChainParams::TestNet4();
    const uint256 test_id_a{0xA7};
    const uint256 test_id_b{0xA8};
    std::optional<QSAVEProductionProfile> off_regtest = loaded;
    off_regtest->qsave_optional_spend_height = testnet4->GetConsensus().qsave_optional_spend_height;
    off_regtest->qsave_mandatory_height = testnet4->GetConsensus().qsave_mandatory_height;
    off_regtest->proof_systems.resize(1);
    off_regtest->proof_systems[0].direct_auth_modes = {AuthMode::HD_WALLET_ROOT};
    // No verifier registered under the pinned id.
    off_regtest->proof_systems[0].verifier_id = test_id_a;
    BOOST_REQUIRE(GetQSAVEVerifier(test_id_a) == nullptr);
    std::string error;
    BOOST_CHECK(!StartupCheckQSAVEProfile(*testnet4, off_regtest, error));
    BOOST_CHECK_MESSAGE(error.find("requires a registered production verifier") != std::string::npos, error);
    // A verifier that does not support the declared mode.
    off_regtest->proof_systems[0].verifier_id = test_id_b;
    RegisterQSAVEVerifier(test_id_b, &script_policy_only);
    error.clear();
    BOOST_CHECK(!StartupCheckQSAVEProfile(*testnet4, off_regtest, error));
    BOOST_CHECK_MESSAGE(error.find("the pinned verifier does not support an auth mode its proof system declares") != std::string::npos, error);
    // With the mode the verifier supports the cross-check passes, and the
    // profile is still refused off regtest: the recovery extension is
    // regtest-only.
    off_regtest->proof_systems[0].direct_auth_modes = {AuthMode::SCRIPT_POLICY_ROOT};
    error.clear();
    BOOST_CHECK(!StartupCheckQSAVEProfile(*testnet4, off_regtest, error));
    BOOST_CHECK_MESSAGE(error.find("auth mode") == std::string::npos, error);
    BOOST_CHECK(!error.empty());
}

BOOST_AUTO_TEST_CASE(recovery_extension_is_always_present)
{
    // Recovery is part of the base rule: every profile the loader returns
    // carries the recovery extension, and the extension validates against the
    // profile it extends.
    const auto check = [&](const std::string& name) {
        BOOST_TEST_CONTEXT("profile '" << name << "'")
        {
            const std::optional<QSAVEProductionProfile> profile = Load(name);
            BOOST_REQUIRE(profile.has_value());
            BOOST_REQUIRE(profile->recovery.has_value());
            std::string error;
            BOOST_CHECK_MESSAGE(recovery::ValidateRecoveryProfile(*profile->recovery, *profile, error), error);
            BOOST_CHECK_EQUAL(profile->recovery->routes.size(), 2U);
            BOOST_CHECK(profile->recovery->native_registry.empty()); // nothing is native
        }
    };
    check("");
    ForceRegistry(/*cutoff=*/40);
    check("");
    check(REGTEST_DEFAULT_PROFILE_NAME);
    check("regtest-qsave-lanes-v01");
    check("regtest-recovery-v01");

    // A profile stripped of the extension under a finite enforcement height
    // is refused at startup.
    CChainParams::RegTestOptions opts;
    opts.qsave_mandatory_height = 77;
    const std::unique_ptr<const CChainParams> pinned = CChainParams::RegTest(opts);
    std::optional<QSAVEProductionProfile> finite = Load("", std::nullopt, /*mandatory_height=*/77);
    BOOST_REQUIRE(finite.has_value());
    std::string error;
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(*pinned, finite, error), error);
    finite->recovery.reset();
    error.clear();
    BOOST_CHECK(!StartupCheckQSAVEProfile(*pinned, finite, error));
    BOOST_CHECK(error.find("carries no recovery profile") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(unknown_names_do_not_load_and_ids_derive_from_the_name)
{
    // The loader returns nothing for a name it does not know (fail closed):
    // names that never had a profile, and names that are no longer profile
    // names (custom-stk1-v06 and custom-stk1-v07).
    for (const char* name : {"custom-stk1-v06", "custom-stk1-v07", "main-stk1-v06", "signet-stk1-v06",
                             "testnet4-stk1-v06", "regtest-stk1-v06", "regtest-stk1-v07", "regtest-qsave-default-v02", "no-such-profile"}) {
        BOOST_CHECK_MESSAGE(!Load(name).has_value(), name);
        ForceRegistry(/*cutoff=*/40);
        BOOST_CHECK_MESSAGE(!Load(name).has_value(), name);
        BOOST_REQUIRE(registered::SetActiveRegistry(ChainType::REGTEST, nullptr));
    }
    // The development network's profile is not a regtest profile.
    BOOST_CHECK(!Load(QSAVEDevnet::PROFILE_NAME).has_value());

    // Every identifier that separates one profile from another derives from
    // the profile name: under one registry the default and the lanes profile
    // have the same proof systems and the same network id, and differ in
    // activation id, carrier format id and so in spend magic.
    ForceRegistry(/*cutoff=*/40);
    const std::optional<QSAVEProductionProfile> by_default = Load("");
    const std::optional<QSAVEProductionProfile> lanes = Load("regtest-qsave-lanes-v01");
    BOOST_REQUIRE(by_default.has_value() && lanes.has_value());
    BOOST_CHECK(ProofSystemIds(*by_default) == ProofSystemIds(*lanes));
    BOOST_CHECK(by_default->network_id == lanes->network_id);
    BOOST_CHECK(by_default->activation_id != lanes->activation_id);
    BOOST_CHECK(by_default->carrier_format_id != lanes->carrier_format_id);
    BOOST_CHECK(by_default->test_vector_suite_id != lanes->test_vector_suite_id);
    BOOST_CHECK(by_default->spend_magic != lanes->spend_magic);
}

BOOST_AUTO_TEST_SUITE_END()
