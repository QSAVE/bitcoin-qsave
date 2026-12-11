// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the deployment profile, its content hashes and the native-path
// registry.
//
//  - The C++ hashes equal the ones the independent generator
//    (contrib/qsave-recovery/gen_profile_pins.py) wrote to the pins file. The
//    pins file is of the unit-test profile: the regtest test profile's
//    identifiers with the registered route as its proof system, for the test
//    registry (test/util/qsave_recovery_doubles.h).
//  - Changing any field of the deployment profile, any field of a native
//    registry entry, the cost table, the factor registry or the factor policy
//    changes the hash that commits to it.
//  - A stored hash that does not match its content fails validation.
//  - An empty native registry is valid.

#include <chainparams.h>
#include <consensus/qsave/deployment.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/registered/registry.h>
#include <kernel/chainparams.h>
#include <test/data/qsave/recovery/profile_pins.v1.json.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <vector>

using namespace QSAVE;
using namespace QSAVE::recovery;

namespace {

//! The test registry is in force: the profile's proof system is the
//! registered lane, whose verifier id resolves to the lane's guard. No case
//! here verifies a proof.
struct DeploymentRegtestSetup : BasicTestingSetup {
    DeploymentRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
    qsave_test::RecoveryDoublesScope doubles;
};

UniValue Ledger()
{
    UniValue ledger;
    BOOST_REQUIRE(ledger.read(std::string{json_tests::profile_pins}));
    return ledger;
}

//! The pins file's profile: heights optional 1 and enforcement 100, the test
//! registry, the route doubles.
QSAVEProductionProfile Profile(bool with_native = false)
{
    qsave_test::ProfileOptions options;
    options.with_native = with_native;
    std::string error;
    const std::optional<QSAVEProductionProfile> profile = qsave_test::BuildRecoveryProfile(1, 100, options, &error);
    BOOST_REQUIRE_MESSAGE(profile.has_value() && profile->recovery.has_value(), error);
    return *profile;
}

void CheckAgainstLedger(const QSAVEProductionProfile& profile, const UniValue& dp)
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const QSAVEDeploymentProfile d = BuildDeploymentProfile(profile, rec);
    BOOST_CHECK_EQUAL(d.profile_version, dp["profile_version"].getInt<int>());
    BOOST_CHECK_EQUAL(d.optional_height, dp["optional_height"].getInt<int>());
    BOOST_CHECK_EQUAL(d.enforcement_height, dp["enforcement_height"].getInt<int>());
    BOOST_CHECK_EQUAL(d.watermark_cutoff_height, dp["watermark_cutoff_height"].getInt<int>());
    BOOST_CHECK_EQUAL(HexStr(ComputeDeploymentProfileHash(d)), dp["deployment_profile_hash"].get_str());
    BOOST_CHECK_EQUAL(d.CanonicalEncode().size(), static_cast<size_t>(dp["canonical_encoding_length"].getInt<int>()));
    BOOST_CHECK_EQUAL(HexStr(d.post_quantum_native_registry_hash), dp["post_quantum_native_registry_hash"].get_str());
    BOOST_CHECK_EQUAL(rec.native_registry.size(),
                      static_cast<size_t>(dp["post_quantum_native_registry_entries"].getInt<int>()));
    BOOST_CHECK_EQUAL(HexStr(d.automatic_factor_registry_hash), dp["automatic_factor_registry_hash"].get_str());
    BOOST_CHECK_EQUAL(HexStr(d.mandatory_factor_policy_hash), dp["mandatory_factor_policy_hash"].get_str());
    BOOST_CHECK_EQUAL(HexStr(d.recovery_profile_hash), dp["recovery_profile_hash"].get_str());
    BOOST_CHECK_EQUAL(HexStr(d.carrier_format_id), dp["carrier_format_id"].get_str());
    BOOST_CHECK_EQUAL(d.maximum_recovery_fee_rate, dp["maximum_recovery_fee_rate"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(d.maximum_recovery_absolute_fee, dp["maximum_recovery_absolute_fee"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(HexStr(d.consensus_cost_table_id), dp["consensus_cost_table_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(d.test_vector_suite_id), dp["test_vector_suite_id"].get_str());
    // The stored record-facing hash is the deployment-profile hash.
    BOOST_CHECK(rec.conditional_profile_hash == ComputeDeploymentProfileHash(d));
    // The base profile's cost-table id is the content hash.
    BOOST_CHECK(profile.cost_table_id == ComputeCostTableId(profile));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_deployment_profile_tests, DeploymentRegtestSetup)

BOOST_AUTO_TEST_CASE(independent_generator_reproduces_every_hash)
{
    const UniValue ledger = Ledger();
    // Node-identical profile: EMPTY native registry.
    CheckAgainstLedger(Profile(), ledger["deployment_profile"]);
    BOOST_CHECK(Profile().recovery->native_registry.empty());
    // Unit-test variant: one native entry, the native-path double.
    const UniValue& variant = ledger["native_variant"];
    const QSAVEProductionProfile with_native = Profile(/*with_native=*/true);
    CheckAgainstLedger(with_native, variant["deployment_profile"]);
    BOOST_CHECK_EQUAL(HexStr(with_native.recovery->recovery_profile_hash), variant["recovery_profile_hash"].get_str());
    BOOST_REQUIRE_EQUAL(with_native.recovery->native_registry.size(), 1U);
    const QSAVENativePathEntry& e = with_native.recovery->native_registry[0];
    const UniValue& le = variant["native_registry"][0];
    BOOST_CHECK_EQUAL(HexStr(e.native_path_id), le["native_path_id"].get_str());
    BOOST_CHECK_EQUAL(e.native_path_version, le["native_path_version"].getInt<int>());
    BOOST_CHECK_EQUAL(HexStr(e.output_and_executed_path_rule_hash), le["output_and_executed_path_rule_hash"].get_str());
    BOOST_CHECK_EQUAL(HexStr(e.authorization_statement_hash), le["authorization_statement_hash"].get_str());
    BOOST_CHECK_EQUAL(HexStr(e.verifier_id), le["verifier_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(e.verifier_program_hash), le["verifier_program_hash"].get_str());
    BOOST_CHECK_EQUAL(HexStr(e.transaction_message_id), le["transaction_message_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(e.canonical_encoding_id), le["canonical_encoding_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(e.cost_table_id), le["cost_table_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(e.test_vector_suite_id), le["test_vector_suite_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(e.activation_id), le["activation_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(qsave_test::NativeDoubleScriptPubKey()), ledger["native_double"]["script_pub_key"].get_str());
    BOOST_CHECK_EQUAL(HexStr(qsave_test::NativeDoubleLeaf()), ledger["native_double"]["leaf"].get_str());
    // The two variants differ in exactly the hashes that commit to the registry.
    BOOST_CHECK(with_native.recovery->post_quantum_native_registry_hash !=
                Profile().recovery->post_quantum_native_registry_hash);
    BOOST_CHECK(with_native.recovery->conditional_profile_hash != Profile().recovery->conditional_profile_hash);
    BOOST_CHECK(with_native.recovery->automatic_factor_registry_hash ==
                Profile().recovery->automatic_factor_registry_hash);
}

BOOST_AUTO_TEST_CASE(independent_generator_reproduces_the_registered_lane)
{
    // What the content hashes above are hashes OF, field by field: the
    // registry artifact, the lane's proof system, its two cost rows, the
    // height at which advance registration ends, the route verifier ids, and the classes left with no factor
    // path. A disagreement shows here by name, not only as a different hash.
    const UniValue ledger = Ledger();
    const QSAVEProductionProfile profile = Profile();
    const std::shared_ptr<const registered::Registry> registry = registered::ActiveRegistry(ChainType::REGTEST);
    BOOST_REQUIRE(registry != nullptr);

    // The registry: artifact bytes, hash, the height at which advance registration ends.
    const UniValue& lr = ledger["registry"];
    BOOST_CHECK_EQUAL(HexStr(registered::EncodeRegistry(*registry)), lr["artifact"].get_str());
    BOOST_CHECK_EQUAL(HexStr(registry->hash), lr["registry_hash"].get_str());
    BOOST_CHECK_EQUAL(HexStr(registered::RegistryHash(registered::EncodeRegistry(*registry))), lr["registry_hash"].get_str());
    BOOST_CHECK_EQUAL(registry->watermark_cutoff_height, lr["watermark_cutoff_height"].getInt<int>());
    BOOST_CHECK_EQUAL(qsave_test::TEST_REGISTRY_CUTOFF, lr["watermark_cutoff_height"].getInt<int>());
    BOOST_CHECK_EQUAL(profile.watermark_cutoff_height, lr["watermark_cutoff_height"].getInt<int>());
    BOOST_CHECK_EQUAL(profile.watermark_cutoff_height, ledger["deployment_profile"]["watermark_cutoff_height"].getInt<int>());
    // The artifact the generator wrote loads as a registry, with that hash.
    {
        const std::vector<unsigned char> artifact = ParseHex(lr["artifact"].get_str());
        registered::Registry loaded;
        std::string error;
        BOOST_CHECK_MESSAGE(registered::LoadRegistry(artifact, &registry->hash, loaded, error), error);
        BOOST_CHECK(loaded.hash == registry->hash);
    }

    // The lane: one proof system, id 8, HD_WALLET_ROOT, both aggregation modes.
    const UniValue& ll = ledger["registered_lane"];
    BOOST_CHECK_EQUAL(ll["registry_hash"].get_str(), lr["registry_hash"].get_str());
    BOOST_REQUIRE_EQUAL(profile.proof_systems.size(), 1U);
    const ProofSystemProfile& ps = profile.proof_systems[0];
    BOOST_CHECK_EQUAL(ps.proof_system_id, registered::REGISTERED_LANE_PROOF_SYSTEM_ID);
    BOOST_CHECK_EQUAL(ps.proof_system_id, ll["proof_system_id"].getInt<int>());
    BOOST_CHECK_EQUAL(HexStr(ps.verifier_id), ll["verifier_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(ps.verifier_program_hash), ll["verifier_program_hash"].get_str());
    BOOST_CHECK_EQUAL(HexStr(ps.proof_shape_id), ll["proof_shape_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(ps.proof_public_input_layout_hash), ll["proof_public_input_layout_hash"].get_str());
    BOOST_REQUIRE_EQUAL(ps.direct_auth_modes.size(), ll["auth_modes"].size());
    for (size_t i = 0; i < ps.direct_auth_modes.size(); ++i) {
        BOOST_CHECK_EQUAL(static_cast<int>(ps.direct_auth_modes[i]), ll["auth_modes"][i].getInt<int>());
    }
    BOOST_REQUIRE_EQUAL(ps.aggregation_modes.size(), ll["aggregation_modes"].size());
    for (size_t i = 0; i < ps.aggregation_modes.size(); ++i) {
        BOOST_CHECK_EQUAL(static_cast<int>(ps.aggregation_modes[i]), ll["aggregation_modes"][i].getInt<int>());
    }
    BOOST_CHECK(!ps.production_aggregation_required);
    BOOST_REQUIRE_EQUAL(profile.direct_auth_modes.size(), 1U);
    BOOST_CHECK(profile.direct_auth_modes[0] == AuthMode::HD_WALLET_ROOT);
    BOOST_REQUIRE_EQUAL(profile.public_input_layouts.size(), 1U);
    BOOST_CHECK(profile.public_input_layouts[0].auth_mode == AuthMode::HD_WALLET_ROOT);
    BOOST_CHECK_EQUAL(HexStr(profile.public_input_layouts[0].layout_id), ll["layout_hd_wallet_root_id"].get_str());
    BOOST_CHECK(registered::IsLaneOf(ps, *registry));

    // The cost table: the lane's two rows and the two ceilings it commits to.
    const UniValue& lc = ledger["cost_table"];
    const UniValue& rows = lc["rows"];
    BOOST_REQUIRE_EQUAL(profile.cost_table.size(), rows.size());
    BOOST_REQUIRE_EQUAL(profile.cost_table.size(), 2U);
    for (size_t i = 0; i < profile.cost_table.size(); ++i) {
        const QSAVECostTableEntry& row = profile.cost_table[i];
        BOOST_CHECK_EQUAL(HexStr(row.verifier_id), rows[i]["verifier_id"].get_str());
        BOOST_CHECK_EQUAL(HexStr(row.proof_shape_id), rows[i]["proof_shape_id"].get_str());
        BOOST_CHECK_EQUAL(static_cast<int>(row.aggregation_mode), rows[i]["aggregation_mode"].getInt<int>());
        BOOST_CHECK_EQUAL(row.fixed_cost, rows[i]["fixed_cost"].getInt<int64_t>());
        BOOST_CHECK_EQUAL(row.per_claim_cost, rows[i]["per_claim_cost"].getInt<int64_t>());
        BOOST_CHECK_EQUAL(row.per_claim_cost, ll["per_claim_cost"].getInt<int64_t>());
        BOOST_CHECK_EQUAL(row.per_claim_cost, registered::LanePerClaimCost(*registry));
        const UniValue& ranges = rows[i]["ranges"];
        BOOST_REQUIRE_EQUAL(row.piecewise_surcharge.size(), ranges.size());
        for (size_t k = 0; k < row.piecewise_surcharge.size(); ++k) {
            BOOST_CHECK_EQUAL(row.piecewise_surcharge[k].first_claim_count, static_cast<uint32_t>(ranges[k]["first_claim_count"].getInt<int>()));
            BOOST_CHECK_EQUAL(row.piecewise_surcharge[k].last_claim_count, static_cast<uint32_t>(ranges[k]["last_claim_count"].getInt<int>()));
            BOOST_CHECK_EQUAL(row.piecewise_surcharge[k].surcharge, ranges[k]["surcharge"].getInt<int64_t>());
        }
    }
    BOOST_CHECK_EQUAL(profile.consensus_limits.max_verify_cost_per_tx, lc["max_verify_cost_per_tx"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(profile.consensus_limits.max_verify_cost_per_block, lc["max_verify_cost_per_block"].getInt<int64_t>());

    // The route verifier ids the unit-test profile pins: the route doubles.
    const UniValue& lv = ledger["route_verifier_ids"];
    BOOST_CHECK_EQUAL(HexStr(qsave_test::Route1DoubleVerifierId()), lv["1"].get_str());
    BOOST_CHECK_EQUAL(HexStr(qsave_test::Route2DoubleVerifierId()), lv["2"].get_str());
    BOOST_REQUIRE_EQUAL(profile.recovery->routes.size(), 2U);
    BOOST_CHECK_EQUAL(HexStr(profile.recovery->routes[0].verifier_id), lv["1"].get_str());
    BOOST_CHECK_EQUAL(HexStr(profile.recovery->routes[1].verifier_id), lv["2"].get_str());

    // The script classes with no factor path: the generator's own statement
    // of what the profile's verifiers take (the four single-key families;
    // P2PK is not one) against the C++ one.
    const UniValue& classes = ledger["script_classes_without_factor_path"];
    const std::vector<PrevoutScriptType> none = ScriptTypesWithoutFactorPath(profile);
    BOOST_REQUIRE_EQUAL(none.size(), classes.size());
    for (size_t i = 0; i < none.size(); ++i) {
        BOOST_CHECK_EQUAL(static_cast<int>(none[i]), classes[i].getInt<int>());
    }
}

BOOST_AUTO_TEST_CASE(any_deployment_field_change_alters_the_hash)
{
    const QSAVEProductionProfile profile = Profile();
    const QSAVEDeploymentProfile base = BuildDeploymentProfile(profile, *profile.recovery);
    const uint256 base_hash = ComputeDeploymentProfileHash(base);

    const auto flip = [](uint256& v) { v.begin()[7] ^= 0x01; };
    const std::vector<std::pair<const char*, std::function<void(QSAVEDeploymentProfile&)>>> mutations{
        {"profile_version", [](auto& d) { d.profile_version += 1; }},
        {"network_id", [&](auto& d) { flip(d.network_id); }},
        {"activation_id", [&](auto& d) { flip(d.activation_id); }},
        {"optional_height", [](auto& d) { d.optional_height += 1; }},
        {"enforcement_height", [](auto& d) { d.enforcement_height += 1; }},
        {"watermark_cutoff_height", [](auto& d) { d.watermark_cutoff_height += 1; }},
        {"scope_mode", [](auto& d) { d.scope_mode += 1; }},
        {"post_quantum_native_registry_hash", [&](auto& d) { flip(d.post_quantum_native_registry_hash); }},
        {"automatic_factor_registry_hash", [&](auto& d) { flip(d.automatic_factor_registry_hash); }},
        {"mandatory_factor_policy_hash", [&](auto& d) { flip(d.mandatory_factor_policy_hash); }},
        {"recovery_profile_hash", [&](auto& d) { flip(d.recovery_profile_hash); }},
        {"carrier_format_id", [&](auto& d) { flip(d.carrier_format_id); }},
        {"maximum_recovery_fee_rate", [](auto& d) { d.maximum_recovery_fee_rate += 1; }},
        {"maximum_recovery_absolute_fee", [](auto& d) { d.maximum_recovery_absolute_fee += 1; }},
        {"consensus_cost_table_id", [&](auto& d) { flip(d.consensus_cost_table_id); }},
        {"test_vector_suite_id", [&](auto& d) { flip(d.test_vector_suite_id); }},
    };
    BOOST_CHECK_EQUAL(mutations.size(), 16U); // the BIP's sixteen fields
    std::set<uint256> seen{base_hash};
    for (const auto& [name, mutate] : mutations) {
        BOOST_TEST_CONTEXT(name)
        {
            QSAVEDeploymentProfile d = base;
            mutate(d);
            const uint256 h = ComputeDeploymentProfileHash(d);
            BOOST_CHECK(h != base_hash);
            BOOST_CHECK(seen.insert(h).second); // distinct from every other mutation
        }
    }
    // The optional-stage mode as a switch: the mode is committed by the hash,
    // and the default leaves the encoding as it was.
    {
        QSAVEDeploymentProfile relay = base;
        BOOST_CHECK_EQUAL(base.optional_stage_mode, 0);
        relay.optional_stage_mode = 1;
        const uint256 h = ComputeDeploymentProfileHash(relay);
        BOOST_CHECK(h != base_hash);
        BOOST_CHECK(seen.insert(h).second);
        BOOST_CHECK_EQUAL(relay.CanonicalEncode().size(), base.CanonicalEncode().size() + 1);
        // Through the production profile: the recovery extension's
        // conditional_profile_hash is the deployment hash, so it moves too.
        QSAVEProductionProfile relay_profile = profile;
        relay_profile.optional_stage_mode = OptionalStageMode::RELAY_ONLY_BEFORE_ENFORCEMENT;
        BOOST_CHECK(ComputeDeploymentProfileHash(BuildDeploymentProfile(relay_profile, *relay_profile.recovery)) == h);
        std::string error;
        // The stored hash was made for the default mode: validation refuses
        // the profile once the mode differs.
        BOOST_CHECK(!recovery::ValidateRecoveryProfile(*relay_profile.recovery, relay_profile, error));
    }

    // Adjacent same-width fields are not interchangeable (fixed positions).
    QSAVEDeploymentProfile swapped = base;
    std::swap(swapped.maximum_recovery_fee_rate, swapped.maximum_recovery_absolute_fee);
    BOOST_CHECK(ComputeDeploymentProfileHash(swapped) != base_hash);
}

BOOST_AUTO_TEST_CASE(content_changes_alter_the_content_hashes)
{
    const QSAVEProductionProfile profile = Profile();

    // Cost table: each kind of content change gives a new id.
    {
        std::set<uint256> seen{ComputeCostTableId(profile)};
        QSAVEProductionProfile p = profile;
        p.cost_table[0].fixed_cost += 1;
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        p = profile;
        p.cost_table[0].per_claim_cost += 1;
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        p = profile;
        p.cost_table[0].piecewise_surcharge[0].surcharge += 1;
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        p = profile;
        p.cost_table[0].piecewise_surcharge[0].last_claim_count -= 1;
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        p = profile;
        BOOST_REQUIRE(p.cost_table[0].aggregation_mode == AggregationMode::PER_TRANSACTION);
        p.cost_table[0].aggregation_mode = AggregationMode::PER_AUTH_GROUP;
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        p = profile;
        p.cost_table[0].verifier_id.begin()[0] ^= 1;
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        p = profile;
        p.cost_table.push_back(p.cost_table[0]);
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        p = profile;
        p.consensus_limits.max_verify_cost_per_tx += 1;
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        p = profile;
        p.consensus_limits.max_verify_cost_per_block += 1;
        BOOST_CHECK(seen.insert(ComputeCostTableId(p)).second);
        // A NAME change alone does not change the id: it is not a name hash.
        p = profile;
        p.test_vector_suite_id.begin()[0] ^= 1;
        BOOST_CHECK(ComputeCostTableId(p) == ComputeCostTableId(profile));
    }

    // Automatic-factor registry.
    {
        std::set<uint256> seen{ComputeAutomaticFactorRegistryHash(profile)};
        QSAVEProductionProfile p = profile;
        p.proof_systems[0].verifier_id.begin()[0] ^= 1;
        BOOST_CHECK(seen.insert(ComputeAutomaticFactorRegistryHash(p)).second);
        p = profile;
        p.proof_systems[0].verifier_program_hash.begin()[0] ^= 1;
        BOOST_CHECK(seen.insert(ComputeAutomaticFactorRegistryHash(p)).second);
        p = profile;
        p.proof_systems[0].proof_shape_id.begin()[0] ^= 1;
        BOOST_CHECK(seen.insert(ComputeAutomaticFactorRegistryHash(p)).second);
        p = profile;
        p.proof_systems[0].proof_public_input_layout_hash.begin()[0] ^= 1;
        BOOST_CHECK(seen.insert(ComputeAutomaticFactorRegistryHash(p)).second);
        p = profile;
        p.proof_systems[0].proof_system_id += 1;
        BOOST_CHECK(seen.insert(ComputeAutomaticFactorRegistryHash(p)).second);
        p = profile;
        BOOST_REQUIRE(p.proof_systems[0].direct_auth_modes == std::vector<AuthMode>{AuthMode::HD_WALLET_ROOT});
        p.proof_systems[0].direct_auth_modes.push_back(AuthMode::SCRIPT_POLICY_ROOT);
        BOOST_CHECK(seen.insert(ComputeAutomaticFactorRegistryHash(p)).second);
        p = profile;
        p.proof_systems[0].aggregation_modes.pop_back();
        BOOST_CHECK(seen.insert(ComputeAutomaticFactorRegistryHash(p)).second);
        p = profile;
        p.proof_systems[0].production_aggregation_required = true;
        BOOST_CHECK(seen.insert(ComputeAutomaticFactorRegistryHash(p)).second);
    }

    // Mandatory-factor policy: changes when the accepted factors of a class change.
    {
        QSAVEProductionProfile p = profile;
        p.proof_systems[0].direct_auth_modes = {AuthMode::SCRIPT_POLICY_ROOT};
        BOOST_CHECK(ComputeMandatoryFactorPolicyHash(p) != ComputeMandatoryFactorPolicyHash(profile));
        p = profile;
        p.proof_systems[0].proof_system_id += 1;
        BOOST_CHECK(ComputeMandatoryFactorPolicyHash(p) != ComputeMandatoryFactorPolicyHash(profile));
    }

    // Native registry: every one of the eleven entry fields is committed, and
    // the empty registry has its own hash.
    {
        const QSAVEProductionProfile with_native = Profile(/*with_native=*/true);
        const std::vector<QSAVENativePathEntry> reg = with_native.recovery->native_registry;
        std::set<uint256> seen{ComputeNativeRegistryHash(reg), ComputeNativeRegistryHash({})};
        BOOST_CHECK_EQUAL(seen.size(), 2U);
        const std::vector<std::function<void(QSAVENativePathEntry&)>> entry_mutations{
            [](auto& e) { e.native_path_id.begin()[0] ^= 1; },
            [](auto& e) { e.native_path_version += 1; },
            [](auto& e) { e.output_and_executed_path_rule_hash.begin()[0] ^= 1; },
            [](auto& e) { e.authorization_statement_hash.begin()[0] ^= 1; },
            [](auto& e) { e.verifier_id.begin()[0] ^= 1; },
            [](auto& e) { e.verifier_program_hash.begin()[0] ^= 1; },
            [](auto& e) { e.transaction_message_id.begin()[0] ^= 1; },
            [](auto& e) { e.canonical_encoding_id.begin()[0] ^= 1; },
            [](auto& e) { e.cost_table_id.begin()[0] ^= 1; },
            [](auto& e) { e.test_vector_suite_id.begin()[0] ^= 1; },
            [](auto& e) { e.activation_id.begin()[0] ^= 1; },
        };
        BOOST_CHECK_EQUAL(entry_mutations.size(), 11U);
        for (const auto& mutate : entry_mutations) {
            std::vector<QSAVENativePathEntry> r = reg;
            mutate(r[0]);
            BOOST_CHECK(seen.insert(ComputeNativeRegistryHash(r)).second);
        }
        std::vector<QSAVENativePathEntry> two = reg;
        two.push_back(reg[0]);
        BOOST_CHECK(seen.insert(ComputeNativeRegistryHash(two)).second);
    }
}

BOOST_AUTO_TEST_CASE(substituted_or_stale_hashes_fail_validation)
{
    const QSAVEProductionProfile profile = Profile(/*with_native=*/true);
    std::string error;
    BOOST_REQUIRE_MESSAGE(ValidateRecoveryProfile(*profile.recovery, profile, error), error);

    const auto expect = [&](const std::function<void(QSAVERecoveryProfile&)>& mutate, const char* why) {
        QSAVERecoveryProfile bad = *profile.recovery;
        mutate(bad);
        error.clear();
        BOOST_CHECK(!ValidateRecoveryProfile(bad, profile, error));
        BOOST_CHECK_EQUAL(error, std::string{"QSAVE recovery profile: "} + why);
    };
    expect([](auto& r) { r.automatic_factor_registry_hash.begin()[0] ^= 1; },
           "automatic_factor_registry_hash does not match the registry content");
    expect([](auto& r) { r.mandatory_factor_policy_hash.begin()[0] ^= 1; },
           "mandatory_factor_policy_hash does not match the policy content");
    expect([](auto& r) { r.post_quantum_native_registry_hash.begin()[0] ^= 1; },
           "post_quantum_native_registry_hash does not match the registry content");
    expect([](auto& r) { r.recovery_profile_hash.begin()[0] ^= 1; }, "recovery_profile_hash mismatch");
    expect([](auto& r) { r.conditional_profile_hash.begin()[0] ^= 1; },
           "conditional_profile_hash does not match the deployment profile");
    // Registry content changed under an unchanged stored hash.
    expect([](auto& r) { r.native_registry.clear(); },
           "post_quantum_native_registry_hash does not match the registry content");
    expect([](auto& r) { r.native_registry[0].verifier_program_hash.begin()[0] ^= 1; },
           "post_quantum_native_registry_hash does not match the registry content");

    // The base profile changed under unchanged stored hashes.
    {
        QSAVEProductionProfile moved = profile; // enforcement height
        moved.qsave_mandatory_height += 1;
        error.clear();
        BOOST_CHECK(!ValidateRecoveryProfile(*moved.recovery, moved, error));
        BOOST_CHECK_EQUAL(error, "QSAVE recovery profile: conditional_profile_hash does not match the deployment profile");
    }
    {
        QSAVEProductionProfile moved = profile; // cost table content, id re-derived
        moved.cost_table[0].fixed_cost += 1;
        moved.cost_table_id = ComputeCostTableId(moved);
        error.clear();
        BOOST_CHECK(!ValidateRecoveryProfile(*moved.recovery, moved, error));
        BOOST_CHECK_EQUAL(error, "QSAVE recovery profile: conditional_profile_hash does not match the deployment profile");
    }
    {
        QSAVEProductionProfile moved = profile; // factor registry content
        moved.proof_systems[0].verifier_program_hash.begin()[0] ^= 1;
        error.clear();
        BOOST_CHECK(!ValidateRecoveryProfile(*moved.recovery, moved, error));
        BOOST_CHECK_EQUAL(error, "QSAVE recovery profile: automatic_factor_registry_hash does not match the registry content");
    }

    // Malformed registry entries, re-pinned so only the entry rule can fire.
    const auto expect_repinned = [&](const std::function<void(QSAVERecoveryProfile&)>& mutate, const char* why) {
        QSAVERecoveryProfile bad = *profile.recovery;
        mutate(bad);
        FinalizeRecoveryProfileHashes(bad, profile);
        error.clear();
        BOOST_CHECK(!ValidateRecoveryProfile(bad, profile, error));
        BOOST_CHECK_EQUAL(error, std::string{"QSAVE recovery profile: "} + why);
    };
    expect_repinned([](auto& r) { r.native_registry[0].verifier_id.SetNull(); },
                    "PQ-native registry entry has a null field");
    expect_repinned([](auto& r) { r.native_registry[0].native_path_version = 0; },
                    "PQ-native registry entry has a null field");
    expect_repinned([](auto& r) { r.native_registry[0].activation_id.begin()[0] ^= 1; },
                    "PQ-native registry entry is pinned to another activation");
    expect_repinned([](auto& r) { r.native_registry.push_back(r.native_registry[0]); },
                    "duplicate native_path_id");
    expect_repinned([](auto& r) { r.native_registry.resize(65, r.native_registry[0]); },
                    "PQ-native registry exceeds 64 entries");
}

BOOST_AUTO_TEST_CASE(empty_registry_is_valid_and_startup_resolves_entries)
{
    // Heights must equal the chain's for the startup check: pin regtest params.
    CChainParams::RegTestOptions opts;
    opts.qsave_mandatory_height = 100;
    const std::unique_ptr<const CChainParams> pinned = CChainParams::RegTest(opts);
    std::string error;

    // EMPTY registry: valid at validation and at startup.
    std::optional<QSAVEProductionProfile> empty = Profile();
    BOOST_REQUIRE(empty->recovery->native_registry.empty());
    BOOST_CHECK_MESSAGE(ValidateRecoveryProfile(*empty->recovery, *empty, error), error);
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(*pinned, empty, error), error);

    // One entry whose rule and verifier are registered: starts.
    std::optional<QSAVEProductionProfile> with_native = Profile(/*with_native=*/true);
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(*pinned, with_native, error), error);

    // An entry naming an unregistered path rule: refused at startup.
    std::optional<QSAVEProductionProfile> bad_rule = Profile(/*with_native=*/true);
    bad_rule->recovery->native_registry[0].output_and_executed_path_rule_hash = uint256{0xE1};
    FinalizeRecoveryProfileHashes(*bad_rule->recovery, *bad_rule);
    error.clear();
    BOOST_CHECK(!StartupCheckQSAVEProfile(*pinned, bad_rule, error));
    BOOST_CHECK_EQUAL(error, "QSAVE native-path registry entry names a path rule that is not registered");

    // An entry naming an unregistered verifier: refused at startup.
    std::optional<QSAVEProductionProfile> bad_verifier = Profile(/*with_native=*/true);
    bad_verifier->recovery->native_registry[0].verifier_id = uint256{0xE2};
    FinalizeRecoveryProfileHashes(*bad_verifier->recovery, *bad_verifier);
    error.clear();
    BOOST_CHECK(!StartupCheckQSAVEProfile(*pinned, bad_verifier, error));
    BOOST_CHECK_EQUAL(error, "QSAVE native-path registry entry names a verifier that is not registered");

    // The loaded default profile: empty registry, content-hash cost table id.
    const std::optional<QSAVEProductionProfile> loaded = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(loaded.has_value() && loaded->recovery.has_value());
    BOOST_CHECK(loaded->recovery->native_registry.empty());
    BOOST_CHECK(loaded->cost_table_id == ComputeCostTableId(*loaded));

    // The profile as the node's loader pins its routes for this composition
    // (route 1 the registered route's release verifier, route 2 the verifier
    // that refuses every release) differs from the pins file's profile in the
    // route verifier ids and in nothing the factor registry, the policy or the
    // cost table commit to.
    qsave_test::ProfileOptions node_routes;
    node_routes.route_doubles = false;
    const std::optional<QSAVEProductionProfile> as_node = qsave_test::BuildRecoveryProfile(1, 100, node_routes);
    BOOST_REQUIRE(as_node.has_value() && as_node->recovery.has_value());
    BOOST_CHECK(as_node->recovery->routes[0].verifier_id ==
                registered::LaneReleaseVerifierId(registered::ActiveRegistry(ChainType::REGTEST)->hash));
    BOOST_CHECK(as_node->recovery->routes[1].verifier_id == registered::LaneReleaseGuardVerifierId());
    BOOST_CHECK(as_node->recovery->recovery_profile_hash != empty->recovery->recovery_profile_hash);
    BOOST_CHECK(as_node->recovery->automatic_factor_registry_hash == empty->recovery->automatic_factor_registry_hash);
    BOOST_CHECK(as_node->recovery->mandatory_factor_policy_hash == empty->recovery->mandatory_factor_policy_hash);
    BOOST_CHECK(as_node->cost_table_id == empty->cost_table_id);
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(*pinned, as_node, error), error);
}

BOOST_AUTO_TEST_SUITE_END()
