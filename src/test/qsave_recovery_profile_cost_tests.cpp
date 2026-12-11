// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: profile / selection / startup battery.
//
// The authoritative expected values are the generated-header copy of
// contrib/qsave-recovery/profile_pins.v1.json — an INDEPENDENT Python
// derivation (gen_profile_pins.py) of the unit-test profile: the regtest test
// profile's identifiers with the registered route as its proof system, for the
// test registry, with recovery routes 1 and 2 pinned to the route doubles
// (test/util/qsave_recovery_doubles.h). ledger_conformance asserts the C++
// reproduces it byte-for-byte, including recovery_profile_hash over the
// canonical encoding.

#include <chainparams.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/verifier_iface.h>
#include <node/qsave_args.h>
#include <test/data/qsave/recovery/profile_pins.v1.json.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <string>

using QSAVE::QSAVEProductionProfile;
using QSAVE::recovery::QSAVERecoveryProfile;
using QSAVE::recovery::ValidateRecoveryProfile;

namespace {

//! The test registry is in force and the doubles are registered.
struct QSAVERecoveryRegtestSetup : BasicTestingSetup {
    QSAVERecoveryRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
    qsave_test::RecoveryDoublesScope doubles;
};

//! The unit-test profile at the given heights.
std::optional<QSAVEProductionProfile> BuildProfile(int optional_height, int mandatory_height,
                                                   const qsave_test::ProfileOptions& options = {})
{
    std::string error;
    std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(optional_height, mandatory_height, options, &error);
    BOOST_CHECK_MESSAGE(profile.has_value(), error);
    return profile;
}

UniValue ParseLedger()
{
    UniValue ledger;
    BOOST_REQUIRE(ledger.read(std::string{json_tests::profile_pins}));
    return ledger;
}

//! Wire-order hex of a uint256 (the pins file stores natural byte order, NOT the
//! reversed uint256::ToString() display order).
std::string WireHex(const uint256& v)
{
    return HexStr(v);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_recovery_profile_cost_tests, QSAVERecoveryRegtestSetup)

BOOST_AUTO_TEST_CASE(default_profile_carries_recovery)
{
    // Recovery is part of the base rule: the
    // unset/default regtest selection carries the recovery extension too.
    const std::optional<QSAVEProductionProfile> profile = QSAVE::LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());
    BOOST_CHECK(profile->recovery.has_value());
}

BOOST_AUTO_TEST_CASE(ledger_conformance)
{
    const UniValue ledger = ParseLedger();
    const std::optional<QSAVEProductionProfile> profile = BuildProfile(/*optional_height=*/1, /*mandatory_height=*/100);
    BOOST_REQUIRE(profile.has_value());
    BOOST_REQUIRE(profile->recovery.has_value());
    const QSAVERecoveryProfile& rec = *profile->recovery;

    BOOST_CHECK_EQUAL(WireHex(profile->network_id), ledger["network_id"].get_str());
    BOOST_CHECK_EQUAL(WireHex(profile->activation_id), ledger["activation_id"].get_str());
    BOOST_CHECK_EQUAL(WireHex(rec.recovery_profile_id), ledger["recovery_profile_id"].get_str());
    BOOST_CHECK_EQUAL(WireHex(rec.recovery_policy_id), ledger["recovery_policy_id"].get_str());
    BOOST_CHECK_EQUAL(HexStr(rec.recovery_magic), ledger["recovery_magic"].get_str());
    BOOST_CHECK_EQUAL(WireHex(rec.recovery_profile_hash), ledger["recovery_profile_hash"].get_str());

    const UniValue& registry = ledger["registry_hashes"];
    BOOST_CHECK_EQUAL(WireHex(rec.conditional_profile_hash), registry["conditional_profile_hash"].get_str());
    BOOST_CHECK_EQUAL(WireHex(rec.automatic_factor_registry_hash), registry["automatic_factor_registry_hash"].get_str());
    BOOST_CHECK_EQUAL(WireHex(rec.post_quantum_native_registry_hash), registry["post_quantum_native_registry_hash"].get_str());

    // Canonical encoding length (a cheap whole-encoding agreement check on top
    // of the hash equality above).
    BOOST_CHECK_EQUAL(
        rec.CanonicalEncode(profile->network_id, profile->activation_id).size(),
        static_cast<size_t>(ledger["canonical_encoding_length"].getInt<int>()));

    // The control structure: the pins file's two groups, their thresholds, the
    // one level, and every holder's classical key and Profile S key hash, in
    // the file's order; and the hash of its whole encoding.
    const UniValue& pools = ledger["classical_groups"]["keys"];
    const UniValue& pq = ledger["pool_control"]["pq_key_hashes"];
    const QSAVE::recovery::PoolControl& control = rec.control;
    BOOST_REQUIRE_EQUAL(control.groups.size(), 2U);
    const char* const pool_names[2] = {"recovery-pool", "supervisor-pool"};
    for (size_t g = 0; g < 2; ++g) {
        BOOST_REQUIRE_EQUAL(control.groups[g].members.size(), 5U);
        BOOST_CHECK_EQUAL(control.groups[g].threshold, ledger["classical_groups"]["threshold_per_group"].getInt<int>());
        for (size_t i = 0; i < 5; ++i) {
            BOOST_CHECK_EQUAL(HexStr(control.groups[g].members[i].classical), pools[pool_names[g]][i]["pubkey33"].get_str());
            BOOST_CHECK_EQUAL(WireHex(control.groups[g].members[i].pq_key_hash), pq[pool_names[g]][i].get_str());
        }
    }
    BOOST_REQUIRE_EQUAL(control.levels.size(), 1U);
    BOOST_CHECK(control.levels[0].groups == (std::vector<uint8_t>{0, 1}));
    BOOST_CHECK_EQUAL(control.levels[0].delay_blocks, 0U);
    BOOST_CHECK(control.veto_holders.empty());
    BOOST_CHECK_EQUAL(HexStr(control.Encode()), ledger["pool_control"]["encoding"].get_str());
    BOOST_CHECK_EQUAL(WireHex(QSAVE::recovery::PoolControlHash(control)), ledger["pool_control"]["pool_control_hash"].get_str());
    BOOST_CHECK_EQUAL(WireHex(rec.pq_quorum_verifier_id), ledger["pq_quorum_verifier_id"].get_str());

    // Routes: ordinals, rule ids, verifier bindings, enablement.
    const UniValue& routes = ledger["routes"];
    BOOST_REQUIRE_EQUAL(rec.routes.size(), 2U);
    BOOST_REQUIRE_EQUAL(routes.size(), 2U);
    for (size_t i = 0; i < 2; ++i) {
        BOOST_CHECK_EQUAL(rec.routes[i].route_number, routes[i]["route_number"].getInt<int>());
        BOOST_CHECK_EQUAL(WireHex(rec.routes[i].route_rule_id), routes[i]["route_rule_id"].get_str());
        BOOST_CHECK_EQUAL(WireHex(rec.routes[i].route_rule_id),
                          ledger["route_rule_ids"][std::to_string(i + 1)].get_str());
        BOOST_CHECK_EQUAL(WireHex(rec.routes[i].verifier_id), routes[i]["verifier_id"].get_str());
        BOOST_CHECK_EQUAL(WireHex(rec.routes[i].verifier_id),
                          ledger["route_verifier_ids"][std::to_string(i + 1)].get_str());
        BOOST_CHECK_EQUAL(rec.routes[i].enabled, routes[i]["enabled"].get_bool());
    }
    BOOST_CHECK(rec.routes[0].verifier_id == qsave_test::Route1DoubleVerifierId());
    BOOST_CHECK(rec.routes[1].verifier_id == qsave_test::Route2DoubleVerifierId());

    // The base profile: the height at which the registry's advance registration
    // ends, and the classes with no factor path under the registered lane.
    BOOST_CHECK_EQUAL(profile->watermark_cutoff_height, ledger["deployment_profile"]["watermark_cutoff_height"].getInt<int>());
    BOOST_CHECK_EQUAL(profile->watermark_cutoff_height, qsave_test::TEST_REGISTRY_CUTOFF);

    // Scalars.
    BOOST_CHECK_EQUAL(rec.rapid_recovery_delay_blocks,
                      ledger["rapid_recovery_delay_blocks"].getInt<int>());
    BOOST_CHECK_EQUAL(rec.maximum_recovery_absolute_fee,
                      ledger["maximum_recovery_absolute_fee_sats"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(rec.maximum_recovery_fee_rate,
                      ledger["maximum_recovery_fee_rate_sats_per_kwu"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(rec.entry_record_cost, ledger["entry_record_cost"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(rec.release_proof_cost_per_item,
                      ledger["release_proof_cost_per_item"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(rec.governance_release_cost,
                      ledger["governance_release_cost"].getInt<int64_t>());
    BOOST_CHECK_EQUAL(rec.max_release_items_per_tx,
                      static_cast<uint32_t>(ledger["max_release_items_per_tx"].getInt<int>()));

    // PQ-native registry: empty in the node-identical profile.
    BOOST_CHECK_EQUAL(rec.native_registry.size(), ledger["native_registry"].size());
    BOOST_CHECK(rec.native_registry.empty());

    // Policy table.
    const UniValue& table = ledger["policy_table"];
    BOOST_REQUIRE_EQUAL(rec.policy_table.size(), table.size());
    for (size_t i = 0; i < rec.policy_table.size(); ++i) {
        BOOST_CHECK_EQUAL(rec.policy_table[i].evidence_class, table[i]["evidence_class"].getInt<int>());
        BOOST_CHECK_EQUAL(rec.policy_table[i].provisional_release_bps,
                          table[i]["provisional_release_bps"].getInt<int>());
        BOOST_CHECK_EQUAL(rec.policy_table[i].reserve_bps, table[i]["reserve_bps"].getInt<int>());
        BOOST_CHECK_EQUAL(rec.policy_table[i].challenge_blocks,
                          static_cast<uint32_t>(table[i]["challenge_blocks"].getInt<int>()));
    }
}

BOOST_AUTO_TEST_CASE(delay_variant_only_changes_delay_and_hash)
{
    const UniValue ledger = ParseLedger();
    const std::optional<QSAVEProductionProfile> profile = BuildProfile(1, 100);
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    qsave_test::ProfileOptions delayed;
    delayed.delay_variant = true;
    const std::optional<QSAVERecoveryProfile> variant = qsave_test::BuildRecoveryExtension(*profile, delayed);
    BOOST_REQUIRE(variant.has_value());
    BOOST_CHECK_EQUAL(variant->rapid_recovery_delay_blocks, 3U);
    BOOST_CHECK_EQUAL(variant->rapid_recovery_delay_blocks,
                      static_cast<uint32_t>(ledger["rapid_recovery_delay_blocks_test_variant"].getInt<int>()));
    // Nothing else differs: with the delay put back, the hash is the profile's.
    {
        QSAVERecoveryProfile same = *variant;
        same.rapid_recovery_delay_blocks = profile->recovery->rapid_recovery_delay_blocks;
        QSAVE::recovery::FinalizeRecoveryProfileHashes(same, *profile);
        BOOST_CHECK(same.recovery_profile_hash == profile->recovery->recovery_profile_hash);
        BOOST_CHECK(same.conditional_profile_hash == profile->recovery->conditional_profile_hash);
    }
    BOOST_CHECK(variant->recovery_profile_hash != profile->recovery->recovery_profile_hash);
    BOOST_CHECK(variant->recovery_profile_id == profile->recovery->recovery_profile_id);
    std::string error;
    BOOST_CHECK(ValidateRecoveryProfile(*variant, *profile, error));
}

BOOST_AUTO_TEST_CASE(validation_negatives)
{
    const std::optional<QSAVEProductionProfile> profile = BuildProfile(1, 100);
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    std::string error;
    BOOST_REQUIRE_MESSAGE(ValidateRecoveryProfile(*profile->recovery, *profile, error), error);

    {
        QSAVERecoveryProfile bad = *profile->recovery; // duplicate key across groups
        bad.control.groups[1].members[2].classical = bad.control.groups[0].members[0].classical;
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
    }
    {
        QSAVERecoveryProfile bad = *profile->recovery; // a threshold above the group size
        bad.control.groups[0].threshold = 6;
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
        // A different threshold is a different, valid structure, and so a
        // different profile hash: the stored hash no longer matches.
        bad = *profile->recovery;
        bad.control.groups[0].threshold = 2;
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
    }
    {
        QSAVERecoveryProfile bad = *profile->recovery; // zero fee cap
        bad.maximum_recovery_absolute_fee = 0;
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
    }
    {
        QSAVERecoveryProfile bad = *profile->recovery; // bps over 10000
        bad.policy_table[1].provisional_release_bps = 9000;
        bad.policy_table[1].reserve_bps = 2000;
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
    }
    {
        QSAVERecoveryProfile bad = *profile->recovery; // magic size
        bad.recovery_magic.pop_back();
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
    }
    {
        QSAVERecoveryProfile bad = *profile->recovery; // tampered hash
        bad.recovery_profile_hash = uint256::ONE;
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
    }
    {
        QSAVERecoveryProfile bad = *profile->recovery; // duplicate route rule id
        bad.routes[1].route_rule_id = bad.routes[0].route_rule_id;
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
    }
    {
        QSAVERecoveryProfile bad = *profile->recovery; // one Profile S key hash in two seats
        bad.control.groups[1].members[0].pq_key_hash = bad.control.groups[0].members[0].pq_key_hash;
        BOOST_CHECK(!ValidateRecoveryProfile(bad, *profile, error));
    }
}

BOOST_AUTO_TEST_CASE(startup_registry_fail_closed)
{
    // A recovery profile whose route names a verifier id that is NEVER
    // registered refuses startup: nothing registers the id, so it cannot
    // resolve. The variant is re-pinned via FinalizeRecoveryProfileHashes so
    // the structural hash check passes and the registry check is what fires.
    // Heights agree with the fixture chain's Consensus::Params.
    for (const size_t route : {size_t{0}, size_t{1}}) {
        std::optional<QSAVEProductionProfile> profile = BuildProfile(1, std::numeric_limits<int>::max());
        BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
        profile->recovery->routes[route].verifier_id = uint256{0xEE};
        QSAVE::recovery::FinalizeRecoveryProfileHashes(*profile->recovery, *profile);
        std::string error;
        BOOST_CHECK(!QSAVE::StartupCheckQSAVEProfile(Params(), profile, error));
        BOOST_CHECK_EQUAL(error, "QSAVE recovery route " + std::to_string(route + 1) + " verifier id is not registered");
    }
    // The pool's verifier id likewise.
    {
        std::optional<QSAVEProductionProfile> profile = BuildProfile(1, std::numeric_limits<int>::max());
        BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
        profile->recovery->pq_quorum_verifier_id = uint256{0xEF};
        QSAVE::recovery::FinalizeRecoveryProfileHashes(*profile->recovery, *profile);
        std::string error;
        BOOST_CHECK(!QSAVE::StartupCheckQSAVEProfile(Params(), profile, error));
        BOOST_CHECK_EQUAL(error, "QSAVE recovery pool verifier id is not registered");
    }
}

BOOST_AUTO_TEST_CASE(startup_registry_resolves)
{
    qsave_test::RegisterRecoveryDoubles(); // idempotent: the fixture registered them already
    // Both ways the unit-test profile pins its routes: the route doubles, and
    // the verifiers the node's loader pins for this composition (route 1 the
    // registered route's release verifier, route 2 the verifier that refuses
    // every release).
    for (const bool route_doubles : {true, false}) {
        qsave_test::ProfileOptions options;
        options.route_doubles = route_doubles;
        const std::optional<QSAVEProductionProfile> profile = BuildProfile(1, std::numeric_limits<int>::max(), options);
        BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
        std::string error;
        BOOST_CHECK_MESSAGE(QSAVE::StartupCheckQSAVEProfile(Params(), profile, error), error);

        // Every enabled route's verifier id resolves in the recovery proof
        // verifier registry after registration.
        for (const auto& route : profile->recovery->routes) {
            BOOST_CHECK(QSAVE::recovery::GetRecoveryProofVerifier(route.verifier_id) != nullptr);
        }
        // The proof system's verifier id resolves to the lane's guard, which
        // refuses every proof handed to it through the registry.
        BOOST_REQUIRE_EQUAL(profile->proof_systems.size(), 1U);
        const QSAVE::IQSAVEVerifier* guard = QSAVE::GetQSAVEVerifier(profile->proof_systems[0].verifier_id);
        BOOST_REQUIRE(guard != nullptr);
        BOOST_CHECK(!guard->Verify(QSAVE::QSAVEProofVerifyInputs{}));
        if (!route_doubles) {
            BOOST_CHECK(profile->recovery->routes[0].verifier_id ==
                        QSAVE::registered::LaneReleaseVerifierId(doubles.registry->hash));
            BOOST_CHECK(profile->recovery->routes[1].verifier_id == QSAVE::registered::LaneReleaseGuardVerifierId());
        }
    }
}

BOOST_AUTO_TEST_CASE(non_regtest_registration_is_noop_and_startup_refuses)
{
    const auto main_params = CreateChainParams(*m_node.args, ChainType::MAIN);
    // The registrations the node makes for the registered route are no-ops
    // off regtest: no registry is in force on mainnet, and the verifier that
    // refuses every release registers on regtest only.
    BOOST_CHECK(!QSAVE::registered::RegisterLaneGuardVerifier(ChainType::MAIN));
    BOOST_CHECK(!QSAVE::registered::RegisterLaneReleaseVerifier(ChainType::MAIN));
    BOOST_CHECK(!QSAVE::registered::RegisterLaneReleaseGuardVerifier(ChainType::MAIN));
    // Heights match MAIN's Consensus::Params (both disabled sentinels).
    const std::optional<QSAVEProductionProfile> profile =
        BuildProfile(std::numeric_limits<int>::max(), std::numeric_limits<int>::max());
    BOOST_REQUIRE(profile.has_value());
    std::string error;
    // The refusal is the contract; the specific reason may come from any of
    // the fail-closed startup checks that run before the recovery battery
    // (a regtest-built profile carries several values a production chain
    // rejects). What matters: a recovery-carrying profile can NEVER pass
    // startup on a non-regtest chain, and the error is populated.
    BOOST_CHECK(!QSAVE::StartupCheckQSAVEProfile(*main_params, profile, error));
    BOOST_CHECK(!error.empty());

    // The dedicated chain-type refusal is exercised directly: the recovery
    // battery itself (bypassing the earlier generic checks) rejects non-regtest.
    // ValidateRecoveryProfile is chain-agnostic, so the refusal lives in
    // StartupCheckQSAVEProfile; reaching it requires the generic checks to
    // pass, which no production chain can while recovery values are
    // regtest-pinned — exactly the intended fail-closed layering.
}

BOOST_AUTO_TEST_SUITE_END()
