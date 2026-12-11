// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: establishment-route battery.
// Each route has a positive and a negative, and the fallback is covered:
// a holder failing pre-committed is accepted under
// release-proved ON THE SAME OUTPUT.
//
// These are focused verifier unit tests: they exercise CheckStructure/Verify
// directly against the frozen RecoveryProofInputs,
// so verifier logic is covered independently of the full transaction pipeline
// (which the release and functional suites drive end to end).
//
// Routes 1 and 2 of the unit-test profile are the route doubles
// (test/util/qsave_recovery_doubles.h, qsave_route1_double.h): verifiers that
// accept a fixed, publicly computable artifact and prove nothing about an
// owner. What is tested on them is what a route verifier must bind (the
// release message, the destination, the policy id, the item list). The
// verifiers a node pins (the registered route's release verifier, the
// seed-proof release verifier, the verifier that refuses every release) have
// their own cases here and in the registered-route and seed-release suites.

#include <chainparams.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/release.h>
#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/recovery/template.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/verifier_iface.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/qsave_route1_double.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <limits>

using namespace QSAVE;
using namespace QSAVE::recovery;

namespace {

//! The test registry is in force and the route doubles are registered.
struct QSAVERoutesRegtestSetup : BasicTestingSetup {
    QSAVERoutesRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
    qsave_test::RecoveryDoublesScope doubles;
};

const QSAVEProductionProfile& Prof()
{
    static const std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, std::numeric_limits<int>::max());
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    return *profile;
}

const IRecoveryProofVerifier* Route(uint8_t n)
{
    return GetRecoveryProofVerifier(Prof().recovery->routes[n - 1].verifier_id);
}

std::vector<unsigned char> Dest(unsigned char tag = 0x99)
{
    return std::vector<unsigned char>{0x00, 0x14,
                                      tag, tag, tag, tag, tag, tag, tag, tag, tag, tag,
                                      tag, tag, tag, tag, tag, tag, tag, tag, tag, tag};
}

//! A one-item RecoveryProofInputs as consensus would build it. `artifact`
//! must outlive the result (the proof is a view).
RecoveryProofInputs Inputs(const uint256& message, const std::vector<unsigned char>& dest,
                           const std::vector<unsigned char>& artifact)
{
    RecoveryProofInputs in;
    in.network_id = Prof().network_id;
    in.activation_id = Prof().activation_id;
    in.recovery_profile_id = Prof().recovery->recovery_profile_id;
    in.recovery_policy_id = Prof().recovery->recovery_policy_id;
    RecoveryProofItem item;
    item.recovery_id = uint256{0xA1};
    item.source_set_hash = uint256{0xA2};
    item.destination_spk = dest;
    item.destination_amount = 50000;
    item.item_message = message;
    SourceDescriptor sd;
    sd.amount = 30000;
    sd.script_pub_key = Dest(0x31);
    item.sources.push_back(sd);
    in.items.push_back(item);
    in.tx_digest = uint256{0xD1};
    in.message = message;
    in.proof = std::span<const unsigned char>(artifact);
    return in;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_recovery_routes_tests, QSAVERoutesRegtestSetup)

BOOST_AUTO_TEST_CASE(route2_release_proved_single)
{
    const uint256 msg{0x33};
    const uint256 cx = uint256{0xC0};
    const auto artifact = qsave_test::BuildRoute2DoubleArtifact(cx, msg);
    BOOST_CHECK(Route(2)->CheckStructure(Inputs(msg, Dest(), artifact)));
    BOOST_CHECK(Route(2)->Verify(Inputs(msg, Dest(), artifact)));

    // Negative: a different release message (destination substitution) fails.
    BOOST_CHECK(!Route(2)->Verify(Inputs(uint256{0x44}, Dest(0x88), artifact)));
    // Negative: tampered proof byte.
    auto bad = artifact;
    bad.back() ^= 0x01;
    BOOST_CHECK(!Route(2)->Verify(Inputs(msg, Dest(), bad)));
    // Negative: wrong size.
    const std::vector<unsigned char> one{0x00};
    BOOST_CHECK(!Route(2)->CheckStructure(Inputs(msg, Dest(), one)));
    BOOST_CHECK(!Route(2)->Verify(Inputs(msg, Dest(), one)));
    // Negative: an interface version the verifier was not built for.
    RecoveryProofInputs future = Inputs(msg, Dest(), artifact);
    future.interface_version = RECOVERY_PROOF_INTERFACE_VERSION + 1;
    BOOST_CHECK(!Route(2)->Verify(future));
}

BOOST_AUTO_TEST_CASE(route1_precommitted_positive_and_negatives)
{
    const uint256 msg{0x55};
    const uint256 policy = Prof().recovery->recovery_policy_id;
    const uint256 commitment = uint256{0xB1};
    const uint256 asset = uint256{0xB2};
    const uint256 record_hash = uint256{0xB3};
    const auto artifact = qsave_test::BuildRoute1DoubleArtifact(commitment, asset, record_hash, msg, Dest(), policy);
    BOOST_CHECK(Route(1)->CheckStructure(Inputs(msg, Dest(), artifact)));
    BOOST_CHECK(Route(1)->Verify(Inputs(msg, Dest(), artifact)));

    // Stale nonce: the nonce is derived from the release message, so a release
    // with a different message (different destination) makes the carried
    // authorization message stale and verification fails.
    BOOST_CHECK(!Route(1)->Verify(Inputs(uint256{0x66}, Dest(0x77), artifact)));
    // Wrong policy id bound into the authorization.
    const auto wrong_policy = qsave_test::BuildRoute1DoubleArtifact(commitment, asset, record_hash, msg, Dest(), uint256{0xDD});
    BOOST_CHECK(!Route(1)->Verify(Inputs(msg, Dest(), wrong_policy)));
    // Tampered record hash inside the artifact.
    auto tampered = artifact;
    tampered[64] ^= 0x01;
    BOOST_CHECK(!Route(1)->Verify(Inputs(msg, Dest(), tampered)));
    // Route 1 is single-item.
    RecoveryProofInputs two = Inputs(msg, Dest(), artifact);
    two.items.push_back(two.items[0]);
    BOOST_CHECK(!Route(1)->CheckStructure(two));
    BOOST_CHECK(!Route(1)->Verify(two));
}

BOOST_AUTO_TEST_CASE(exactly_two_routes_registered)
{
    // The entry-attested route is removed. The
    // profile pins exactly two routes, and each route's verifier id resolves
    // to its own verifier. The route rule id resolves nothing.
    BOOST_REQUIRE_EQUAL(Prof().recovery->routes.size(), 2U);
    BOOST_CHECK(Route(1) != nullptr);
    BOOST_CHECK(Route(2) != nullptr);
    BOOST_CHECK(Route(1) != Route(2));
    for (const auto& route : Prof().recovery->routes) {
        BOOST_CHECK(GetRecoveryProofVerifier(route.route_rule_id) == nullptr);
    }
    BOOST_CHECK(GetRecoveryProofVerifier(uint256{0x5A}) == nullptr);
    BOOST_CHECK(Prof().recovery->routes[0].verifier_id == qsave_test::Route1DoubleVerifierId());
    BOOST_CHECK(Prof().recovery->routes[1].verifier_id == qsave_test::Route2DoubleVerifierId());
}

BOOST_AUTO_TEST_CASE(node_pinned_route_verifiers_refuse_the_double_artifacts)
{
    // The same profile as the node's loader pins its routes for this
    // composition: route 1 is the registered route's release verifier, route 2
    // the verifier that refuses every release. Neither accepts an artifact a
    // route double accepts: the doubles are reachable only through a profile a
    // test builds with their ids.
    qsave_test::ProfileOptions options;
    options.route_doubles = false;
    const std::optional<QSAVEProductionProfile> node_profile =
        qsave_test::BuildRecoveryProfile(1, std::numeric_limits<int>::max(), options);
    BOOST_REQUIRE(node_profile.has_value() && node_profile->recovery.has_value());
    const auto& routes = node_profile->recovery->routes;
    BOOST_REQUIRE_EQUAL(routes.size(), 2U);
    BOOST_CHECK(routes[0].verifier_id == registered::LaneReleaseVerifierId(doubles.registry->hash));
    BOOST_CHECK(routes[1].verifier_id == registered::LaneReleaseGuardVerifierId());
    BOOST_CHECK(routes[0].verifier_id != qsave_test::Route1DoubleVerifierId());
    BOOST_CHECK(routes[1].verifier_id != qsave_test::Route2DoubleVerifierId());
    // The rule ids are the unit-test profile's: only the verifiers differ.
    BOOST_CHECK(routes[0].route_rule_id == Prof().recovery->routes[0].route_rule_id);
    BOOST_CHECK(routes[1].route_rule_id == Prof().recovery->routes[1].route_rule_id);

    const IRecoveryProofVerifier* real1 = GetRecoveryProofVerifier(routes[0].verifier_id);
    const IRecoveryProofVerifier* real2 = GetRecoveryProofVerifier(routes[1].verifier_id);
    BOOST_REQUIRE(real1 != nullptr && real2 != nullptr);
    BOOST_CHECK(real1 != Route(1) && real2 != Route(2));

    const uint256 msg{0x55};
    const auto route1_artifact = qsave_test::BuildRoute1DoubleArtifact(
        uint256{0xB1}, uint256{0xB2}, uint256{0xB3}, msg, Dest(), Prof().recovery->recovery_policy_id);
    const auto route2_artifact = qsave_test::BuildRoute2DoubleArtifact(uint256{0xC0}, msg);
    BOOST_REQUIRE(Route(1)->Verify(Inputs(msg, Dest(), route1_artifact)));
    BOOST_REQUIRE(Route(2)->Verify(Inputs(msg, Dest(), route2_artifact)));
    for (const auto* artifact : {&route1_artifact, &route2_artifact}) {
        RecoveryProofInputs in1 = Inputs(msg, Dest(), *artifact);
        in1.verifier_id = routes[0].verifier_id;
        in1.route_number = 1;
        BOOST_CHECK(!real1->Verify(in1));
        RecoveryProofInputs in2 = Inputs(msg, Dest(), *artifact);
        in2.verifier_id = routes[1].verifier_id;
        in2.route_number = 2;
        BOOST_CHECK(!real2->CheckStructure(in2));
        BOOST_CHECK(!real2->Verify(in2));
    }
}

BOOST_AUTO_TEST_CASE(aggregate_binds_the_complete_item_list)
{
    // Two-item aggregate message; substitution/omission/reorder each change
    // the binding, so a proof built for the original list fails.
    std::vector<RecoveryReleaseItem> items(2);
    items[0].item_message = uint256{0x01};
    items[1].item_message = uint256{0x02};
    const uint256 aggregate = ComputeAggregateReleaseMessage(items);

    std::vector<RecoveryReleaseItem> substituted = items;
    substituted[1].item_message = uint256{0x03};
    BOOST_CHECK(ComputeAggregateReleaseMessage(substituted) != aggregate);

    std::vector<RecoveryReleaseItem> omitted{items[0]};
    BOOST_CHECK(ComputeAggregateReleaseMessage(omitted) != aggregate);

    std::vector<RecoveryReleaseItem> reordered{items[1], items[0]};
    BOOST_CHECK(ComputeAggregateReleaseMessage(reordered) != aggregate);

    // A route-2 proof over the aggregate verifies; over a mutated aggregate,
    // it does not (shared-proof-failure releases nothing).
    const auto artifact = qsave_test::BuildRoute2DoubleArtifact(uint256{0xC0}, aggregate);
    BOOST_CHECK(Route(2)->Verify(Inputs(aggregate, Dest(), artifact)));
    BOOST_CHECK(!Route(2)->Verify(Inputs(ComputeAggregateReleaseMessage(substituted), Dest(), artifact)));
}

BOOST_AUTO_TEST_CASE(fallback_precommitted_to_release_proved_same_output)
{
    // One recovery output. A route-1 attempt fails (a route-1
    // artifact whose stand-in proof of knowledge does not verify), and the
    // SAME output is then released under route 2. Both verifiers see the identical inputs; only
    // the artifact differs.
    const uint256 msg{0x7A};
    const std::vector<unsigned char> bogus_route1(128, 0x00);
    BOOST_CHECK(Route(1)->CheckStructure(Inputs(msg, Dest(), bogus_route1)));
    BOOST_CHECK(!Route(1)->Verify(Inputs(msg, Dest(), bogus_route1)));

    const auto release_proved = qsave_test::BuildRoute2DoubleArtifact(uint256{0xC0}, msg);
    BOOST_CHECK(Route(2)->Verify(Inputs(msg, Dest(), release_proved)));
}

namespace {
//! Test double for a spend-side proof verifier of the shape the seed-proof
//! verifier has (one claim, one spent output, one commitment).
class RecordingSpendVerifier final : public IQSAVEVerifier
{
public:
    bool Verify(const QSAVEProofVerifyInputs& in) const override
    {
        ++calls;
        proof = in.proof_bytes ? *in.proof_bytes : std::vector<unsigned char>{};
        ppih = in.proof_public_inputs_hash;
        spks = in.spent_scriptpubkeys;
        amounts = in.spent_amounts;
        commitments = in.expected_commitments;
        modes = in.auth_modes;
        network_id = in.network_id;
        return answer;
    }
    uint64_t ExpectedProofLength(const uint256&, const uint256&, AggregationMode, uint32_t) const override { return 0; }
    std::vector<AuthMode> SupportedAuthModes() const override { return {AuthMode::HD_WALLET_ROOT}; }
    mutable int calls{0};
    mutable std::vector<unsigned char> proof;
    mutable uint256 ppih;
    mutable std::vector<std::vector<unsigned char>> spks;
    mutable std::vector<int64_t> amounts;
    mutable std::vector<uint256> commitments;
    mutable std::vector<int> modes;
    mutable uint256 network_id;
    bool answer{true};
};
} // namespace

BOOST_AUTO_TEST_CASE(spend_verifier_adapter_maps_one_source)
{
    // The adapter that presents a spend-side verifier behind the recovery
    // proof interface, against a test double (the real seed-proof verifier is
    // not linked here).
    RecordingSpendVerifier inner;
    const SingleSourceSpendVerifierAdapter adapter{inner, /*proof_system_id=*/7, /*max_proof_bytes=*/1000};
    const std::vector<unsigned char> proof(300, 0xAB);
    const uint256 msg{0x91};

    // No expected commitment (what consensus passes today): fail closed, and
    // the wrapped verifier is not called.
    RecoveryProofInputs in = Inputs(msg, Dest(), proof);
    BOOST_CHECK(!adapter.CheckStructure(in));
    BOOST_CHECK(!adapter.Verify(in));
    BOOST_CHECK_EQUAL(inner.calls, 0);

    in.items[0].expected_commitment = uint256{0xC7};
    BOOST_CHECK(adapter.CheckStructure(in));
    BOOST_CHECK(adapter.Verify(in));
    BOOST_CHECK_EQUAL(inner.calls, 1);
    BOOST_CHECK(inner.proof == proof);
    BOOST_CHECK(inner.ppih == msg);
    BOOST_REQUIRE_EQUAL(inner.spks.size(), 1U);
    BOOST_CHECK(inner.spks[0] == Dest(0x31));      // the SOURCE script, not the destination
    BOOST_REQUIRE_EQUAL(inner.amounts.size(), 1U);
    BOOST_CHECK_EQUAL(inner.amounts[0], 30000);
    BOOST_REQUIRE_EQUAL(inner.commitments.size(), 1U);
    BOOST_CHECK(inner.commitments[0] == uint256{0xC7});
    BOOST_REQUIRE_EQUAL(inner.modes.size(), 1U);
    BOOST_CHECK_EQUAL(inner.modes[0], static_cast<int>(AuthMode::HD_WALLET_ROOT));
    BOOST_CHECK(inner.network_id == Prof().network_id);

    // The wrapped verifier's answer is the answer.
    inner.answer = false;
    BOOST_CHECK(!adapter.Verify(in));
    inner.answer = true;

    // Rejections that never reach the wrapped verifier.
    const int before = inner.calls;
    RecoveryProofInputs two_sources = in;
    two_sources.items[0].sources.push_back(two_sources.items[0].sources[0]);
    BOOST_CHECK(!adapter.Verify(two_sources));
    RecoveryProofInputs two_items = in;
    two_items.items.push_back(two_items.items[0]);
    BOOST_CHECK(!adapter.Verify(two_items));
    const std::vector<unsigned char> big(1001, 0x01);
    RecoveryProofInputs oversize = in;
    oversize.proof = std::span<const unsigned char>(big);
    BOOST_CHECK(!adapter.Verify(oversize));
    RecoveryProofInputs empty = in;
    empty.proof = {};
    BOOST_CHECK(!adapter.Verify(empty));
    RecoveryProofInputs no_digest = in;
    no_digest.tx_digest.SetNull();
    BOOST_CHECK(!adapter.Verify(no_digest));
    BOOST_CHECK_EQUAL(inner.calls, before);
}

BOOST_AUTO_TEST_SUITE_END()
