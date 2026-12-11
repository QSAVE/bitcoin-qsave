// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for verifier-cost accounting (cost.h). computed_cost is the
// sum over proof descriptors of fixed_cost + per_claim_cost * claim_count +
// piecewise_surcharge[range], resolved against the chain profile's cost table. A
// (verifier_id, proof_shape_id, aggregation_mode) not in the table, or a
// claim_count outside the piecewise-surcharge ranges, must be rejected (no
// extrapolation). These tests drive the regtest default profile loaded via
// LoadQSAVEProfile (regtest-qsave-default-v01): with no registry in force its
// proof systems are the four seed-proof lanes (ids 9 to 12), each with one
// cost-table row of no fixed cost and a measured per-claim cost.

#include <consensus/qsave/cost.h>

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/profile.h>

#include <chainparams.h> // Params()
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <optional>

using namespace QSAVE;

// RegTestingSetup selects the regtest chain, so LoadQSAVEProfile(Params())
// returns the regtest default profile here.
BOOST_FIXTURE_TEST_SUITE(qsave_cost_tests, RegTestingSetup)

namespace {

//! The proof system the profile's first cost-table row belongs to.
uint16_t ProofSystemOfFirstRow(const QSAVEProductionProfile& profile)
{
    BOOST_REQUIRE(!profile.cost_table.empty());
    const QSAVECostTableEntry& row = profile.cost_table.front();
    for (const ProofSystemProfile& ps : profile.proof_systems) {
        if (ps.verifier_id == row.verifier_id && ps.proof_shape_id == row.proof_shape_id) return ps.proof_system_id;
    }
    BOOST_FAIL("the first cost-table row belongs to no proof system of the profile");
    return 0;
}

//! Build a proof descriptor whose (verifier_id, proof_shape_id, aggregation_mode)
//! key matches the profile's first cost-table row.
QSAVEProofDescriptor DescriptorForProfile(const QSAVEProductionProfile& profile,
                                          uint32_t claim_count)
{
    QSAVEProofDescriptor d;
    // Mirror the key of the first row.
    BOOST_REQUIRE(!profile.cost_table.empty());
    const QSAVECostTableEntry& row = profile.cost_table.front();
    d.verifier_id = row.verifier_id;
    d.proof_shape_id = row.proof_shape_id;
    d.aggregation_mode = row.aggregation_mode;
    d.claim_count = claim_count;
    d.proof_payload_index = 0;
    return d;
}

} // namespace

BOOST_AUTO_TEST_CASE(cost_per_descriptor_matches_table)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    const QSAVECostTableEntry& row = profile->cost_table.front();
    const QSAVEProofDescriptor d = DescriptorForProfile(*profile, /*claim_count=*/3);

    int64_t cost = -1;
    BOOST_REQUIRE(ComputedCostPerDescriptor(d, ProofSystemOfFirstRow(*profile),
                                            *profile, cost));
    // fixed_cost + per_claim_cost * claim_count + surcharge (0 in every row of
    // the profile). The row charges per claim, so the sum is not trivially 0.
    BOOST_REQUIRE_EQUAL(row.piecewise_surcharge.size(), 1U);
    BOOST_CHECK_EQUAL(row.piecewise_surcharge[0].surcharge, 0);
    BOOST_CHECK(row.per_claim_cost > 0);
    BOOST_CHECK_EQUAL(cost, row.fixed_cost + row.per_claim_cost * 3);
}

BOOST_AUTO_TEST_CASE(bundle_cost_sums_descriptors)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    QSAVEBundle bundle;
    bundle.proof_system_id = ProofSystemOfFirstRow(*profile);
    bundle.proof_descriptors.push_back(DescriptorForProfile(*profile, /*claim_count=*/1));
    bundle.proof_descriptors.push_back(DescriptorForProfile(*profile, /*claim_count=*/2));

    int64_t total = -1;
    BOOST_REQUIRE(ComputedCost(bundle, *profile, total));

    const QSAVECostTableEntry& row = profile->cost_table.front();
    const int64_t expected =
        (row.fixed_cost + row.per_claim_cost * 1) + (row.fixed_cost + row.per_claim_cost * 2);
    BOOST_CHECK_EQUAL(total, expected);
}

BOOST_AUTO_TEST_CASE(claim_count_zero_outside_table_rejected)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    // claim_count == 0 is below the surcharge ranges (which start at 1): no
    // covering range -> rejected (no extrapolation).
    const QSAVEProofDescriptor d = DescriptorForProfile(*profile, /*claim_count=*/0);
    int64_t cost = 0;
    BOOST_CHECK(!ComputedCostPerDescriptor(
        d, ProofSystemOfFirstRow(*profile), *profile, cost));
}

BOOST_AUTO_TEST_CASE(claim_count_above_table_rejected)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    // claim_count above the top range's last bound is outside the table.
    const uint32_t over = profile->consensus_limits.max_inputs_per_tx + 1;
    const QSAVEProofDescriptor d = DescriptorForProfile(*profile, over);
    int64_t cost = 0;
    BOOST_CHECK(!ComputedCostPerDescriptor(
        d, ProofSystemOfFirstRow(*profile), *profile, cost));
}

BOOST_AUTO_TEST_CASE(unknown_proof_system_rejected)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    const QSAVEProofDescriptor d = DescriptorForProfile(*profile, /*claim_count=*/1);
    int64_t cost = 0;
    // A proof_system_id not in the profile is not in the cost table.
    BOOST_CHECK(!ComputedCostPerDescriptor(d, /*proof_system_id=*/0xFFFF, *profile, cost));
}

BOOST_AUTO_TEST_SUITE_END()
