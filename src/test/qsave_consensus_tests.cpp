// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for the Phase-A consensus entry point
// CheckQSAVEStructureAndCost (verify.h / verify.cpp). Phase A is cheap and
// deterministic and never invokes a verifier. Per the documented contract
// (verify.cpp step 1, the pre-activation no-op), when the QSAVE optional-spend
// deployment is not active the function short-circuits: cost_out = 0,
// job_out = nullopt, return true (a transaction is simply not in QSAVE scope
// before activation, carrier or not, and the coins view is never read). These
// tests pin that pre-activation behaviour for a plain transaction and for one
// that carries a benign non-QSAVE OP_RETURN.

#include <consensus/qsave/verify.h>

#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/scripttype.h> // QSAVE (I2-W1): ClassifyPrevout
#include <consensus/validation.h> // TxValidationState
#include <chainparams.h>          // Params()
#include <coins.h>                // CCoinsViewCache, CoinsViewEmpty
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

using namespace QSAVE;

// RegTestingSetup selects the regtest chain, so LoadQSAVEProfile(Params())
// returns the regtest default profile (regtest-qsave-default-v01) used below.
// Before the optional height no field of the profile is read.
BOOST_FIXTURE_TEST_SUITE(qsave_consensus_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(pre_activation_plain_tx_not_in_scope)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vout.emplace_back(CAmount{1000}, CScript() << OP_TRUE);
    const CTransaction tx{mtx};

    // Empty coins view: the pre-activation branch returns before reading it.
    CCoinsViewCache view{&CoinsViewEmpty::Get()};

    DeploymentState dep; // optional_active == false, mandatory_active == false
    TxValidationState state;
    std::optional<PendingVerify> job;
    int64_t cost = -1;

    BOOST_CHECK(CheckQSAVEStructureAndCost(tx, view, /*height=*/0, dep, *profile, state, job, cost));
    BOOST_CHECK(state.IsValid());
    BOOST_CHECK(!job.has_value()); // no proof verification required pre-activation
    BOOST_CHECK_EQUAL(cost, 0);    // cost_out = 0 when optional is inactive
}

BOOST_AUTO_TEST_CASE(pre_activation_benign_op_return_not_in_scope)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());

    // A transaction with a benign OP_RETURN that is NOT a QSAVE carrier.
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    CScript op_return;
    op_return << OP_RETURN << std::vector<unsigned char>{'h', 'i'};
    mtx.vout.emplace_back(CAmount{0}, op_return);
    const CTransaction tx{mtx};

    CCoinsViewCache view{&CoinsViewEmpty::Get()};

    DeploymentState dep; // not active
    TxValidationState state;
    std::optional<PendingVerify> job;
    int64_t cost = -1;

    BOOST_CHECK(CheckQSAVEStructureAndCost(tx, view, /*height=*/0, dep, *profile, state, job, cost));
    BOOST_CHECK(state.IsValid());
    BOOST_CHECK(!job.has_value());
    BOOST_CHECK_EQUAL(cost, 0);
}

// The per-class behaviour of the mandatory window lives in
// qsave_universal_classifier_tests.

BOOST_AUTO_TEST_SUITE_END()
