// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for the script-witness cross-check (crosscheck.h /
// ValidateScriptWitnessCrossCheck). For each in-scope claim whose
// prevout_script_type reveals a script in the live witness, the check parses that
// script and compares its computed script_hash to the claim's asserted value.
// These tests exercise the P2WSH path: a matching SHA256(witness_script) passes,
// a mismatched assertion fails, and a claim whose prevout type does not reveal a
// script is skipped (so an unrelated claim leaves the result valid).

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/crosscheck.h>

#include <consensus/validation.h> // TxValidationState
#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <span>
#include <vector>

using namespace QSAVE;

BOOST_FIXTURE_TEST_SUITE(qsave_crosscheck_tests, BasicTestingSetup)

namespace {

uint256 Sha256Of(const std::vector<unsigned char>& data)
{
    uint256 out;
    CSHA256().Write(data.data(), data.size()).Finalize(out.begin());
    return out;
}

//! Build a P2WSH claim asserting `asserted_hash`, whose witness reveals
//! `witness_script` (the last witness element).
QSAVEClaim MakeP2WSHClaim(const uint256& asserted_hash)
{
    QSAVEClaim claim;
    claim.input_index = 0;
    claim.prevout_script_type = PrevoutScriptType::P2WSH;
    claim.auth_mode = AuthMode::HD_WALLET_ROOT;
    claim.script_matching.present = true;
    claim.script_matching.script_hash = asserted_hash;
    return claim;
}

} // namespace

BOOST_AUTO_TEST_CASE(p2wsh_matching_hash_passes)
{
    const std::vector<unsigned char> witness_script = {OP_TRUE};
    const uint256 sha = Sha256Of(witness_script);

    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].scriptWitness.stack.push_back(witness_script);
    const CTransaction tx{mtx};

    std::vector<QSAVEClaim> claims{MakeP2WSHClaim(sha)};
    std::vector<CTxOut> spent(1); // P2WSH path reads the script from the witness

    TxValidationState state;
    BOOST_CHECK(ValidateScriptWitnessCrossCheck(claims, tx, spent, state));
    BOOST_CHECK(state.IsValid());
}

BOOST_AUTO_TEST_CASE(p2wsh_mismatched_hash_fails)
{
    const std::vector<unsigned char> witness_script = {OP_TRUE};

    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].scriptWitness.stack.push_back(witness_script);
    const CTransaction tx{mtx};

    // Assert a hash that does NOT match SHA256(witness_script).
    std::vector<QSAVEClaim> claims{MakeP2WSHClaim(uint256::ZERO)};
    std::vector<CTxOut> spent(1);

    TxValidationState state;
    BOOST_CHECK(!ValidateScriptWitnessCrossCheck(claims, tx, spent, state));
    BOOST_CHECK(!state.IsValid());
}

BOOST_AUTO_TEST_CASE(p2wsh_empty_witness_fails)
{
    CMutableTransaction mtx;
    mtx.vin.resize(1); // no witness stack -> no revealed script
    const CTransaction tx{mtx};

    std::vector<QSAVEClaim> claims{MakeP2WSHClaim(uint256::ONE)};
    std::vector<CTxOut> spent(1);

    TxValidationState state;
    BOOST_CHECK(!ValidateScriptWitnessCrossCheck(claims, tx, spent, state));
}

BOOST_AUTO_TEST_CASE(non_script_revealing_claim_is_skipped)
{
    // A P2WPKH claim does not reveal a script and is skipped: the check passes
    // even though no assertion is populated.
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    const CTransaction tx{mtx};

    QSAVEClaim claim;
    claim.input_index = 0;
    claim.prevout_script_type = PrevoutScriptType::P2WPKH;
    claim.auth_mode = AuthMode::HD_WALLET_ROOT;
    std::vector<QSAVEClaim> claims{claim};
    std::vector<CTxOut> spent(1);

    TxValidationState state;
    BOOST_CHECK(ValidateScriptWitnessCrossCheck(claims, tx, spent, state));
    BOOST_CHECK(state.IsValid());
}

BOOST_AUTO_TEST_CASE(spent_size_mismatch_fails)
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    const CTransaction tx{mtx};

    std::vector<QSAVEClaim> claims{MakeP2WSHClaim(uint256::ONE)};
    std::vector<CTxOut> spent; // size 0 != claims size 1

    TxValidationState state;
    BOOST_CHECK(!ValidateScriptWitnessCrossCheck(claims, tx, spent, state));
}

BOOST_AUTO_TEST_SUITE_END()
