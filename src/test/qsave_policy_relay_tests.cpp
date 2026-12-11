// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for relay policy on an OP_RETURN carrier
// transaction. Locks (a) the IsStandardTx verdict AND reason for an overweight
// carrier transaction, including the both-gates-fail precedence ("tx-size"
// before "datacarrier"); and (b) the PolicyQSAVECarrierChecks kill-switch and
// ceiling reasons.
//
// The profile used here is the regtest test profile on the OP_RETURN carrier,
// built by test/util/qsave_recovery_doubles.h (the registered route as its
// proof system).

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <optional>
#include <string>
#include <vector>

using namespace QSAVE;

namespace {
struct RelayTestingSetup : RegTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_policy_relay_tests, RelayTestingSetup)

namespace {

constexpr int IN_WINDOW_HEIGHT{200};
constexpr int OPTIONAL_HEIGHT{1};

const CFeeRate g_dust_fee{DUST_RELAY_TX_FEE};

//! The regtest test profile on the OP_RETURN carrier.
QSAVEProductionProfile LoadedProfile()
{
    std::string error;
    const std::optional<QSAVEProductionProfile> profile = qsave_test::BuildRecoveryProfile(
        OPTIONAL_HEIGHT, /*mandatory_height=*/std::numeric_limits<int>::max(), {}, &error);
    BOOST_REQUIRE_MESSAGE(profile.has_value(), error);
    BOOST_REQUIRE(profile->loaded);
    BOOST_REQUIRE(profile->carrier_kind == CarrierKind::OUTPUT_OP_RETURN);
    return *profile;
}

//! Serialize a qsave_spend_chunk to its canonical bytes (qsave_carrier_tests
//! pattern; DataStream's value_type is std::byte, copy through raw bytes).
std::vector<unsigned char> EncodeChunk(const qsave_spend_chunk& chunk)
{
    DataStream ss;
    ss << chunk;
    const auto* p = reinterpret_cast<const unsigned char*>(ss.data());
    return std::vector<unsigned char>(p, p + ss.size());
}

//! Well-framed BINDING_DATA chunk carrying the profile spend magic and
//! `payload_bytes` of payload. Framing parses (ExtractQSAVECarriers recognizes
//! it); bundle-level validity is irrelevant to the relay layer under test.
qsave_spend_chunk MakeChunk(const std::vector<unsigned char>& magic, size_t payload_bytes,
                            uint16_t chunk_index = 0, uint16_t chunk_count = 1)
{
    qsave_spend_chunk chunk;
    chunk.magic = magic;
    chunk.version = 1;
    chunk.logical_bundle_id = uint256::ONE;
    chunk.chunk_index = chunk_index;
    chunk.chunk_count = chunk_count;
    chunk.chunk_role = ChunkRole::BINDING_DATA;
    chunk.binding_header_hash = uint256::ONE;
    chunk.transport_header_hash = uint256::ONE;
    chunk.chunk_payload.assign(payload_bytes, 0x42);
    chunk.chunk_payload_length = static_cast<uint32_t>(chunk.chunk_payload.size());
    return chunk;
}

CScript CarrierScript(const qsave_spend_chunk& chunk)
{
    CScript spk;
    spk << OP_RETURN << EncodeChunk(chunk);
    return spk;
}

//! One-input tx with a single carrier output at vout 0 carrying `payload_bytes`.
//! With payload_bytes=110'000 the whole tx weighs ~444 kWU
//! (> MAX_STANDARD_TX_WEIGHT).
CMutableTransaction CarrierTx(const QSAVEProductionProfile& profile, size_t payload_bytes)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(Txid::FromUint256(uint256::ONE), 0));
    mtx.vout.emplace_back(CAmount{0}, CarrierScript(MakeChunk(profile.spend_magic, payload_bytes)));
    return mtx;
}

} // namespace

// (a) An overweight carrier transaction keeps the "tx-size" verdict.
BOOST_AUTO_TEST_CASE(overweight_carrier_tx_size)
{
    const QSAVEProductionProfile profile = LoadedProfile();
    const CTransaction tx{CarrierTx(profile, 110'000)};
    BOOST_REQUIRE(GetTransactionWeight(tx) > MAX_STANDARD_TX_WEIGHT);

    std::string reason;
    BOOST_CHECK(!IsStandardTx(tx, std::nullopt, /*permit_bare_multisig=*/true, g_dust_fee, reason));
    BOOST_CHECK_EQUAL(reason, "tx-size");
}

// (a) Both-gates-fail precedence: the weight gate is evaluated FIRST
// ("tx-size", never "datacarrier").
BOOST_AUTO_TEST_CASE(both_gates_fail_precedence)
{
    const QSAVEProductionProfile profile = LoadedProfile();
    CMutableTransaction mtx = CarrierTx(profile, 110'000);
    const std::vector<unsigned char> pad(90'000, 0x00);
    CScript pad_spk;
    pad_spk << OP_RETURN << pad;
    mtx.vout.emplace_back(CAmount{0}, pad_spk);
    const CTransaction tx{mtx};
    BOOST_REQUIRE(GetTransactionWeight(tx) > MAX_STANDARD_TX_WEIGHT);

    std::string reason;
    BOOST_CHECK(!IsStandardTx(tx, std::nullopt, true, g_dust_fee, reason));
    BOOST_CHECK_EQUAL(reason, "tx-size");
}

// (b) PolicyQSAVECarrierChecks keeps its kill-switch/ceiling reasons and
// out-of-window/no-profile pass-through.
BOOST_AUTO_TEST_CASE(policy_wrapper_killswitch_and_ceilings_unchanged)
{
    const QSAVEProductionProfile profile = LoadedProfile();
    const CTransaction tx{CarrierTx(profile, 40)};
    std::string reason;

    // Kill switch: -qsavecarrier=0 rejects every in-window carrier.
    BOOST_CHECK(!PolicyQSAVECarrierChecks(tx, &profile, IN_WINDOW_HEIGHT, OPTIONAL_HEIGHT,
                                          /*accept_qsave_carrier=*/false, reason));
    BOOST_CHECK_EQUAL(reason, QSAVE::errors::QSAVE_POLICY_SIZE_EXCEEDED);

    // Per-chunk payload ceiling (POLICY_MAX_QSAVE_CHUNK_PAYLOAD_BYTES = 80 on
    // the regtest profile): 81 bytes rejects with the same reason.
    BOOST_REQUIRE_EQUAL(profile.policy_limits.max_chunk_payload_bytes, 80U);
    reason.clear();
    const CTransaction big{CarrierTx(profile, 81)};
    BOOST_CHECK(!PolicyQSAVECarrierChecks(big, &profile, IN_WINDOW_HEIGHT, OPTIONAL_HEIGHT, true, reason));
    BOOST_CHECK_EQUAL(reason, QSAVE::errors::QSAVE_POLICY_SIZE_EXCEEDED);

    // In-window, in-ceiling carrier passes; out-of-window and no-profile stay true.
    reason.clear();
    BOOST_CHECK(PolicyQSAVECarrierChecks(tx, &profile, IN_WINDOW_HEIGHT, OPTIONAL_HEIGHT, true, reason));
    BOOST_CHECK(PolicyQSAVECarrierChecks(big, &profile, /*next_block_height=*/0, /*qsave_optional_height=*/1, true, reason));
    BOOST_CHECK(PolicyQSAVECarrierChecks(big, nullptr, IN_WINDOW_HEIGHT, OPTIONAL_HEIGHT, true, reason));
}

BOOST_AUTO_TEST_SUITE_END()
