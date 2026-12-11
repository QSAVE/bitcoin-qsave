// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for OP_RETURN spend-carrier extraction (carrier.h). A QSAVE
// spend carrier is a zero-value output whose scriptPubKey is
// OP_RETURN <QSAVE_SPEND_MAGIC> <bundle_chunk>. ExtractQSAVECarriers scans tx.vout
// and parses each magic-prefixed OP_RETURN into a qsave_spend_chunk. These tests
// confirm a tx with no carrier yields nothing, a non-magic OP_RETURN is ignored,
// and a well-framed magic carrier is extracted with the right vout index.

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>

#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <vector>

using namespace QSAVE;

BOOST_FIXTURE_TEST_SUITE(qsave_carrier_tests, BasicTestingSetup)

namespace {

//! A fixed 16-byte test magic (QSAVE_SPEND_MAGIC_BYTES).
std::vector<unsigned char> TestMagic()
{
    return std::vector<unsigned char>(QSAVE_SPEND_MAGIC_BYTES, 0x5a);
}

//! Serialize a qsave_spend_chunk to its canonical bytes.
std::vector<unsigned char> EncodeChunk(const qsave_spend_chunk& chunk)
{
    DataStream ss;
    ss << chunk;
    // QSAVE: DataStream's value_type is std::byte; copy through the raw bytes so
    // the result is a std::vector<unsigned char> (cannot range-construct uchar
    // from byte iterators on libstdc++).
    const auto* p = reinterpret_cast<const unsigned char*>(ss.data());
    return std::vector<unsigned char>(p, p + ss.size());
}

//! Build an OP_RETURN carrier scriptPubKey carrying `payload` as a single push.
CScript CarrierScript(const std::vector<unsigned char>& payload)
{
    CScript spk;
    spk << OP_RETURN << payload;
    return spk;
}

//! Build a minimal, well-framed BINDING_DATA chunk whose first field is `magic`.
qsave_spend_chunk MakeChunk(const std::vector<unsigned char>& magic)
{
    qsave_spend_chunk chunk;
    chunk.magic = magic;
    chunk.version = 1;
    chunk.logical_bundle_id = uint256::ONE;
    chunk.chunk_index = 0;
    chunk.chunk_count = 1;
    chunk.chunk_role = ChunkRole::BINDING_DATA;
    chunk.binding_header_hash = uint256::ONE;
    chunk.transport_header_hash = uint256::ONE;
    chunk.chunk_payload = {0x01, 0x02, 0x03};
    chunk.chunk_payload_length = static_cast<uint32_t>(chunk.chunk_payload.size());
    return chunk;
}

} // namespace

BOOST_AUTO_TEST_CASE(no_op_return_yields_no_carriers)
{
    CMutableTransaction mtx;
    mtx.vout.emplace_back(CAmount{1000}, CScript() << OP_TRUE);
    const CTransaction tx{mtx};

    BOOST_CHECK(ExtractQSAVECarriers(tx, TestMagic()).empty());
}

BOOST_AUTO_TEST_CASE(non_magic_op_return_ignored)
{
    // An OP_RETURN whose data does not start with the spend magic is not a carrier.
    CMutableTransaction mtx;
    mtx.vout.emplace_back(CAmount{0}, CarrierScript({'n', 'o', 't', 'm', 'a', 'g', 'i', 'c'}));
    const CTransaction tx{mtx};

    BOOST_CHECK(ExtractQSAVECarriers(tx, TestMagic()).empty());
}

BOOST_AUTO_TEST_CASE(wrong_magic_size_yields_no_carriers)
{
    // A profile-supplied magic of the wrong length fails closed (no carriers).
    CMutableTransaction mtx;
    mtx.vout.emplace_back(CAmount{0}, CarrierScript(EncodeChunk(MakeChunk(TestMagic()))));
    const CTransaction tx{mtx};

    const std::vector<unsigned char> bad_magic(QSAVE_SPEND_MAGIC_BYTES - 1, 0x5a);
    BOOST_CHECK(ExtractQSAVECarriers(tx, bad_magic).empty());
}

BOOST_AUTO_TEST_CASE(extracts_well_framed_carrier)
{
    const std::vector<unsigned char> magic = TestMagic();
    const qsave_spend_chunk chunk = MakeChunk(magic);

    CMutableTransaction mtx;
    mtx.vout.emplace_back(CAmount{500}, CScript() << OP_TRUE);          // vout 0: not a carrier
    mtx.vout.emplace_back(CAmount{0}, CarrierScript(EncodeChunk(chunk))); // vout 1: carrier
    const CTransaction tx{mtx};

    const std::vector<QSAVECarrier> carriers = ExtractQSAVECarriers(tx, magic);
    BOOST_REQUIRE_EQUAL(carriers.size(), 1U);
    BOOST_CHECK_EQUAL(carriers[0].carrier_output_index, 1U);
    BOOST_CHECK_EQUAL(carriers[0].chunk.magic.size(), QSAVE_SPEND_MAGIC_BYTES);
    BOOST_CHECK(carriers[0].chunk.logical_bundle_id == chunk.logical_bundle_id);
    BOOST_CHECK(carriers[0].chunk.chunk_payload == chunk.chunk_payload);
}

BOOST_AUTO_TEST_CASE(single_logical_bundle_holds_for_one_carrier)
{
    const std::vector<unsigned char> magic = TestMagic();
    CMutableTransaction mtx;
    mtx.vout.emplace_back(CAmount{0}, CarrierScript(EncodeChunk(MakeChunk(magic))));
    const CTransaction tx{mtx};

    const std::vector<QSAVECarrier> carriers = ExtractQSAVECarriers(tx, magic);
    BOOST_REQUIRE_EQUAL(carriers.size(), 1U);

    const char* reason = nullptr;
    BOOST_CHECK(EnforceSingleLogicalBundle(carriers, reason));
}

BOOST_AUTO_TEST_SUITE_END()
