// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for the canonical bundle data structures and their
// serialization (bundle.h). The bundle types use Bitcoin Core's SERIALIZE_METHODS
// framework, so the canonical encoding is the standard CompactSize/LE serializer.
// These tests exercise the serialize/deserialize round-trip and the consensus
// hash helpers, and confirm that a non-canonical (non-minimal CompactSize) length
// prefix is rejected by the deserializer.

#include <consensus/qsave/bundle.h>

#include <primitives/transaction.h> // COutPoint, Txid
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <ios>
#include <span>
#include <vector>

using namespace QSAVE;

BOOST_FIXTURE_TEST_SUITE(qsave_bundle_tests, BasicTestingSetup)

namespace {

uint256 Fill(unsigned char b)
{
    return uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, b)}};
}

//! Build a small, structurally-populated claim. Values are arbitrary but fixed so
//! the encoding is reproducible.
QSAVEClaim MakeClaim(uint32_t input_index)
{
    QSAVEClaim claim;
    claim.input_index = input_index;
    claim.prevout = COutPoint{Txid::FromUint256(Fill(0xa1)), input_index};
    claim.prevout_script_type = PrevoutScriptType::P2WSH;
    claim.auth_mode = AuthMode::HD_WALLET_ROOT;
    claim.commitment_id = Fill(0x11);
    claim.policy_id = Fill(0x22);
    claim.proof_descriptor_index = 0;
    claim.aggregate_claim_index = 0;
    claim.claim_metadata_hash = Fill(0x33);
    return claim;
}

QSAVEBundle MakeBundle()
{
    QSAVEBundle bundle;
    bundle.version = 1;
    bundle.proof_system_id = 7;
    bundle.activation_id = Fill(0x44);
    bundle.aggregation_mode = AggregationMode::PER_TRANSACTION;
    bundle.binding_header.claims_root = Fill(0x55);
    bundle.binding_header.proof_descriptor_root = Fill(0x66);
    bundle.binding_header.metadata_hash = Fill(0x77);
    bundle.binding_header.binding_flags = 0;
    bundle.transport_header.binding_header_hash = Fill(0x88);
    bundle.claims.push_back(MakeClaim(0));
    bundle.claims.push_back(MakeClaim(2));
    // metadata stays empty (v1 requires empty metadata).
    return bundle;
}

} // namespace

BOOST_AUTO_TEST_CASE(claim_serialize_roundtrip)
{
    const QSAVEClaim original = MakeClaim(3);

    DataStream ss;
    ss << original;

    QSAVEClaim parsed;
    ss >> parsed;

    BOOST_CHECK(parsed.input_index == original.input_index);
    BOOST_CHECK(parsed.prevout == original.prevout);
    BOOST_CHECK(parsed.prevout_script_type == original.prevout_script_type);
    BOOST_CHECK(parsed.auth_mode == original.auth_mode);
    BOOST_CHECK(parsed.commitment_id == original.commitment_id);
    BOOST_CHECK(parsed.policy_id == original.policy_id);
    BOOST_CHECK(parsed.claim_metadata_hash == original.claim_metadata_hash);
    // Fully consumed: no trailing bytes after a complete claim.
    BOOST_CHECK(ss.empty());
}

BOOST_AUTO_TEST_CASE(bundle_serialize_roundtrip)
{
    const QSAVEBundle original = MakeBundle();

    DataStream ss;
    ss << original;
    BOOST_CHECK(!ss.empty());

    QSAVEBundle parsed;
    ss >> parsed;

    BOOST_CHECK(parsed.version == original.version);
    BOOST_CHECK(parsed.proof_system_id == original.proof_system_id);
    BOOST_CHECK(parsed.activation_id == original.activation_id);
    BOOST_CHECK(parsed.aggregation_mode == original.aggregation_mode);
    BOOST_CHECK(parsed.binding_header.claims_root == original.binding_header.claims_root);
    BOOST_CHECK(parsed.transport_header.binding_header_hash ==
                original.transport_header.binding_header_hash);
    BOOST_REQUIRE_EQUAL(parsed.claims.size(), original.claims.size());
    BOOST_CHECK(parsed.claims[0].input_index == original.claims[0].input_index);
    BOOST_CHECK(parsed.claims[1].input_index == original.claims[1].input_index);
    BOOST_CHECK(ss.empty());
}

BOOST_AUTO_TEST_CASE(non_minimal_compactsize_rejected)
{
    // The claims vector length prefix is a CompactSize; encoding "1" as a 3-byte
    // 0xFD-prefixed value is non-minimal and ReadCompactSize must reject it.
    DataStream ss;
    ss << uint16_t{1}                 // version
       << uint16_t{0}                 // proof_system_id
       << Fill(0x00)                  // activation_id
       << uint8_t{0};                 // aggregation_mode
    ss << QSAVEBindingHeader{};       // binding_header
    ss << QSAVETransportHeader{};     // transport_header
    // Non-minimal CompactSize for the claims vector: 0xFD 0x01 0x00 == 1.
    ss << uint8_t{0xFD} << uint8_t{0x01} << uint8_t{0x00};

    QSAVEBundle parsed;
    BOOST_CHECK_THROW(ss >> parsed, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(binding_header_hash_is_deterministic)
{
    QSAVEBindingHeader header;
    header.claims_root = Fill(0x01);
    header.proof_descriptor_root = Fill(0x02);
    header.metadata_hash = Fill(0x03);
    header.binding_flags = 0;

    const uint256 h1 = BindingHeaderHash(header);
    const uint256 h2 = BindingHeaderHash(header);
    BOOST_CHECK(h1 == h2);

    // A different field value yields a different hash.
    QSAVEBindingHeader mutated = header;
    mutated.claims_root = Fill(0xFF);
    BOOST_CHECK(BindingHeaderHash(mutated) != h1);
}

BOOST_AUTO_TEST_CASE(script_matching_presence_byte_must_be_canonical)
{
    // QSAVE: a script-matching presence byte other than 0 or 1 is non-canonical
    // and MUST be rejected on read — otherwise a wire claim with byte 2/255 would
    // normalize to the same logical claim as 1 and would not be uniquely committed
    // by claims_root -> proof_public_inputs_hash -> the STARK binding (consensus
    // malleability). A key-path claim (present=false) serializes a trailing 0x00
    // presence byte; corrupting it to 0x02 must fail deserialization.
    const QSAVEClaim original = MakeClaim(3);
    BOOST_REQUIRE(!original.script_matching.present);

    DataStream ss;
    ss << original;
    std::vector<std::byte> bytes{ss.begin(), ss.end()};
    BOOST_REQUIRE(!bytes.empty());
    // The presence byte is the LAST byte of the canonical claim encoding (the
    // script_matching field is serialized last). It must currently be 0.
    BOOST_REQUIRE(bytes.back() == std::byte{0x00});
    bytes.back() = std::byte{0x02}; // non-canonical presence value

    DataStream corrupt{bytes};
    QSAVEClaim parsed;
    BOOST_CHECK_THROW(corrupt >> parsed, std::ios_base::failure);

    // 0xFF is likewise rejected.
    bytes.back() = std::byte{0xFF};
    DataStream corrupt2{bytes};
    BOOST_CHECK_THROW(corrupt2 >> parsed, std::ios_base::failure);
}

BOOST_AUTO_TEST_SUITE_END()
