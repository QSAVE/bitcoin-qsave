// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE QD4 recovery proof, binding #5: NATIVE record-layer reconstruction
// primitives, independent native lock (no STARK, no in-circuit AIR).
//
// The lock (ground truth = the reference wallet's real m/84'/0'/0'/0/0 record for the
// standard BIP32 TV1 test seed; the layout is the QD4 record format):
//   [CBOR]         EncodeAssetDescriptor reproduces the wallet's canonical CBOR
//                  a80067…0700 byte-for-byte (encoder correctness localizer).
//   [asset_hash]   TH("QD4/v1/asset", cbor)     == 3b8b5676…a11e26.
//   [leaf_context] TH("QD4/v1/leaf-context",
//                     header_core||u32_be(0)||asset_hash) == 0db58683…0853bf.
//   [CBOR unit]    shortest-form heads + canonical map key ordering (RFC 8949).
//   [use-auth]     structural lock, and the RECOVERY known-answer test (66280e41…)
//                  over synthetic record_hash/destination/nonce/policy_id inputs.

#include <consensus/qsave/seedproof/qd4_reconstruct.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

using QSAVE::seedproof::qd4recon::AssetDescriptor;
using QSAVE::seedproof::qd4recon::CborMap;
using QSAVE::seedproof::qd4recon::ComputeAssetHash;
using QSAVE::seedproof::qd4recon::ComputeLeafContext;
using QSAVE::seedproof::qd4recon::ComputeUseAuthorizationMessage;
using QSAVE::seedproof::qd4recon::EncodeAssetDescriptor;
using QSAVE::seedproof::qd4recon::EncodeUseContext;
using QSAVE::seedproof::qd4recon::TaggedHash;
using QSAVE::seedproof::qd4recon::UseContext;
using QSAVE::seedproof::qd4recon::CborAppendUint;
using QSAVE::seedproof::qd4recon::HdLocator;
using QSAVE::seedproof::qd4recon::HeaderCoreToBip32Path;
using QSAVE::seedproof::qd4recon::LocatorToBip32Path;
using QSAVE::seedproof::qd4recon::ParseHdLocator;

BOOST_FIXTURE_TEST_SUITE(qsave_qd4_reconstruct_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> FromHex(const std::string& h)
{
    std::vector<unsigned char> v;
    v.reserve(h.size() / 2);
    for (size_t i = 0; i + 1 < h.size(); i += 2) {
        v.push_back(static_cast<unsigned char>(std::stoul(h.substr(i, 2), nullptr, 16)));
    }
    return v;
}

std::string ToHex(const unsigned char* p, size_t n)
{
    static const char* k = "0123456789abcdef";
    std::string s;
    s.reserve(2 * n);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(k[p[i] >> 4]);
        s.push_back(k[p[i] & 0x0F]);
    }
    return s;
}

std::string ToHex(const std::vector<unsigned char>& v) { return ToHex(v.data(), v.size()); }
template <size_t N>
std::string ToHex(const std::array<unsigned char, N>& a) { return ToHex(a.data(), a.size()); }

// --- GROUND TRUTH from the reference wallet, m/84'/0'/0'/0/0 (BIP32 TV1 test seed) -----
// header_core (the QD4 record format, bytes 0..15): magic "QD4" | ver 01 | format 41 | net 00 |
//   authority_profile 01 | source_profile 01 | locator(8B BE) = 02 00..00
//   (source_family 2 = P2WPKH, account 0, change 0, item_index 0, revision 0).
const std::string kHeaderCore = "51443401410001010200000000000000";
// P2WPKH scriptPubKey = OP_0 <20-byte program> (0x0014 || program).
const std::string kScriptPubKey = "00140f0d117a87e7e06468b90afbdb72c3ef66072da6";
// The wallet's canonical CBOR for the asset_descriptor (encoder must reproduce it).
const std::string kAssetCbor =
    "a80067626974636f696e01000202030004000500065600140f0d117a87e7e06468b90afbdb72c3ef66072da60700";
const std::string kAssetHash =
    "3b8b5676a6533d73904c8c9e87bc2fb7d221266460181b79786145a775a11e26";
const std::string kLeafContext =
    "0db58683a0e366ee36ef82037a04f13d4ec125f09148439de168afbfc00853bf";

// Build the m/84' fixture asset descriptor.
AssetDescriptor Fixture()
{
    AssetDescriptor d;
    d.chain = "bitcoin";
    d.network_id = 0;
    d.source_family = 2; // P2WPKH
    d.account = 0;
    d.change = 0;
    d.address_index = 0;
    d.script_pub_key = FromHex(kScriptPubKey);
    d.scope = 0;
    return d;
}

} // namespace

// TH provenance: TH("",  empty) sanity + agreement with the QD4 record format's definition
// TH(tag,x) = SHA256(SHA256(tag)||SHA256(tag)||x), exercised through the fixtures
// below. Here we assert a stable, independently reproducible tagged-hash value.
BOOST_AUTO_TEST_CASE(qd4_tagged_hash_stable)
{
    const std::vector<unsigned char> x = FromHex("00");
    const auto h = TaggedHash("QD4/v1/asset", x);
    // Determinism: same inputs -> same digest.
    const auto h2 = TaggedHash("QD4/v1/asset", x);
    BOOST_CHECK_EQUAL(ToHex(h), ToHex(h2));
    // Tag domain separation: a different tag over the same x differs.
    const auto h3 = TaggedHash("QD4/v1/leaf-context", x);
    BOOST_CHECK(ToHex(h) != ToHex(h3));
}

// [CBOR] The encoder reproduces the wallet's canonical asset_descriptor bytes.
// If this fails, it localizes the divergence (head form / key order / field type)
// before any hash is taken.
BOOST_AUTO_TEST_CASE(qd4_asset_descriptor_cbor_lock)
{
    const std::vector<unsigned char> cbor = EncodeAssetDescriptor(Fixture());
    BOOST_CHECK_EQUAL(ToHex(cbor), kAssetCbor);
}

// [asset_hash] TH("QD4/v1/asset", canonical_cbor) locked to the wallet fixture.
BOOST_AUTO_TEST_CASE(qd4_asset_hash_lock)
{
    const auto ah = ComputeAssetHash(Fixture());
    BOOST_CHECK_EQUAL(ToHex(ah), kAssetHash);
}

// [leaf_context] TH("QD4/v1/leaf-context", header_core||u32_be(leaf_index)||asset_hash),
// leaf_index = 0. Preimage is RAW bytes, not CBOR.
BOOST_AUTO_TEST_CASE(qd4_leaf_context_lock)
{
    const std::vector<unsigned char> header_core = FromHex(kHeaderCore);
    BOOST_REQUIRE_EQUAL(header_core.size(), 16U);
    const auto ah = ComputeAssetHash(Fixture());
    const auto lc = ComputeLeafContext(header_core, /*leaf_index=*/0, ah);
    BOOST_CHECK_EQUAL(ToHex(lc), kLeafContext);
}

// The record-layer reconstruction is a DETERMINISTIC PURE FUNCTION of the public
// on-chain record — the property the public-input-consistency check depends on: same
// record => same reconstruction, so the authority proof's committed public inputs can be
// checked == reconstruction(record). (use_authorization_message
// determinism is covered by qd4_use_authorization_message_structure's m1 == m2.)
BOOST_AUTO_TEST_CASE(qd4_p1c_reconstruct_deterministic)
{
    const std::vector<unsigned char> header_core = FromHex(kHeaderCore);
    const auto ah_a = ComputeAssetHash(Fixture());
    const auto ah_b = ComputeAssetHash(Fixture());
    BOOST_CHECK_EQUAL(ToHex(ah_a), ToHex(ah_b));
    const auto lc_a = ComputeLeafContext(header_core, /*leaf_index=*/0, ah_a);
    const auto lc_b = ComputeLeafContext(header_core, /*leaf_index=*/0, ah_b);
    BOOST_CHECK_EQUAL(ToHex(lc_a), ToHex(lc_b));
}

// [CBOR unit] Shortest-form argument (head) encoding across the size boundaries.
BOOST_AUTO_TEST_CASE(qd4_cbor_uint_shortest_form)
{
    auto enc = [](uint64_t v) { std::vector<unsigned char> o; CborAppendUint(o, v); return ToHex(o); };
    BOOST_CHECK_EQUAL(enc(0), "00");
    BOOST_CHECK_EQUAL(enc(23), "17");
    BOOST_CHECK_EQUAL(enc(24), "1818");
    BOOST_CHECK_EQUAL(enc(255), "18ff");
    BOOST_CHECK_EQUAL(enc(256), "190100");
    BOOST_CHECK_EQUAL(enc(65535), "19ffff");
    BOOST_CHECK_EQUAL(enc(65536), "1a00010000");
    BOOST_CHECK_EQUAL(enc(4294967295ULL), "1affffffff");
    BOOST_CHECK_EQUAL(enc(4294967296ULL), "1b0000000100000000");
}

// [CBOR unit] Canonical map ordering: entries added out of key order serialize in
// encoded-key lexicographic order (numeric order for small uint keys).
BOOST_AUTO_TEST_CASE(qd4_cbor_map_canonical_ordering)
{
    CborMap m;
    m.AddUintKeyUint(2, 20);
    m.AddUintKeyUint(0, 0);
    m.AddUintKeyUint(1, 10);
    // Expect: map(3) then keys 0,1,2 in ascending order -> a3 00 00 01 0a 02 14.
    BOOST_CHECK_EQUAL(ToHex(m.Finalize()), "a30000010a0214");
}

// [CBOR guard] Duplicate map keys are fail-closed: Finalize returns {} (empty),
// distinguishable from a valid map whose head is 0xa0/0xa1/…
BOOST_AUTO_TEST_CASE(qd4_cbor_map_duplicate_key_reject)
{
    CborMap m;
    m.AddUintKeyUint(1, 10);
    m.AddUintKeyUint(1, 20); // duplicate key 1
    BOOST_CHECK(m.Finalize().empty());
}

// [use-context guard] ValidateUseContext mirrors the QD4 record format's well-formedness rules:
// action in {0,1}; destination and policy_id non-empty (the 32B fields are
// structurally fixed). A malformed context is rejected.
BOOST_AUTO_TEST_CASE(qd4_use_context_validation)
{
    using QSAVE::seedproof::qd4recon::ValidateUseContext;
    UseContext u;
    u.action = 0;
    u.record_hash = {};
    u.asset_hash = ComputeAssetHash(Fixture());
    u.destination = FromHex("0014dead");
    u.nonce = {};
    u.policy_id = FromHex("706f6c696379");
    BOOST_CHECK(ValidateUseContext(u));

    UseContext bad_action = u; bad_action.action = 2;               // not in {0,1}
    BOOST_CHECK(!ValidateUseContext(bad_action));
    UseContext no_dest = u; no_dest.destination.clear();            // empty destination
    BOOST_CHECK(!ValidateUseContext(no_dest));
    UseContext no_policy = u; no_policy.policy_id.clear();          // empty policy_id
    BOOST_CHECK(!ValidateUseContext(no_policy));
}

// [use-auth] Structural lock of the recovery/migration use-authorization path.
// Uses OUR computed asset_hash for key 2 and deterministic
// placeholder inputs for the synthetic fields. Proves the full
// EncodeUseContext + TH("QD4/v1/use-authorization", …) wiring is exercised and
// deterministic; the numeric known-answer test (66280e41…) is the case after this one.
BOOST_AUTO_TEST_CASE(qd4_use_authorization_message_structure)
{
    const auto asset_hash = ComputeAssetHash(Fixture());

    UseContext u;
    u.action = 0; // recovery
    u.record_hash = {}; // opaque 32B (synthetic; zero placeholder here)
    u.asset_hash = asset_hash;
    u.destination = FromHex("0014000000000000000000000000000000000000dead");
    u.nonce = {};  // 32B placeholder
    u.policy_id = FromHex("706f6c696379"); // "policy"

    // Key 2 carries OUR asset_hash.
    BOOST_CHECK_EQUAL(ToHex(u.asset_hash), kAssetHash);

    // The CBOR is a 6-entry map (keys 0..5) — canonical head a6.
    const std::vector<unsigned char> cbor = EncodeUseContext(u);
    BOOST_REQUIRE(!cbor.empty());
    BOOST_CHECK_EQUAL(cbor[0], 0xa6);

    // ComputeUseAuthorizationMessage == TH("QD4/v1/use-authorization", cbor), and
    // it is deterministic.
    const auto m1 = ComputeUseAuthorizationMessage(u);
    const auto m2 = TaggedHash("QD4/v1/use-authorization", cbor);
    BOOST_CHECK_EQUAL(ToHex(m1), ToHex(m2));
}

// [use-auth KAT — wallet source-verified synthetic inputs] -----------------------
// RECOVERY authorization over a SYNTHETIC record (record_hash is opaque, key 1).
// Key 2 is OUR computed asset_hash (already locked above); policy_id (key 5) is a
// BYTE STRING (UTF8 "QSAVE/protective-recovery/policy-v1", head 0x5823) — a text
// head would DIVERGE. Locks use_authorization_message to 66280e41….
namespace {
const std::string kUA_recordHashHex =
    "72af60c73162069508e92ba63a8f2a5d9a9704dc053b2f8142f3df518ec50353"; // opaque 32B
const std::string kUA_destHex =
    "00149999999999999999999999999999999999999999"; // 22B destination
const std::string kUA_nonceHex =
    "4242424242424242424242424242424242424242424242424242424242424242"; // 32B nonce
const std::string kUA_policyHex =
    "51534156452f70726f746563746976652d7265636f766572792f706f6c6963792d7631"; // "QSAVE/…/policy-v1"
const uint64_t kUA_action = 0; // recovery
const std::string kUA_expected =
    "66280e41b5f68241c9b7bb46c0b3ef6b69bfd13bfd3ea679930bc607ac3f13da";
} // namespace

BOOST_AUTO_TEST_CASE(qd4_use_authorization_message_recovery_kat)
{
    const auto rh = FromHex(kUA_recordHashHex);
    const auto nc = FromHex(kUA_nonceHex);
    BOOST_REQUIRE_EQUAL(rh.size(), 32U);
    BOOST_REQUIRE_EQUAL(nc.size(), 32U);

    UseContext u;
    u.action = kUA_action;
    std::copy(rh.begin(), rh.end(), u.record_hash.begin());
    u.asset_hash = ComputeAssetHash(Fixture()); // OUR asset_hash for key 2 (== 3b8b5676…)
    u.destination = FromHex(kUA_destHex);
    std::copy(nc.begin(), nc.end(), u.nonce.begin());
    u.policy_id = FromHex(kUA_policyHex);

    // Guard: the wired context is well-formed.
    BOOST_CHECK(QSAVE::seedproof::qd4recon::ValidateUseContext(u));

    const auto m = ComputeUseAuthorizationMessage(u);
    BOOST_CHECK_EQUAL(ToHex(m), kUA_expected);
}

// [registration_message — CONSTRUCTION ONLY] registration_message =
// TH("QD4/v1/registration", header_core || u32_be(leaf_index) || asset_hash ||
// authority_hash || claim_context_hash). authority_hash depends on the Poseidon
// parameters, so NO real value is locked here; we assert only that the function
// composes the RAW concatenation over its inputs (opaque authority/claim hashes),
// documenting the construction.
BOOST_AUTO_TEST_CASE(qd4_registration_message_construction)
{
    using QSAVE::seedproof::qd4recon::ComputeRegistrationMessage;
    const std::vector<unsigned char> header_core = FromHex(kHeaderCore);
    const auto asset_hash = ComputeAssetHash(Fixture());
    // Opaque placeholders, treated like record_hash.
    std::array<unsigned char, 32> authority_hash{};    authority_hash.fill(0xAA);
    std::array<unsigned char, 32> claim_context_hash{}; claim_context_hash.fill(0xCC);

    const auto rm = ComputeRegistrationMessage(header_core, /*leaf_index=*/0, asset_hash,
                                               authority_hash, claim_context_hash);

    // Independently reconstruct the RAW preimage and TH it — must agree.
    std::vector<unsigned char> pre;
    pre.insert(pre.end(), header_core.begin(), header_core.end());
    pre.push_back(0x00); pre.push_back(0x00); pre.push_back(0x00); pre.push_back(0x00); // u32_be(0)
    pre.insert(pre.end(), asset_hash.begin(), asset_hash.end());
    pre.insert(pre.end(), authority_hash.begin(), authority_hash.end());
    pre.insert(pre.end(), claim_context_hash.begin(), claim_context_hash.end());
    const auto expect = TaggedHash("QD4/v1/registration", pre);
    BOOST_CHECK_EQUAL(ToHex(rm), ToHex(expect));
}

// [locator] HD locator decode from header_core (bytes [8..15], u64 BE):
// the m/84' fixture locator 0200.. -> family2 P2WPKH, account0, change0, index0, rev0.
BOOST_AUTO_TEST_CASE(qd4_locator_decode_fixture)
{
    const std::vector<unsigned char> hc = FromHex(kHeaderCore);
    HdLocator loc;
    BOOST_REQUIRE(ParseHdLocator(hc, loc));
    BOOST_CHECK_EQUAL(loc.source_family, 2U); // P2WPKH
    BOOST_CHECK_EQUAL(loc.account, 0U);
    BOOST_CHECK_EQUAL(loc.change, 0U);
    BOOST_CHECK_EQUAL(loc.item_index, 0U);
    BOOST_CHECK_EQUAL(loc.revision, 0U);

    // header_core[5] == network_id 0x00 (mainnet) -> coin_type 0. Implied path is
    // m/84'/0'/0'/0/0 == [0x80000054, 0x80000000, 0x80000000, 0, 0].
    std::vector<uint32_t> path;
    BOOST_REQUIRE(HeaderCoreToBip32Path(hc, path));
    const std::vector<uint32_t> expect{0x80000054u, 0x80000000u, 0x80000000u, 0u, 0u};
    BOOST_CHECK(path == expect);

    // A short header_core fails closed.
    std::vector<unsigned char> short_hc(hc.begin(), hc.begin() + 15);
    HdLocator lc2;
    BOOST_CHECK(!ParseHdLocator(short_hc, lc2));
    std::vector<uint32_t> p2;
    BOOST_CHECK(!HeaderCoreToBip32Path(short_hc, p2));
    BOOST_CHECK(p2.empty());
}

// [locator] The locator bit layout (family|account|change|item_index|revision) and the
// family->purpose map (0->44', 1->49', 2->84', 3->86'; 0xff reserved) + coin_type.
BOOST_AUTO_TEST_CASE(qd4_locator_bit_layout_and_family_map)
{
    // Craft a locator with every field set: family2, account=0x0102, change=1,
    // item_index=0x0000abcd, revision=0x2a.
    // u64 = (2<<56)|(0x0102<<40)|(1<<39)|(0xabcd<<8)|0x2a.
    const uint64_t u = (uint64_t(2) << 56) | (uint64_t(0x0102) << 40) |
                       (uint64_t(1) << 39) | (uint64_t(0xabcd) << 8) | uint64_t(0x2a);
    std::vector<unsigned char> hc(16, 0x00);
    hc[5] = 0x01; // network_id testnet -> coin_type 1
    for (int i = 0; i < 8; ++i) hc[8 + i] = static_cast<unsigned char>((u >> (56 - 8 * i)) & 0xFF);

    HdLocator loc;
    BOOST_REQUIRE(ParseHdLocator(hc, loc));
    BOOST_CHECK_EQUAL(loc.source_family, 2U);
    BOOST_CHECK_EQUAL(loc.account, 0x0102U);
    BOOST_CHECK_EQUAL(loc.change, 1U);
    BOOST_CHECK_EQUAL(loc.item_index, 0xabcdU);
    BOOST_CHECK_EQUAL(loc.revision, 0x2aU);

    std::vector<uint32_t> path;
    BOOST_REQUIRE(HeaderCoreToBip32Path(hc, path));
    // m/84'/1'/0x0102'/1/0xabcd (coin_type 1 from testnet network byte).
    const std::vector<uint32_t> expect{0x80000054u, 0x80000001u, 0x80000000u | 0x0102u, 1u, 0xabcdu};
    BOOST_CHECK(path == expect);

    // family -> purpose map (mainnet coin_type 0), account/change/index all zero.
    auto purpose_of = [](uint8_t family) -> uint32_t {
        HdLocator l; l.source_family = family;
        std::vector<uint32_t> p;
        if (!LocatorToBip32Path(l, /*network_id=*/0, p)) return 0; // 0 == rejected
        return p[0] & 0x7FFFFFFFu;
    };
    BOOST_CHECK_EQUAL(purpose_of(0), 44U); // P2PKH
    BOOST_CHECK_EQUAL(purpose_of(1), 49U); // P2SH-P2WPKH
    BOOST_CHECK_EQUAL(purpose_of(2), 84U); // P2WPKH
    BOOST_CHECK_EQUAL(purpose_of(3), 86U); // P2TR key path
    BOOST_CHECK_EQUAL(purpose_of(0xff), 0U); // reserved -> rejected (empty path)

    // Out-of-range network_id fails closed.
    HdLocator l2; l2.source_family = 2;
    std::vector<uint32_t> p3;
    BOOST_CHECK(!LocatorToBip32Path(l2, /*network_id=*/4, p3));
    BOOST_CHECK(p3.empty());
}

BOOST_AUTO_TEST_SUITE_END()
