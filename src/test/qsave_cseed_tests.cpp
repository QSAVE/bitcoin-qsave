// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE QD4 seed<->authority binding — the SHARED C_seed REFERENCE, independent
// native lock (no STARK, no in-circuit AIR). C_seed = ComputeCseed(wallet_seed)
// is the value the two in-circuit gadgets must reproduce.
//
// The lock:
//   [provenance] DOMAIN_TAG_CSEED re-derived from the ASCII label via CSHA256.
//   [fixture]    ComputeCseed(BIP32 TV1 16-byte seed) and a 64-byte BIP39-length
//                seed pinned to their reference values (regression catches drift).
//   [length-bind SOUNDNESS] ComputeCseed(seed16) != ComputeCseed(seed16||16 zero)
//                — the explicit seed_len lane defeats the zero-padding collision.
//   [domain-sep] ComputeCseed(x) != AuthorityCommitment(x) for a 32-byte x
//                — the domain tag makes C_seed distinct from the C_k/Cx family.
//   [determinism]

#include <test/util/qsave_cseed.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/stark/field.h>

#include <crypto/sha256.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

using QSAVE::seedproof::AuthorityCommitment;
using QSAVE::seedproof::ComputeCseed;
using QSAVE::seedproof::DomainTagCseed;
using QSAVE::seedproof::DOMAIN_TAG_CSEED_RAW;

BOOST_FIXTURE_TEST_SUITE(qsave_cseed_tests, BasicTestingSetup)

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

// BIP32 test-vector-1 seed (16 bytes).
const std::string kTV1 = "000102030405060708090a0b0c0d0e0f";
// BIP39 seed for the canonical "abandon abandon abandon abandon abandon abandon
// abandon abandon abandon abandon abandon about" mnemonic, empty passphrase (64
// bytes) — the reproducible public BIP39 test vector (ends …ce9e38e4).
const std::string kBip39_64 =
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
    "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

} // namespace

// The DOMAIN_TAG_CSEED constant is exactly LE64(SHA256(label)[0:8]) mod p,
// re-derived here from the ASCII label independently of the hardcoded constant.
BOOST_AUTO_TEST_CASE(cseed_domain_tag_provenance)
{
    const std::string label = "QD4/v1/seed-commit";
    unsigned char d[CSHA256::OUTPUT_SIZE];
    CSHA256 h;
    h.Write(reinterpret_cast<const unsigned char*>(label.data()), label.size());
    h.Finalize(d);

    // LE64 of the first 8 bytes (poseidon.h provenance convention).
    uint64_t le = 0;
    for (int i = 7; i >= 0; --i) le = (le << 8) | d[i];
    const uint64_t p = 0xFFFFFFFF00000001ULL; // Goldilocks prime 2^64 - 2^32 + 1
    const uint64_t reduced = le % p;

    BOOST_CHECK_EQUAL(reduced, DOMAIN_TAG_CSEED_RAW);
    // Canonical (< p) so Fp::FromRaw in DomainTagCseed() is exact.
    BOOST_CHECK(DOMAIN_TAG_CSEED_RAW < p);
    BOOST_CHECK_EQUAL(DomainTagCseed().m_val, DOMAIN_TAG_CSEED_RAW);
}

// Fixture lock: the reference C_seed values (compute, then pin so a regression
// catches any drift in packing / tag / length lane / sponge / serialization).
BOOST_AUTO_TEST_CASE(cseed_fixture_lock_tv1)
{
    const std::vector<unsigned char> seed = FromHex(kTV1);
    BOOST_REQUIRE_EQUAL(seed.size(), 16U);
    unsigned char out[32];
    ComputeCseed(seed, out);
    BOOST_CHECK_EQUAL(ToHex(out, 32),
        "bf9f6543bf0eb41d2aaf681b9b6d47238706f82101e2cd19afd26f59d02981f2");
}

BOOST_AUTO_TEST_CASE(cseed_fixture_lock_bip39_64)
{
    const std::vector<unsigned char> seed = FromHex(kBip39_64);
    BOOST_REQUIRE_EQUAL(seed.size(), 64U);
    unsigned char out[32];
    ComputeCseed(seed, out);
    BOOST_CHECK_EQUAL(ToHex(out, 32),
        "a57ffcedaa9b835f5135098b0a56af144acbc45c749bd1868d552b380bc6e16d");
}

// SOUNDNESS: the explicit seed_len lane defeats the zero-padding collision —
// a 16-byte seed and (seed16 || 16 zero bytes) MUST produce different C_seed.
BOOST_AUTO_TEST_CASE(cseed_length_bind)
{
    const std::vector<unsigned char> s16 = FromHex(kTV1);
    std::vector<unsigned char> s32 = s16;
    s32.resize(32, 0); // s16 followed by 16 zero bytes (a valid 32-byte seed)

    unsigned char a[32];
    unsigned char b[32];
    ComputeCseed(s16, a);
    ComputeCseed(s32, b);
    BOOST_CHECK(std::memcmp(a, b, 32) != 0);
}

// SOUNDNESS (LOAD-BEARING on the seed_len lane): the case above uses a 16B-vs-32B
// pair (4 vs 8 lanes) — different input-element counts that PoseidonHash's OWN
// length-awareness already separates, so it would pass even WITHOUT the seed_len
// lane. This test closes that gap with a SAME-LANE-COUNT pair distinguished ONLY
// by seed_len: 17 bytes and (17 bytes || 3 zero) both pack to ceil(n/4) = 5 lanes
// with IDENTICAL lane values (the 3 extra zero bytes fall in lane 4's zero-pad),
// differing only in the explicit seed_len lane (17 vs 20). Remove the seed_len
// lane and these COLLIDE — so this test fails iff the soundness-critical lane is
// dropped. (This is the exact 13B/16B-class collision the header describes.)
BOOST_AUTO_TEST_CASE(cseed_length_bind_same_lane_count)
{
    std::vector<unsigned char> s17(17);
    for (int i = 0; i < 17; ++i) s17[i] = static_cast<unsigned char>(0xa0 + i);
    std::vector<unsigned char> s20 = s17;
    s20.resize(20, 0); // s17 || {0,0,0}: same 5 lanes (bytes 17..19 land in lane 4's
                       // zero-pad), seed_len 17 vs 20 is the ONLY difference.

    unsigned char a[32];
    unsigned char b[32];
    ComputeCseed(s17, a);
    ComputeCseed(s20, b);
    BOOST_CHECK(std::memcmp(a, b, 32) != 0);
}

// DOMAIN SEPARATION: for a 32-byte x, C_seed is distinct from the C_k/Cx family
// (AuthorityCommitment / ComputeCk) — the domain tag prevents cross-construct
// splice (a C_seed can never equal a C_k or Cx).
BOOST_AUTO_TEST_CASE(cseed_domain_separation)
{
    const std::vector<unsigned char> x =
        FromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    BOOST_REQUIRE_EQUAL(x.size(), 32U);

    unsigned char cseed[32];
    unsigned char ck[32];
    ComputeCseed(x, cseed);
    AuthorityCommitment(x.data(), ck); // == ComputeCk(x)
    BOOST_CHECK(std::memcmp(cseed, ck, 32) != 0);
}

BOOST_AUTO_TEST_CASE(cseed_determinism)
{
    const std::vector<unsigned char> seed = FromHex(kBip39_64);
    unsigned char a[32];
    unsigned char b[32];
    ComputeCseed(seed, a);
    ComputeCseed(seed, b);
    BOOST_CHECK_EQUAL(ToHex(a, 32), ToHex(b, 32));
}

BOOST_AUTO_TEST_SUITE_END()
