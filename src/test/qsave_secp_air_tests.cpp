// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: secp256k1-over-Goldilocks AIR tests.
//
// Locks the sub-circuit against independently-known secp256k1 vectors
// (G from the SEC 2 constants; everything else against libsecp256k1 via
// CKey/CPubKey, which is the repo's vendored independent implementation —
// used OUT-of-circuit only), round-trips real proofs through the prover,
// deserializer and verifier at the unit shape (trace 2^9, 63-bit ladder),
// checks determinism and the exact-length pin, and tamper-rejects across
// proof sections including a well-formed WRONG-POINT claim.
//
// The production-shape (trace 2^12, full 256-bit k*G) measurement runs via
// the env-gated case at the bottom:
//   QSAVE_SECP_AIR_MEASURE=1 ./build/bin/test_bitcoin \
//     --run_test=qsave_secp_air_tests/production_shape_measurement
// with optional QSAVE_SECP_AIR_DUMP=<path> to dump a proof for the
// verify-only memory run (verify_only_from_dump).

#include <consensus/qsave/seedproof/secp_air.h>

#include <key.h>
#include <pubkey.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::secpspike;

BOOST_FIXTURE_TEST_SUITE(qsave_secp_air_tests, BasicTestingSetup)

namespace {

//! Fixed transcript binding used by every test (the PPIH-slot discipline).
std::vector<unsigned char> TestBinding()
{
    return std::vector<unsigned char>(32, 0x5A);
}

//! secp256k1 group order n, little-endian 64-bit words (test-local copy for
//! the out-of-circuit expected-scalar computation).
constexpr uint64_t N_W[4] = {0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL,
                             0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL};

int CmpU256(const U256& a, const U256& b)
{
    for (int i = 3; i >= 0; --i) {
        if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1;
    }
    return 0;
}

U256 SubU256(const U256& a, const U256& b) // a >= b
{
    U256 r;
    unsigned char borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const uint64_t bi = b.w[i] + borrow;
        const unsigned char b2 = (bi < b.w[i]) ? 1 : 0;
        r.w[i] = a.w[i] - bi;
        borrow = b2 | ((a.w[i] < bi) ? 1 : 0);
    }
    return r;
}

U256 AddModN(const U256& a, const U256& b)
{
    const U256 n{{N_W[0], N_W[1], N_W[2], N_W[3]}};
    U256 r;
    unsigned char carry = 0;
    for (int i = 0; i < 4; ++i) {
        const uint64_t s1 = a.w[i] + carry;
        const unsigned char c1 = (s1 < a.w[i]) ? 1 : 0;
        const uint64_t s2 = s1 + b.w[i];
        carry = c1 | ((s2 < s1) ? 1 : 0);
        r.w[i] = s2;
    }
    if (carry) {
        // r + 2^256 - n, and 2^256 - n < n so a single subtraction lands < n.
        r = SubU256(r, n);
    } else if (CmpU256(r, n) >= 0) {
        r = SubU256(r, n);
    }
    return r;
}

//! 2^bits mod n by repeated doubling.
U256 PowTwoModN(uint32_t bits)
{
    U256 r{{1, 0, 0, 0}};
    for (uint32_t i = 0; i < bits; ++i) r = AddModN(r, r);
    return r;
}

//! Expected P' = ((k + 2^bits) mod n) * G via libsecp256k1 (CKey/CPubKey),
//! returned as x||y (32+32 big-endian).
std::array<unsigned char, 64> ExpectedPointBytes(const std::array<unsigned char, 32>& k_be,
                                                 uint32_t bits)
{
    const U256 k = U256FromBytesBE(std::span<const unsigned char>(k_be.data(), 32));
    const U256 s = AddModN(k, PowTwoModN(bits));
    unsigned char s_be[32];
    U256ToBytesBE(s, s_be);

    CKey key;
    key.Set(s_be, s_be + 32, /*fCompressedIn=*/false);
    BOOST_REQUIRE(key.IsValid());
    const CPubKey pub = key.GetPubKey();
    BOOST_REQUIRE_EQUAL(pub.size(), 65U);
    BOOST_REQUIRE_EQUAL(pub[0], 0x04);
    std::array<unsigned char, 64> out{};
    std::copy(pub.begin() + 1, pub.end(), out.begin());
    return out;
}

//! Uncompressed pubkey coordinates of a raw private key via libsecp256k1.
std::array<unsigned char, 64> PubkeyCoords(const std::array<unsigned char, 32>& k_be)
{
    CKey key;
    key.Set(k_be.data(), k_be.data() + 32, /*fCompressedIn=*/false);
    BOOST_REQUIRE(key.IsValid());
    const CPubKey pub = key.GetPubKey();
    BOOST_REQUIRE_EQUAL(pub.size(), 65U);
    BOOST_REQUIRE_EQUAL(pub[0], 0x04);
    std::array<unsigned char, 64> out{};
    std::copy(pub.begin() + 1, pub.end(), out.begin());
    return out;
}

std::array<unsigned char, 32> ScalarFromU64(uint64_t v)
{
    std::array<unsigned char, 32> k{};
    for (int i = 0; i < 8; ++i) k[31 - i] = static_cast<unsigned char>((v >> (8 * i)) & 0xFF);
    return k;
}

std::array<unsigned char, 32> ScalarFromHex(const std::string& hex)
{
    BOOST_REQUIRE_EQUAL(hex.size(), 64U);
    std::array<unsigned char, 32> k{};
    for (size_t i = 0; i < 32; ++i) {
        k[i] = static_cast<unsigned char>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
    }
    return k;
}

void CheckCoords(const AffinePoint& p, const std::array<unsigned char, 64>& expect)
{
    unsigned char got[64];
    U256ToBytesBE(p.x, got);
    U256ToBytesBE(p.y, got + 32);
    BOOST_CHECK(std::memcmp(got, expect.data(), 64) == 0);
}

} // namespace

// ---------------------------------------------------------------------------
// Vector locks for the out-of-circuit point helpers (the witness generator's
// arithmetic): G against the SEC 2 constants AND libsecp256k1; doubling and
// addition against independently-derived multiples of G.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(point_helpers_lock_known_vectors)
{
    const AffinePoint g = SecpGenerator();

    // k = 1 -> G, against libsecp256k1 (which itself pins the SEC 2 G).
    CheckCoords(g, PubkeyCoords(ScalarFromU64(1)));

    // 2G, 3G, 4G: doubling and addition against libsecp256k1.
    const AffinePoint g2 = PointDouble(g);
    CheckCoords(g2, PubkeyCoords(ScalarFromU64(2)));

    AffinePoint g3;
    BOOST_REQUIRE(PointAdd(g, g2, g3)); // G + 2G = 3G
    CheckCoords(g3, PubkeyCoords(ScalarFromU64(3)));

    const AffinePoint g4 = PointDouble(g2);
    CheckCoords(g4, PubkeyCoords(ScalarFromU64(4)));

    AffinePoint g7;
    BOOST_REQUIRE(PointAdd(g3, g4, g7)); // 3G + 4G = 7G
    CheckCoords(g7, PubkeyCoords(ScalarFromU64(7)));

    // The degenerate case is refused, not miscomputed.
    AffinePoint dummy;
    BOOST_CHECK(!PointAdd(g, g, dummy));
}

// ---------------------------------------------------------------------------
// Unit-shape (trace 2^9 = 64 blocks, 63-bit ladder) proof round-trips.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(unit_shape_roundtrip_and_negatives)
{
    const auto binding = TestBinding();
    const uint32_t N = SECP_TRACE_LENGTH_UNIT;
    const uint32_t BITS = SecpScalarBits(N);
    BOOST_REQUIRE_EQUAL(BITS, 63U);

    // ----- k = 1. -----
    const auto k1 = ScalarFromU64(1);
    std::array<unsigned char, 64> point{};
    const auto blob = ProveSecpSpike(k1, binding, N, point);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(blob.size(), SecpProofExactLength(N));

    // The circuit's claimed point equals libsecp256k1's (2^63 + 1) * G.
    const auto expect1 = ExpectedPointBytes(k1, BITS);
    BOOST_CHECK(point == expect1);

    SecpStarkProof proof;
    BOOST_REQUIRE(DeserializeSecpProof(blob, proof));
    BOOST_REQUIRE(VerifySecpProofCore(proof, binding));

    // Wrong binding rejected.
    {
        std::vector<unsigned char> other(32, 0x11);
        BOOST_CHECK(!VerifySecpProofCore(proof, other));
    }

    // ----- Tampering: every touched section must fail closed. -----
    const size_t point_off = 33;      // header is 33 bytes
    const size_t commit_off = 33 + 64; // trace commitment
    const std::vector<size_t> offsets = {
        25,                    // grinding nonce
        point_off + 7,         // public point
        commit_off + 3,        // trace commitment
        commit_off + 32 + 3,   // constraint commitment
        blob.size() / 2,       // a query section byte
        blob.size() - 1,       // last byte
    };
    for (const size_t off : offsets) {
        std::vector<unsigned char> bad = blob;
        bad[off] ^= 0x01;
        SecpStarkProof p2;
        const bool ok = DeserializeSecpProof(bad, p2) && VerifySecpProofCore(p2, binding);
        BOOST_CHECK_MESSAGE(!ok, "tampered byte at offset " << off << " was accepted");
    }
    // Truncation / extension rejected at deserialize.
    {
        std::vector<unsigned char> bad(blob.begin(), blob.end() - 1);
        SecpStarkProof p2;
        BOOST_CHECK(!DeserializeSecpProof(bad, p2));
        bad = blob;
        bad.push_back(0);
        BOOST_CHECK(!DeserializeSecpProof(bad, p2));
    }

    // ----- WRONG-POINT claim: a well-formed proof whose public point is a
    // different valid curve point must be REJECTED (this is the
    // "proof claims the wrong P for a given k" negative). -----
    {
        const auto k2 = ScalarFromU64(2);
        const auto expect2 = ExpectedPointBytes(k2, BITS);
        std::vector<unsigned char> bad = blob;
        std::memcpy(bad.data() + point_off, expect2.data(), 64);
        SecpStarkProof p2;
        BOOST_REQUIRE(DeserializeSecpProof(bad, p2)); // well-formed, canonical coords
        BOOST_CHECK(!VerifySecpProofCore(p2, binding));
    }

    // ----- k = 2 round-trip. -----
    {
        const auto k2 = ScalarFromU64(2);
        std::array<unsigned char, 64> pt2{};
        const auto blob2 = ProveSecpSpike(k2, binding, N, pt2);
        BOOST_REQUIRE(!blob2.empty());
        BOOST_CHECK(pt2 == ExpectedPointBytes(k2, BITS));
        SecpStarkProof p2;
        BOOST_REQUIRE(DeserializeSecpProof(blob2, p2));
        BOOST_CHECK(VerifySecpProofCore(p2, binding));
    }

    // ----- The prover refuses a scalar that does not fit the shape. -----
    {
        const auto kbig = ScalarFromU64(0x8000000000000000ULL); // 2^63
        std::array<unsigned char, 64> pt{};
        BOOST_CHECK(ProveSecpSpike(kbig, binding, N, pt).empty());
    }
}

BOOST_AUTO_TEST_CASE(unit_shape_determinism_and_max_scalar)
{
    const auto binding = TestBinding();
    const uint32_t N = SECP_TRACE_LENGTH_UNIT;
    const uint32_t BITS = SecpScalarBits(N);

    // Max 63-bit scalar (all ladder bits set — every conditional add taken).
    const auto k = ScalarFromU64(0x7FFFFFFFFFFFFFFFULL);
    std::array<unsigned char, 64> pt1{}, pt2{};
    const auto blob1 = ProveSecpSpike(k, binding, N, pt1);
    const auto blob2 = ProveSecpSpike(k, binding, N, pt2);
    BOOST_REQUIRE(!blob1.empty());
    BOOST_CHECK(blob1 == blob2); // deterministic prover
    BOOST_CHECK(pt1 == pt2);
    BOOST_CHECK(pt1 == ExpectedPointBytes(k, BITS));

    SecpStarkProof proof;
    BOOST_REQUIRE(DeserializeSecpProof(blob1, proof));
    BOOST_CHECK(VerifySecpProofCore(proof, binding));
}

// ---------------------------------------------------------------------------
// Production-shape measurement (trace 2^12: one FULL 256-bit k*G).
// Env-gated exactly like the STK2 2^18 measurement:
//   QSAVE_SECP_AIR_MEASURE=1 [QSAVE_SECP_AIR_DUMP=<path>] \
//     ./build/bin/test_bitcoin --run_test=qsave_secp_air_tests/production_shape_measurement
// Run under /usr/bin/time -l for prover peak RSS.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(production_shape_measurement)
{
    if (std::getenv("QSAVE_SECP_AIR_MEASURE") == nullptr) {
        BOOST_TEST_MESSAGE("QSAVE_SECP_AIR_MEASURE not set; skipping the 2^12 measurement");
        return;
    }
    using Clock = std::chrono::steady_clock;
    const auto binding = TestBinding();
    const uint32_t N = SECP_TRACE_LENGTH_PRODUCTION;
    const uint32_t BITS = SecpScalarBits(N);
    BOOST_REQUIRE_EQUAL(BITS, 511U);

    const SecpAirStats stats = GetSecpAirStats();
    BOOST_TEST_MESSAGE("secp-air stats:"
                       << " columns=" << stats.num_columns
                       << " transition_constraints=" << stats.transition_constraints
                       << " boundary_constraints=" << stats.boundary_constraints
                       << " max_degree=" << stats.max_constraint_degree
                       << " rows_per_step=" << stats.rows_per_step
                       << " trace_rows=" << N
                       << " trace_cells=" << (static_cast<uint64_t>(N) * stats.num_columns)
                       << " exact_proof_bytes=" << SecpProofExactLength(N));

    // Three vectors, one prove each (identical trace shape, so the three
    // prove times are three samples of the same measurement): the two
    // independently-known BIP32-fixture private keys (BIP32 Test Vector 1
    // m/0' and m/0'/1, mirrored in seedproof_vectors.v1.json), then k = 1.
    const std::array<unsigned char, 32> vectors[3] = {
        ScalarFromHex("edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"),
        ScalarFromHex("3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"),
        ScalarFromU64(1),
    };

    std::vector<unsigned char> first_blob;
    for (int vi = 0; vi < 3; ++vi) {
        const auto& k = vectors[vi];
        std::array<unsigned char, 64> pt{};

        const auto t0 = Clock::now();
        const auto blob = ProveSecpSpike(k, binding, N, pt);
        const auto t1 = Clock::now();
        BOOST_REQUIRE(!blob.empty());
        BOOST_CHECK_EQUAL(blob.size(), SecpProofExactLength(N));

        // Lock the full 256-bit ladder against libsecp256k1.
        BOOST_CHECK(pt == ExpectedPointBytes(k, BITS));

        SecpStarkProof proof;
        BOOST_REQUIRE(DeserializeSecpProof(blob, proof));
        const auto t2 = Clock::now();
        BOOST_REQUIRE(VerifySecpProofCore(proof, binding));
        const auto t3 = Clock::now();

        const auto ms = [](auto a, auto b) {
            return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count();
        };
        BOOST_TEST_MESSAGE("secp-air t12 measurement: vector=" << vi
                           << " proof_bytes=" << blob.size()
                           << " prove_ms=" << ms(t0, t1)
                           << " deserialize_ms=" << ms(t1, t2)
                           << " verify_core_ms=" << ms(t2, t3));

        if (vi == 0) first_blob = blob;

        // A dump run needs only the first proof.
        if (std::getenv("QSAVE_SECP_AIR_DUMP") != nullptr) break;
    }

    if (const char* dump = std::getenv("QSAVE_SECP_AIR_DUMP")) {
        FILE* f = std::fopen(dump, "wb");
        BOOST_REQUIRE(f != nullptr);
        BOOST_REQUIRE_EQUAL(std::fwrite(first_blob.data(), 1, first_blob.size(), f),
                            first_blob.size());
        std::fclose(f);
    }
}

// Verify-only run for the verifier memory measurement: reads a dumped proof
// and runs deserialize + core verify with NO prover in the process.
//   QSAVE_SECP_AIR_VERIFY=/tmp/secp_air.stke /usr/bin/time -l \
//     ./build/bin/test_bitcoin --run_test=qsave_secp_air_tests/verify_only_from_dump
BOOST_AUTO_TEST_CASE(verify_only_from_dump)
{
    const char* path = std::getenv("QSAVE_SECP_AIR_VERIFY");
    if (path == nullptr) {
        BOOST_TEST_MESSAGE("QSAVE_SECP_AIR_VERIFY not set; skipping verify-only measurement");
        return;
    }
    FILE* f = std::fopen(path, "rb");
    BOOST_REQUIRE(f != nullptr);
    std::fseek(f, 0, SEEK_END);
    const long sz = std::ftell(f);
    BOOST_REQUIRE(sz > 0);
    std::fseek(f, 0, SEEK_SET);
    std::vector<unsigned char> blob(static_cast<size_t>(sz));
    BOOST_REQUIRE_EQUAL(std::fread(blob.data(), 1, blob.size(), f), blob.size());
    std::fclose(f);

    const auto binding = TestBinding();
    using Clock = std::chrono::steady_clock;
    const auto t0 = Clock::now();
    SecpStarkProof proof;
    BOOST_REQUIRE(DeserializeSecpProof(blob, proof));
    const auto t1 = Clock::now();
    BOOST_REQUIRE(VerifySecpProofCore(proof, binding));
    const auto t2 = Clock::now();
    const auto ms = [](auto a, auto b) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count();
    };
    BOOST_TEST_MESSAGE("secp-air verify-only: proof_bytes=" << blob.size()
                       << " deserialize_ms=" << ms(t0, t1)
                       << " verify_core_ms=" << ms(t1, t2));
}

BOOST_AUTO_TEST_SUITE_END()
