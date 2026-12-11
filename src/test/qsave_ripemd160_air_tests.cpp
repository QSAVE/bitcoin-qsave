// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE — the in-circuit RIPEMD-160 AIR tests (native-green, no STARK).
//
// RIPEMD-160 is the ONE new primitive the address step needs (HASH160 = RIPEMD160(SHA256(serP))).
// These tests VERIFY THE PRIMITIVE INDEPENDENTLY against the FULL OFFICIAL KAT set,
// not just an end-to-end address: they lock BOTH the native oracle (CRIPEMD160) AND
// the in-circuit AIR read-out to the published RIPEMD-160 vectors. Reproducing
// every vector pins the round function of BOTH parallel lines, the rotation
// amounts, the round constants and the message schedule with no reliance on the
// composition. Plus the tamper non-vacuity gate: perturbing any single trace cell
// (a state bit, a rotate-sum bit, a carry, a message word, a digest word) makes
// the native CheckTrace REJECT.

#include <consensus/qsave/seedproof/ripemd160_air.h>

#include <crypto/ripemd160.h>
#include <test/util/setup_common.h>

#include <algorithm>
#include <chrono>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <span>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::ripemd160air;

BOOST_FIXTURE_TEST_SUITE(qsave_ripemd160_air_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> Bytes(const std::string& s)
{
    return std::vector<unsigned char>(s.begin(), s.end());
}

std::string Hex20(const std::array<unsigned char, 20>& d) { return HexStr(d); }

// The published RIPEMD-160 known-answer vectors (Dobbertin-Bosselaers-Preneel).
struct Kat { const char* msg; const char* digest; };
const Kat kKats[] = {
    {"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
    {"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"},
    {"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
    {"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"},
    {"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"},
};

} // namespace

// ---------------------------------------------------------------------------
// The in-circuit AIR (and the oracle) reproduce EVERY published KAT. This is the
// independent primitive lock.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ripemd160_air_locks_official_kats)
{
    for (const auto& kat : kKats) {
        const auto msg = Bytes(kat.msg);

        // Oracle locks to the published digest.
        const auto oracle = Ripemd160Oracle(msg);
        BOOST_CHECK_EQUAL(Hex20(oracle), std::string(kat.digest));

        // In-circuit AIR: native CheckTrace green, read-out == oracle == published.
        const Ripemd160AirResult r = Ripemd160AirNativeCheck(msg);
        BOOST_REQUIRE(r.built);
        BOOST_CHECK(r.check_passed);
        BOOST_CHECK(r.digest_matches_oracle);
        BOOST_CHECK_EQUAL(Hex20(r.digest), std::string(kat.digest));

        BOOST_TEST_MESSAGE("RIPEMD160 KAT \"" << kat.msg << "\" -> " << Hex20(r.digest)
                           << " (check_passed=" << r.check_passed << ")");
    }
}

// ---------------------------------------------------------------------------
// The AIR shape is the single-block 81-row trace; a 32-byte input (the HASH160
// preimage shape: SHA-256 output) is a single block and reproduces the oracle.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ripemd160_air_shape_and_32byte_preimage)
{
    const Ripemd160AirShape shape = GetRipemd160AirShape();
    BOOST_CHECK_EQUAL(shape.rows, 81u);
    BOOST_CHECK_EQUAL(shape.round_rows, 80u);
    BOOST_CHECK(shape.columns > 0u);

    // 32-byte message (== a SHA-256 digest, the RIPEMD160 input inside HASH160).
    std::vector<unsigned char> preimage(32);
    for (size_t i = 0; i < preimage.size(); ++i) preimage[i] = static_cast<unsigned char>(0x11 * (i + 1));
    const Ripemd160AirResult r = Ripemd160AirNativeCheck(preimage);
    BOOST_REQUIRE(r.built);
    BOOST_CHECK(r.check_passed);
    BOOST_CHECK(r.digest_matches_oracle);
    BOOST_CHECK_EQUAL(r.rows, 81u);

    // > 55 bytes is out of the single-block scope -> fail-closed (built=false).
    std::vector<unsigned char> big(56, 0x00);
    BOOST_CHECK(!Ripemd160AirNativeCheck(big).built);
}

// ---------------------------------------------------------------------------
// Non-vacuity: perturbing ANY single trace cell makes CheckTrace REJECT. Covers
// a state bit, the rotate-sum bit bank, both carries, a message word, a state
// word and a digest word — across an early round, a late round and the combine.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ripemd160_air_tamper_rejected)
{
    const auto msg = Bytes("abc");

    // Column offsets mirror the .cpp layout (LINE_STRIDE = 135).
    constexpr uint32_t LINE_STRIDE = 135;
    constexpr uint32_t LEFT = 0, RIGHT = LINE_STRIDE;
    constexpr uint32_t W_B = 1, W_D = 3;
    constexpr uint32_t BITS_B = 5, BITS_RS = 101, CADD1 = 133, CADD2 = 134;
    constexpr uint32_t MSG_BASE = 2 * LINE_STRIDE;       // 270
    constexpr uint32_t DIG_BASE = MSG_BASE + 16;         // 286

    // (col, row) perturbations that must each be caught.
    struct T { uint32_t col; uint32_t row; };
    const T tampers[] = {
        {LEFT + BITS_B + 0, 0},     // left B bit, round 0 (booleanity/recomp/f)
        {LEFT + BITS_RS + 7, 3},    // left rotate-sum bit, round 3 (rotate/add-2)
        {LEFT + CADD1, 5},          // left add-1 carry
        {RIGHT + CADD2, 5},         // right add-2 carry
        {LEFT + W_B, 40},           // a left state word mid-run (breaks permutation)
        {RIGHT + W_D, 79},          // a right state word at the last round
        {MSG_BASE + 0, 10},         // a message word (breaks message-consistency)
        {DIG_BASE + 2, 80},         // a combine digest word
    };
    for (const auto& tp : tampers) {
        BOOST_CHECK_MESSAGE(Ripemd160AirTamperRejected(msg, tp.col, tp.row),
                            "tamper not rejected at col=" << tp.col << " row=" << tp.row);
    }

    // Sanity: the honest trace for the same message is accepted.
    const Ripemd160AirResult r = Ripemd160AirNativeCheck(msg);
    BOOST_CHECK(r.check_passed && r.digest_matches_oracle);
}

BOOST_AUTO_TEST_CASE(ripemd160_stark_perfect_zk_and_tamper)
{
    using namespace QSAVE::seedproof::ripemd160air;
    using QSAVE::stark::Fp;

    // 32-byte SHA-256-sized private input (HASH160 second half).
    std::array<unsigned char, 32> sha256_preimage{};
    for (size_t i = 0; i < 32; ++i) sha256_preimage[i] = static_cast<unsigned char>(0xA5 ^ (i * 17));
    const std::array<unsigned char, 32> bind{};
    const auto oracle = Ripemd160Oracle(sha256_preimage);

    std::array<unsigned char, 20> dig_bl{}, dig_unb{};
    const auto t0 = std::chrono::steady_clock::now();
    const auto bl = ProveRipemd160Stark(sha256_preimage, bind, dig_bl);
    const auto t1 = std::chrono::steady_clock::now();
    const auto unb = ProveRipemd160StarkUnblinded_TESTONLY(sha256_preimage, bind, dig_unb);
    BOOST_REQUIRE(!bl.empty() && !unb.empty());
    BOOST_CHECK_EQUAL(bl.size(), unb.size());
    BOOST_CHECK(dig_bl == oracle);
    BOOST_CHECK(dig_unb == oracle);

    const auto tv0 = std::chrono::steady_clock::now();
    BOOST_CHECK(VerifyRipemd160Stark(bl, oracle, bind));
    const auto tv1 = std::chrono::steady_clock::now();
    BOOST_CHECK(VerifyRipemd160Stark(unb, oracle, bind));

    // Journal privacy: the 32-byte private preimage MUST NOT appear in the serialized proof.
    auto contains_seq = [](const std::vector<unsigned char>& hay, std::span<const unsigned char> needle) {
        return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
    };
    BOOST_CHECK(!contains_seq(bl, sha256_preimage));

    // Negative 1: wrong expected digest rejects.
    {
        auto wrong_dig = oracle;
        wrong_dig[0] ^= 0x01;
        BOOST_CHECK(!VerifyRipemd160Stark(bl, wrong_dig, bind));
    }
    // Negative 2: wrong binding rejects.
    {
        auto wrong_bind = bind;
        wrong_bind[31] ^= 0x01;
        BOOST_CHECK(!VerifyRipemd160Stark(bl, oracle, wrong_bind));
    }
    // Negative 3: byte-flip in proof rejects.
    {
        auto bad = bl;
        bad[bad.size() / 2] ^= 0x01;
        BOOST_CHECK(!VerifyRipemd160Stark(bad, oracle, bind));
    }

    // Perfect-ZK rank + FRI randomizer check.
    Ripemd160OodQueryPoints bp, up;
    BOOST_REQUIRE(Ripemd160OodQueryPoints_TESTONLY(bl, bind, bp));
    BOOST_REQUIRE(Ripemd160OodQueryPoints_TESTONLY(unb, bind, up));
    BOOST_CHECK(!bp.delta.IsZero());
    for (const Fp& rv : up.rand_vals) BOOST_CHECK(rv.IsZero());
    size_t nz = 0;
    for (const Fp& rv : bp.rand_vals) if (!rv.IsZero()) ++nz;
    BOOST_CHECK_EQUAL(nz, bp.rand_vals.size());
    BOOST_CHECK(bp.fri_final_coeffs != up.fri_final_coeffs);

    const uint32_t N = RIPEMD160_TRACE_LENGTH;
    const uint32_t Bp1 = RIPEMD160_BLIND_DEGREE + 1;
    std::vector<Fp> S;
    auto add_u = [&](const Fp& p) {
        for (const Fp& e : S) if (e == p) return;
        S.push_back(p);
    };
    add_u(bp.z); add_u(bp.z_g);
    for (const Fp& x : bp.query_x) { add_u(x); add_u(x * bp.omega_trace); }
    BOOST_CHECK_LE(S.size(), static_cast<size_t>(Bp1));

    std::vector<std::vector<Fp>> M(S.size(), std::vector<Fp>(Bp1));
    for (size_t j = 0; j < S.size(); ++j) {
        const Fp zh = S[j].Pow(N) - Fp::One();
        BOOST_REQUIRE(!zh.IsZero());
        Fp pow = Fp::One();
        for (uint32_t k = 0; k < Bp1; ++k) { M[j][k] = zh * pow; pow = pow * S[j]; }
    }
    size_t rank = 0;
    for (uint32_t col = 0; col < Bp1 && rank < S.size(); ++col) {
        size_t piv = rank;
        while (piv < S.size() && M[piv][col].IsZero()) ++piv;
        if (piv == S.size()) continue;
        std::swap(M[rank], M[piv]);
        const Fp inv = M[rank][col].Inv();
        for (uint32_t c = col; c < Bp1; ++c) M[rank][c] = M[rank][c] * inv;
        for (size_t r = 0; r < S.size(); ++r) {
            if (r == rank || M[r][col].IsZero()) continue;
            const Fp fac = M[r][col];
            for (uint32_t c = col; c < Bp1; ++c) M[r][c] = M[r][c] - fac * M[rank][c];
        }
        ++rank;
    }
    BOOST_CHECK_EQUAL(rank, S.size());

    const double prove_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double verify_ms = std::chrono::duration<double, std::milli>(tv1 - tv0).count();
    BOOST_TEST_MESSAGE("RIPEMD-160 STARK perfect-ZK: N=" << N << " W=" << RIPEMD160_NUM_COLUMNS
                       << " |S|=" << S.size() << " rank=" << rank << "/" << S.size()
                       << " proof_bytes=" << bl.size() << " prove=" << prove_ms << "ms verify=" << verify_ms << "ms");
}

BOOST_AUTO_TEST_SUITE_END()
