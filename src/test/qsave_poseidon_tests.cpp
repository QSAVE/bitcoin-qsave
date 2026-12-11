// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: known-answer tests for the Poseidon permutation/sponge and a PROVENANCE
// test that re-derives every round constant and MDS entry from the published
// nothing-up-my-sleeve seed. The derivation here uses CSHA256
// directly and never reads ROUND_CONSTANTS_RAW/MDS_MATRIX_RAW, so it independently
// proves the in-tree constants are exactly the documented seed output. The KAT
// vectors are produced by tools/gen_poseidon_constants.py (an independent Python
// reference) — any silent change to the constants, round schedule, S-box, MDS, or
// sponge domain separation breaks these tests.

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/poseidon.h>
#include <consensus/qsave/stark/stark_common.h>

#include <crypto/sha256.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

using QSAVE::stark::Fp;

BOOST_AUTO_TEST_SUITE(qsave_poseidon_tests)

namespace {
//! fe(tag, i) = LE64( SHA256(seed || tag || LE32(i))[0:8] ) mod p — the documented
//! Poseidon constant-derivation primitive (tools/gen_poseidon_constants.py).
uint64_t Fe(const std::string& tag, uint32_t i)
{
    static const std::string seed =
        "Bitcoin_OP_ZKSTARKVERIFY_Poseidon_Goldilocks_w12_alpha7";
    std::vector<unsigned char> msg(seed.begin(), seed.end());
    msg.insert(msg.end(), tag.begin(), tag.end());
    const unsigned char le[4] = {
        static_cast<unsigned char>(i & 0xff), static_cast<unsigned char>((i >> 8) & 0xff),
        static_cast<unsigned char>((i >> 16) & 0xff), static_cast<unsigned char>((i >> 24) & 0xff)};
    msg.insert(msg.end(), le, le + 4);
    unsigned char h[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(msg.data(), msg.size()).Finalize(h);
    uint64_t v = 0;
    for (int b = 0; b < 8; ++b) v |= static_cast<uint64_t>(h[b]) << (8 * b);
    return v % Fp::MODULUS;
}
} // namespace

//! PROVENANCE: every hardcoded round constant equals the seed derivation. This
//! re-derives via CSHA256 and never reads ROUND_CONSTANTS_RAW for the expected
//! value, so it is an independent check.
BOOST_AUTO_TEST_CASE(round_constants_derive_from_seed)
{
    for (uint32_t i = 0; i < QSAVE::stark::POSEIDON_TOTAL_ROUNDS * QSAVE::stark::POSEIDON_WIDTH; ++i) {
        BOOST_CHECK_EQUAL(QSAVE::stark::ROUND_CONSTANTS_RAW[i], Fe("rc", i));
    }
}

//! PROVENANCE: the MDS matrix is the Cauchy matrix M[i][j] = (x[i]-y[j])^{-1} over
//! the seed-derived x[i], y[j]; and x/y are distinct (the Cauchy/MDS precondition).
BOOST_AUTO_TEST_CASE(mds_matrix_derives_from_seed)
{
    constexpr int W = QSAVE::stark::POSEIDON_WIDTH;
    std::array<uint64_t, W> x{}, y{};
    for (int i = 0; i < W; ++i) x[i] = Fe("mds", i);
    for (int j = 0; j < W; ++j) y[j] = Fe("mds", W + j);
    // Distinctness (MDS validity precondition).
    for (int a = 0; a < W; ++a)
        for (int b = 0; b < W; ++b) {
            if (a != b) {
                BOOST_CHECK(x[a] != x[b]);
                BOOST_CHECK(y[a] != y[b]);
            }
            BOOST_CHECK(x[a] != y[b]);
        }
    for (int i = 0; i < W; ++i) {
        for (int j = 0; j < W; ++j) {
            const Fp m = (Fp::FromRaw(x[i]) - Fp::FromRaw(y[j])).Inv();
            BOOST_CHECK_EQUAL(QSAVE::stark::MDS_MATRIX_RAW[i * W + j], m.m_val);
        }
    }
}

//! KAT: pin PoseidonHash / PoseidonMerkleHash to the independent Python reference
//! (tools/gen_poseidon_constants.py). Catches any change to the permutation,
//! schedule, S-box, MDS application order, or the length-domain-separation.
BOOST_AUTO_TEST_CASE(poseidon_known_answer_vectors)
{
    auto eq = [](const std::array<Fp, QSAVE::stark::POSEIDON_CAPACITY>& got,
                 const std::array<uint64_t, 4>& want) {
        for (int i = 0; i < QSAVE::stark::POSEIDON_CAPACITY; ++i) BOOST_CHECK_EQUAL(got[i].m_val, want[i]);
    };

    const std::array<Fp, 4> in4{Fp(1), Fp(2), Fp(3), Fp(4)};
    eq(QSAVE::stark::PoseidonHash(in4.data(), 4),
       {0xbf791637536d9d20ULL, 0x2887f6b6990112caULL, 0xa8004b2b8a88e38dULL, 0x7fba03d31ddbfab3ULL});

    eq(QSAVE::stark::PoseidonHash(nullptr, 0),
       {0xd27cce566a150d23ULL, 0xdeb480dedab6417fULL, 0xce1d4e008062a8e5ULL, 0x7c11069abcbd79f6ULL});

    const std::array<Fp, 4> l{Fp(1), Fp(2), Fp(3), Fp(4)};
    const std::array<Fp, 4> r{Fp(5), Fp(6), Fp(7), Fp(8)};
    eq(QSAVE::stark::PoseidonMerkleHash(l, r),
       {0x33950c6d8919c406ULL, 0x5e6d6bdba87bcda6ULL, 0xb6cf63a3c9ffe545ULL, 0xb9263a731b8f7ff7ULL});
}

// ===========================================================================
// TraceHashV2 = QSAVE-Poseidon-C12.
// KAT vectors below are pinned by the independent Python reference:
//   python3 tools/gen_poseidon_constants.py --emit-trace-hash-v2-kats
// and re-checked by the second reimplementation in tools/qsave_compute_vectors.py.
// ===========================================================================

using QSAVE::stark::BlockTag;
using QSAVE::stark::TraceHashV2;

namespace {
//! Pin a TraceHashV2 digest against a Python-reference 4-word vector.
void CheckDigest(const std::array<Fp, 4>& got, const std::array<uint64_t, 4>& want)
{
    for (int i = 0; i < 4; ++i) BOOST_CHECK_EQUAL(got[i].m_val, want[i]);
}

//! Build a width-12 state with `vals` in cols 0.. and zeros elsewhere.
std::array<Fp, QSAVE::stark::POSEIDON_WIDTH> Pad12(std::initializer_list<uint64_t> vals)
{
    std::array<Fp, QSAVE::stark::POSEIDON_WIDTH> st{};
    int i = 0;
    for (uint64_t v : vals) st[i++] = Fp(v);
    return st;
}
} // namespace

//! KAT: the five statement-block layouts (CX/KEY/OUT_COMMIT/AMOUNT/BINDING) plus
//! the empty and single-field inputs, pinned to the Python reference.
BOOST_AUTO_TEST_CASE(trace_hash_v2_known_answer_vectors)
{
    CheckDigest(TraceHashV2(Pad12({}), BlockTag::CX, 4),
                {0x9717c42cd063dae7ULL, 0xd7dbdd6e868f8028ULL, 0xd80f4dc3c2bf6767ULL, 0x25a77dec96dd0a3fULL});
    CheckDigest(TraceHashV2(Pad12({1}), BlockTag::CX, 4),
                {0xceac11fc13e3c85bULL, 0xc2d2f19997b7e458ULL, 0x21addb16692c06c1ULL, 0xc7cd034d0c36ff52ULL});
    CheckDigest(TraceHashV2(Pad12({1, 2, 3, 4}), BlockTag::CX, 4),
                {0xd8fab1c82c1015aaULL, 0x70b111b6f59aab23ULL, 0xb133b81b32357ecfULL, 0x604ee5e986c8cb51ULL});
    CheckDigest(TraceHashV2(Pad12({1, 2, 3, 4, 5, 6, 7, 8}), BlockTag::KEY, 8),
                {0xae9ceba723508254ULL, 0x21f86e4712087430ULL, 0x835d6e87419808e7ULL, 0x30e6c8532651b80dULL});
    CheckDigest(TraceHashV2(Pad12({1, 2, 3, 4, 5, 6, 7, 8, 9}), BlockTag::OUT_COMMIT, 9),
                {0xe8cb4b836d68259fULL, 0x913dd3f61c5eee0dULL, 0xaceedd4f7151e595ULL, 0x65a9904a7234877fULL});
    CheckDigest(TraceHashV2(Pad12({1, 2, 3, 4, 5}), BlockTag::AMOUNT, 5),
                {0x570219c1700622b7ULL, 0xda12fa75c6e977d0ULL, 0xecd50b2be5093434ULL, 0xff523d7ae951866fULL});
    // 3-claim BINDING: all 12 columns carry input — col 11 holds BOTH the last
    // amount-commit word AND the additive tag (the reason the tag rule is +=).
    CheckDigest(TraceHashV2(Pad12({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}), BlockTag::BINDING, 12),
                {0xe4c5e8dcde139b35ULL, 0xfff67f871c39fbc0ULL, 0xa72b499bdecbf389ULL, 0x3860d2ad7b261120ULL});
}

//! The all-zero input must not map to the all-zero digest (v0x06 TraceHash maps
//! 0 -> 0 because it has no round constants; V2 must not).
BOOST_AUTO_TEST_CASE(trace_hash_v2_zero_input_nonzero)
{
    const auto d = TraceHashV2(Pad12({}), BlockTag::CX, 4);
    bool any_nonzero = false;
    for (int i = 0; i < 4; ++i) any_nonzero |= !d[i].IsZero();
    BOOST_CHECK(any_nonzero);
    // v0x06 negative control: TraceHash(0) == 0 — the weakness V2 closes.
    // [Delete this v06 block together with TraceHash.]
    const auto d06 = QSAVE::stark::TraceHash(Pad12({}));
    for (int i = 0; i < 4; ++i) BOOST_CHECK(d06[i].IsZero());
}

//! Tag-collision negatives: one pre-tag state under three (tag, input_len)
//! combos collides to ONE digest under v0x06 TraceHash and MUST be pairwise
//! distinct under TraceHashV2. All four digests pinned.
BOOST_AUTO_TEST_CASE(trace_hash_v2_cross_tag_distinctness)
{
    const auto s = Pad12({1, 2, 3, 4});
    const auto a = TraceHashV2(s, BlockTag::CX, 4);
    const auto b = TraceHashV2(s, BlockTag::BINDING, 4);   // same len, different tag
    const auto k = TraceHashV2(s, BlockTag::KEY, 8);       // different len (zero-padded)
    CheckDigest(a, {0xd8fab1c82c1015aaULL, 0x70b111b6f59aab23ULL, 0xb133b81b32357ecfULL, 0x604ee5e986c8cb51ULL});
    CheckDigest(b, {0x26b1d2aa9eafd51dULL, 0x303bba99c737256bULL, 0xd85be688407f8b9cULL, 0xe21f769531043e81ULL});
    CheckDigest(k, {0x27847b47fe30d56eULL, 0xeac81cfd6bf8b5f6ULL, 0x593facc1ec2e94b0ULL, 0xe85e3581694d75ecULL});
    bool ab = false, ak = false, bk = false;
    for (int i = 0; i < 4; ++i) {
        ab |= (a[i] != b[i]);
        ak |= (a[i] != k[i]);
        bk |= (b[i] != k[i]);
    }
    BOOST_CHECK(ab);
    BOOST_CHECK(ak);
    BOOST_CHECK(bk);
    // v0x06 negative control: TraceHash cannot see the tag/len at all — the
    // shared digest all three V2 inputs collide to under v06, pinned.
    // [Delete this v06 block together with TraceHash.]
    CheckDigest(QSAVE::stark::TraceHash(s),
                {0xc0bf5901c1df4cf9ULL, 0x18e5d26657f8d5d3ULL, 0x36c546986c6d94c3ULL, 0xc2e0994f66eec176ULL});
}

//! Equivariance-DEAD: for c a PRIMITIVE 6th root of unity, the v0x06
//! constant-free TraceHash satisfies TraceHash(c*x) == c*TraceHash(x)
//! ((c*s)^7 = c^7*s^7 = c*s^7 since c^6 = 1, and the MDS is linear). The ARC
//! round constants in TraceHashV2 MUST kill that symmetry. Both sides pinned.
BOOST_AUTO_TEST_CASE(trace_hash_v2_equivariance_dead)
{
    // c = 7^((p-1)/6) mod p, 7 = Fp::GENERATOR (pinned; order re-verified here).
    const Fp c = Fp::FromRaw(0xfffffffe00000002ULL);
    const Fp c2 = c * c;
    const Fp c3 = c2 * c;
    const Fp c6 = c3 * c3;
    BOOST_CHECK(c6 == Fp::One());   // c^6 = 1
    BOOST_CHECK(c2 != Fp::One());   // order does not divide 2
    BOOST_CHECK(c3 != Fp::One());   // order does not divide 3 => order exactly 6
    const auto x = Pad12({1, 2, 3, 4});
    std::array<Fp, QSAVE::stark::POSEIDON_WIDTH> cx;
    for (int i = 0; i < QSAVE::stark::POSEIDON_WIDTH; ++i) cx[i] = c * x[i];
    // v0x06 positive control: TraceHash IS c-equivariant (the weakness V2 closes).
    // [Delete this v06 block together with TraceHash.]
    const auto v06_scaled = QSAVE::stark::TraceHash(cx);
    const auto v06_plain = QSAVE::stark::TraceHash(x);
    for (int i = 0; i < 4; ++i) BOOST_CHECK(v06_scaled[i] == c * v06_plain[i]);
    // TraceHashV2(c*x) != c*TraceHashV2(x): both sides pinned, then compared.
    const auto lhs = TraceHashV2(cx, BlockTag::CX, 4);
    const auto rhs_base = TraceHashV2(x, BlockTag::CX, 4);
    std::array<Fp, 4> rhs;
    for (int i = 0; i < 4; ++i) rhs[i] = c * rhs_base[i];
    CheckDigest(lhs, {0x17b5d9f26d94cf04ULL, 0xc8ef647f2be22cddULL, 0x8458a254c322124fULL, 0x128fc8c8882e2560ULL});
    CheckDigest(rhs, {0xd3efea56050ac773ULL, 0x0a6554dd664bbcdaULL, 0xcdca8130e36936ebULL, 0x793734aee717b13bULL});
    bool any_diff = false;
    for (int i = 0; i < 4; ++i) any_diff |= (lhs[i] != rhs[i]);
    BOOST_CHECK(any_diff);
}

// ===========================================================================
// v0x07 periodic RC/selector polynomials + shared transition evaluator
// Locks: helper values match the
// byte-frozen PoseidonPermute schedule; the point-evaluation form reproduces
// the row-indexed form on EVERY trace row for N in {256, 512} (the
// one-coefficient-set lemma); the shared evaluator vanishes exactly on honest
// round transitions and detects corruption at full AND partial rounds.
// ===========================================================================

namespace {

//! Apply exactly one PoseidonPermute round (ARC-all, then S-box per the
//! full/partial schedule, then MDS) — a test-local re-derivation of the
//! poseidon.h round loop, used to exercise the evaluator round-by-round. Its
//! equivalence to the frozen whole permutation is asserted below, so it
//! cannot drift silently. // QSAVE
void ApplyPoseidonRound(std::array<Fp, QSAVE::stark::POSEIDON_WIDTH>& st, int round)
{
    static const auto rc = QSAVE::stark::LoadRoundConstants();
    static const auto mds = QSAVE::stark::LoadMDSMatrix();
    for (int i = 0; i < QSAVE::stark::POSEIDON_WIDTH; i++) {
        st[i] = st[i] + rc[round * QSAVE::stark::POSEIDON_WIDTH + i];
    }
    const bool full = round < QSAVE::stark::POSEIDON_HALF_FULL ||
                      round >= QSAVE::stark::POSEIDON_HALF_FULL + QSAVE::stark::POSEIDON_PARTIAL_ROUNDS;
    if (full) {
        for (int i = 0; i < QSAVE::stark::POSEIDON_WIDTH; i++) st[i] = st[i].PowSeven();
    } else {
        st[0] = st[0].PowSeven();
    }
    QSAVE::stark::ApplyMDS(st, mds);
}

} // namespace

BOOST_AUTO_TEST_CASE(v07_periodic_rc_and_selector_polynomials)
{
    using QSAVE::stark::EvaluatePeriodicRC;
    using QSAVE::stark::EvaluatePeriodicSelector;
    using QSAVE::stark::PeriodicFullRoundSelector;
    using QSAVE::stark::PeriodicRoundConstant;
    constexpr int W = QSAVE::stark::POSEIDON_WIDTH;

    // Row-indexed form: rows 0..29 return the raw byte-frozen schedule
    // constants (all 360 values); rows 30/31 zero.
    for (uint32_t r = 0; r < 30; r++) {
        for (uint32_t c = 0; c < static_cast<uint32_t>(W); c++) {
            BOOST_CHECK_EQUAL(PeriodicRoundConstant(r, c).m_val,
                              QSAVE::stark::ROUND_CONSTANTS_RAW[r * W + c]);
        }
    }
    for (uint32_t r = 30; r < 32; r++) {
        for (uint32_t c = 0; c < static_cast<uint32_t>(W); c++) {
            BOOST_CHECK(PeriodicRoundConstant(r, c).IsZero());
        }
    }
    // Selector: 1 on {0..3, 26..29}, 0 on {4..25, 30, 31}.
    for (uint32_t r = 0; r < 32; r++) {
        const bool full = r < 4 || (r >= 26 && r < 30);
        BOOST_CHECK_EQUAL(PeriodicFullRoundSelector(r).m_val, full ? 1u : 0u);
    }

    // Point-evaluation form reproduces the row-indexed form on EVERY trace
    // row of both accepted v0x07 geometries
    // (all rows, not a sample).
    for (uint32_t n : {256u, 512u}) {
        const Fp omega = Fp::RootOfUnity(n);
        for (uint32_t i = 0; i < n; i++) {
            const Fp x = omega.Pow(i);
            BOOST_CHECK(EvaluatePeriodicSelector(x, n) == PeriodicFullRoundSelector(i % 32));
            for (uint32_t c = 0; c < static_cast<uint32_t>(W); c++) {
                BOOST_CHECK(EvaluatePeriodicRC(c, x, n) == PeriodicRoundConstant(i % 32, c));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(v07_transition_evaluator_matches_poseidon_permute)
{
    using QSAVE::stark::EvaluateV07TransitionConstraints;
    constexpr int W = QSAVE::stark::POSEIDON_WIDTH;
    constexpr uint32_t N = 256;
    const Fp omega = Fp::RootOfUnity(N);

    // Deterministic non-trivial start state.
    std::array<Fp, W> state{};
    for (int i = 0; i < W; i++) state[i] = Fp(static_cast<uint64_t>(1000003) * (i + 1) + 17);

    // Sanity: 30 single rounds == one PoseidonPermute (guards the test-local
    // round stepper against drift from the frozen permutation).
    {
        std::array<Fp, W> whole = state;
        QSAVE::stark::PoseidonPermute(whole);
        std::array<Fp, W> stepped = state;
        for (int r = 0; r < QSAVE::stark::POSEIDON_TOTAL_ROUNDS; r++) ApplyPoseidonRound(stepped, r);
        BOOST_CHECK(whole == stepped);
    }

    // Honest transitions vanish at every constrained row 0..29 of block 0
    // (x = omega^r), full and partial rounds alike — all 12 outputs zero.
    std::array<Fp, W> cur = state;
    for (int r = 0; r < QSAVE::stark::POSEIDON_TOTAL_ROUNDS; r++) {
        std::array<Fp, W> next = cur;
        ApplyPoseidonRound(next, r);
        const auto out = EvaluateV07TransitionConstraints(cur, next, omega.Pow(static_cast<uint32_t>(r)), N);
        for (int k = 0; k < W; k++) BOOST_CHECK(out[k].IsZero());
        cur = next;
    }

    // A corrupted next-row cell is detected at a full round (r=0) and at a
    // partial round (r=10): out[5] shifts by exactly +1, so it is non-zero.
    for (int r : {0, 10}) {
        std::array<Fp, W> cur2 = state;
        for (int i = 0; i < r; i++) ApplyPoseidonRound(cur2, i);
        std::array<Fp, W> next2 = cur2;
        ApplyPoseidonRound(next2, r);
        next2[5] = next2[5] + Fp::One();
        const auto out = EvaluateV07TransitionConstraints(cur2, next2, omega.Pow(static_cast<uint32_t>(r)), N);
        bool any_nonzero = false;
        for (int k = 0; k < W; k++) any_nonzero = any_nonzero || !out[k].IsZero();
        BOOST_CHECK(any_nonzero);
    }
}

BOOST_AUTO_TEST_SUITE_END()
