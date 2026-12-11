// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: complete-formula secp256k1 k*G tests.
//
// (1) Locks the RCB complete formulas against libsecp256k1 (G, 2G, 3G, and
//     several priv->pub pairs incl. the BIP32-fixture keys, all out-of-circuit).
// (2) DEMONSTRATES the ±G completeness gap is CLOSED: every edge case the
//     affine ladder (secp_air) cannot handle — P+P (equal x), P+(-P)=O (infinity), P+O,
//     O+O — is computed correctly by the single branchless complete formula,
//     and the affine PointAdd is shown to FAIL on exactly the case the complete add
//     succeeds on.
// (3) Reports the measurement / cost projection: the complete-formula k*G AIR shape, the composed-trace shape, and
//     the segment alternative — env-gated print always on for the projection.

#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <consensus/qsave/seedproof/secp_air.h>
#include <consensus/qsave/seedproof/statement.h>

#include <key.h>
#include <pubkey.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <sys/resource.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::eccomplete;
using QSAVE::seedproof::secpspike::AffinePoint;
using QSAVE::seedproof::secpspike::U256;
using QSAVE::seedproof::secpspike::SecpGenerator;
using QSAVE::seedproof::secpspike::PointDouble;
using QSAVE::seedproof::secpspike::PointAdd;
using QSAVE::seedproof::secpspike::AddModP;
using QSAVE::seedproof::secpspike::SubModP;
using QSAVE::seedproof::secpspike::U256ToBytesBE;
using QSAVE::seedproof::secpspike::U256FromBytesBE;

BOOST_FIXTURE_TEST_SUITE(qsave_ec_complete_air_tests, BasicTestingSetup)

namespace {

//! Uncompressed pubkey coordinates (x||y, 64 big-endian bytes) of a raw private
//! key via libsecp256k1 — the independent ground truth.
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
    for (size_t i = 0; i < 32; ++i)
        k[i] = static_cast<unsigned char>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
    return k;
}

void CheckCoords(const AffinePoint& p, const std::array<unsigned char, 64>& expect)
{
    unsigned char got[64];
    U256ToBytesBE(p.x, got);
    U256ToBytesBE(p.y, got + 32);
    BOOST_CHECK(std::memcmp(got, expect.data(), 64) == 0);
}

AffinePoint Negate(const AffinePoint& p)
{
    return AffinePoint{p.x, SubModP(U256{{0, 0, 0, 0}}, p.y)}; // (x, p256 - y)
}

// BIP32 TV1 (seed 000102..0f): the master private key I_L and the hardened
// child key k_i (m/0') — reused here as valid < n scalars for priv->pub locks.
constexpr const char* kMasterIL = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
constexpr const char* kChildKi = "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea";

// ---- ZK-hiding linear algebra over Fp (ported from qsave_hkdf_air_tests) ----
using Fp = QSAVE::stark::Fp;

size_t GaussRank(std::vector<std::vector<Fp>> M)
{
    const size_t rows = M.size(), cols = M.empty() ? 0 : M[0].size();
    size_t rank = 0;
    for (size_t c = 0; c < cols && rank < rows; ++c) {
        size_t piv = rows;
        for (size_t r = rank; r < rows; ++r) if (!M[r][c].IsZero()) { piv = r; break; }
        if (piv == rows) continue;
        std::swap(M[piv], M[rank]);
        const Fp inv = M[rank][c].Inv();
        for (size_t j = c; j < cols; ++j) M[rank][j] = M[rank][j] * inv;
        for (size_t r = 0; r < rows; ++r) {
            if (r == rank || M[r][c].IsZero()) continue;
            const Fp f = M[r][c];
            for (size_t j = c; j < cols; ++j) M[r][j] = M[r][j] - f * M[rank][j];
        }
        ++rank;
    }
    return rank;
}

Fp LagrangeAt(Fp gr, Fp xn_minus_1, Fp n_inv, Fp x) { return gr * xn_minus_1 * n_inv * (x - gr).Inv(); }

bool GaussSolve(std::vector<std::vector<Fp>> A, std::vector<Fp> b, std::vector<Fp>& out)
{
    const size_t n = b.size();
    for (size_t c = 0; c < n; ++c) {
        size_t piv = n;
        for (size_t r = c; r < n; ++r) if (!A[r][c].IsZero()) { piv = r; break; }
        if (piv == n) return false;
        std::swap(A[piv], A[c]); std::swap(b[piv], b[c]);
        const Fp inv = A[c][c].Inv();
        for (size_t j = c; j < n; ++j) A[c][j] = A[c][j] * inv;
        b[c] = b[c] * inv;
        for (size_t r = 0; r < n; ++r) {
            if (r == c || A[r][c].IsZero()) continue;
            const Fp f = A[r][c];
            for (size_t j = c; j < n; ++j) A[r][j] = A[r][j] - f * A[c][j];
            b[r] = b[r] - f * b[c];
        }
    }
    out = b;
    return true;
}

// The k-recovery attack on ONE proof: the KG_COL_BIT column is zero except at the
// nbits ladder role-31 rows (rows s*32+31), where it holds k's bit for step s. So
// under the (un-blinded) degree-<N model, opening(x_i) = sum_s bit_s*L_{s*32+31}(x_i)
// is a linear system in nbits unknowns solvable from the 29 openings.
bool RecoverKgBits(const std::vector<unsigned char>& blob, const std::vector<unsigned char>& bind,
                   uint32_t nbits, std::vector<Fp>& recovered, bool& consistent)
{
    QSAVE::seedproof::eccomplete::KgStarkProof proof;
    if (!QSAVE::seedproof::eccomplete::DeserializeKgProof(blob, proof)) return false;
    QSAVE::seedproof::eccomplete::KgOodQueryPoints pts;
    if (!QSAVE::seedproof::eccomplete::KgOodQueryPoints_TESTONLY(proof, bind, pts)) return false;
    const uint32_t N = (nbits + 1) * 32;
    const uint32_t col_bit = QSAVE::seedproof::eccomplete::GetKgAirShape().banks * 16;
    const Fp g = Fp::RootOfUnity(N);
    const Fp n_inv = Fp(static_cast<uint64_t>(N)).Inv();
    std::vector<Fp> xs, ys;
    xs.push_back(pts.z);   ys.push_back(proof.ood_trace_evals[0][col_bit]);
    xs.push_back(pts.z_g); ys.push_back(proof.ood_trace_evals[1][col_bit]);
    for (size_t q = 0; q < pts.query_x.size(); ++q) { xs.push_back(pts.query_x[q]); ys.push_back(proof.queries[q].trace_values[col_bit]); }
    const uint32_t nunk = nbits;
    if (xs.size() < static_cast<size_t>(nunk) + 2) return false;
    std::vector<Fp> grow(nunk);
    for (uint32_t s = 0; s < nunk; ++s) grow[s] = g.Pow(static_cast<uint64_t>(s) * 32 + 31);
    std::vector<Fp> xn1(xs.size());
    for (size_t i = 0; i < xs.size(); ++i) xn1[i] = xs[i].Pow(N) - Fp::One();
    std::vector<std::vector<Fp>> A(nunk, std::vector<Fp>(nunk));
    std::vector<Fp> b(nunk);
    for (uint32_t i = 0; i < nunk; ++i) { for (uint32_t j = 0; j < nunk; ++j) A[i][j] = LagrangeAt(grow[j], xn1[i], n_inv, xs[i]); b[i] = ys[i]; }
    std::vector<Fp> u;
    if (!GaussSolve(A, b, u)) return false;
    recovered = u;
    consistent = true;
    for (size_t i = nunk; i < xs.size(); ++i) {
        Fp acc = Fp::Zero();
        for (uint32_t j = 0; j < nunk; ++j) acc = acc + u[j] * LagrangeAt(grow[j], xn1[i], n_inv, xs[i]);
        if (acc != ys[i]) consistent = false;
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// The complete formulas reproduce G, 2G, 3G and independent priv->pub pairs,
// locked against libsecp256k1 (never in-circuit).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(complete_formulas_lock_known_vectors)
{
    const AffinePoint g = SecpGenerator();
    CheckCoords(g, PubkeyCoords(ScalarFromU64(1)));

    // 2G via CompleteDouble.
    AffinePoint g2;
    BOOST_REQUIRE(ToAffine(CompleteDouble(ToProjective(g)), g2));
    CheckCoords(g2, PubkeyCoords(ScalarFromU64(2)));

    // 3G = G + 2G via CompleteAdd.
    AffinePoint g3;
    BOOST_REQUIRE(ToAffine(CompleteAdd(ToProjective(g), ToProjective(g2)), g3));
    CheckCoords(g3, PubkeyCoords(ScalarFromU64(3)));

    // ScalarMulG for several scalars incl. the two BIP32-fixture keys.
    for (const auto& k : {ScalarFromU64(1), ScalarFromU64(2), ScalarFromU64(3),
                          ScalarFromU64(0x1122334455667788ULL),
                          ScalarFromHex(kMasterIL), ScalarFromHex(kChildKi)}) {
        AffinePoint p;
        BOOST_REQUIRE(ScalarMulG(k, p));
        CheckCoords(p, PubkeyCoords(k));
    }
}

// ---------------------------------------------------------------------------
// THE MAKE-OR-BREAK: the ±G completeness gap is CLOSED. Every edge case the
// affine always-add ladder cannot handle is correct under the single branchless
// complete formula, and the affine PointAdd is shown to FAIL exactly where the
// complete add succeeds.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(complete_formulas_close_the_pm_g_gap)
{
    const AffinePoint g = SecpGenerator();
    const AffinePoint g2 = PointDouble(g);
    const ProjPoint G = ToProjective(g);
    const ProjPoint O = ProjInfinity();

    // (a) P + P (equal x) — the affine ladder's PointAdd REJECTS this (the gap); the
    //     complete add computes 2G. This is the gap and its closure, side by side.
    {
        AffinePoint dummy;
        BOOST_CHECK(!PointAdd(g, g, dummy)); // affine ladder: equal x -> false (unprovable)
        AffinePoint sum;
        BOOST_REQUIRE(ToAffine(CompleteAdd(G, G), sum)); // complete: 2G, no exception
        CheckCoords(sum, PubkeyCoords(ScalarFromU64(2)));
    }

    // (b) P + (-P) = O — the point at infinity, which affine coordinates cannot
    //     even represent; the complete add returns O = (0:1:0).
    {
        const ProjPoint negG = ToProjective(Negate(g));
        const ProjPoint r = CompleteAdd(G, negG);
        BOOST_CHECK(IsInfinity(r));
        AffinePoint none;
        BOOST_CHECK(!ToAffine(r, none)); // O has no affine representative
    }

    // (c) identity: P + O = P, O + P = P, O + O = O, and double(O) = O.
    {
        AffinePoint r;
        BOOST_REQUIRE(ToAffine(CompleteAdd(G, O), r)); CheckCoords(r, PubkeyCoords(ScalarFromU64(1)));
        BOOST_REQUIRE(ToAffine(CompleteAdd(O, G), r)); CheckCoords(r, PubkeyCoords(ScalarFromU64(1)));
        BOOST_CHECK(IsInfinity(CompleteAdd(O, O)));
        BOOST_CHECK(IsInfinity(CompleteDouble(O)));
    }

    // (d) G + 2G = 3G under the complete add (a generic, distinct-x case) — same
    //     formula, no branch selected.
    {
        AffinePoint r;
        BOOST_REQUIRE(ToAffine(CompleteAdd(G, ToProjective(g2)), r));
        CheckCoords(r, PubkeyCoords(ScalarFromU64(3)));
    }

    // (e) end to end: the complete double-and-add passes THROUGH G (a ±G value)
    //     right after every scalar's leading 1-bit, yet computes k*G for ALL
    //     scalars — including k=1, whose accumulator IS G. The affine ladder would hit
    //     the inverse-of-zero at such a step.
    {
        AffinePoint p1;
        BOOST_REQUIRE(ScalarMulG(ScalarFromU64(1), p1)); // acc == G at the end
        CheckCoords(p1, PubkeyCoords(ScalarFromU64(1)));
        // n-1 (largest valid scalar): (n-1)*G = -G. Full 256-bit ladder, no exc.
        const auto knm1 = ScalarFromHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");
        AffinePoint pm1;
        BOOST_REQUIRE(ScalarMulG(knm1, pm1));
        CheckCoords(pm1, PubkeyCoords(knm1));
    }
}

// ---------------------------------------------------------------------------
// Projective equality respects the class (λX:λY:λZ) ~ (X:Y:Z).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(projective_class_equality)
{
    const AffinePoint g = SecpGenerator();
    const ProjPoint G = ToProjective(g);
    // Scale G by 7 in each coordinate -> same class.
    const U256 s{{7, 0, 0, 0}};
    ProjPoint Gs{QSAVE::seedproof::secpspike::MulModP(G.X, s),
                 QSAVE::seedproof::secpspike::MulModP(G.Y, s),
                 QSAVE::seedproof::secpspike::MulModP(G.Z, s)};
    BOOST_CHECK(ProjEqual(G, Gs));
    // 2G (a doubling output, Z != 1) equals its affine lift.
    const ProjPoint twoG = CompleteDouble(G);
    AffinePoint a2;
    BOOST_REQUIRE(ToAffine(twoG, a2));
    BOOST_CHECK(ProjEqual(twoG, ToProjective(a2)));
    BOOST_CHECK(!ProjEqual(G, twoG));
}

// ---------------------------------------------------------------------------
// The RCB step arithmetizes into in-range non-native chains. Validates
// that one complete double-and-add step (double Alg 9 + add Alg 7) decomposes
// into exactly 20 mult chains AND that every chain closes with an in-range q'
// (17 limbs, top < 16) and carries (|c| < 2^23) — i.e. is realizable in the affine-ladder AIR's
// STARK-verified chain gadget with identical soundness. Also audits the
// ±G-hitting step (acc == G), evidencing "±G provable in the AIR" inheritance.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(rcb_step_arithmetizes_in_range)
{
    const AffinePoint g = SecpGenerator();
    const AffinePoint g2 = PointDouble(g);

    // Generic step: 2*(2G) + G.
    for (bool bit : {false, true}) {
        const RcbChainAudit a = AuditRcbStep(g2, bit);
        BOOST_CHECK_EQUAL(a.num_chains, 20u);
        BOOST_CHECK_EQUAL(a.double_chains, 8u);
        BOOST_CHECK_EQUAL(a.add_chains, 12u);
        BOOST_CHECK(a.all_close);          // every chain divides p256 exactly, in range
        BOOST_CHECK_LT(a.max_q_top_limb, 16u);
        BOOST_CHECK_LT(a.max_abs_carry, (int64_t{1} << 23));
    }

    // ±G-hitting step: accumulator == G (the exact case the affine ladder's ADD-inverse
    // cannot handle). The complete-formula chains still close in range -> the
    // ±G step is PROVABLE in the AIR (not merely not-false-accepted).
    {
        const RcbChainAudit a = AuditRcbStep(g, /*bit=*/true);
        BOOST_CHECK_EQUAL(a.num_chains, 20u);
        BOOST_CHECK(a.all_close);
        BOOST_CHECK_LT(a.max_q_top_limb, 16u);
        BOOST_CHECK_LT(a.max_abs_carry, (int64_t{1} << 23));
    }
}

// ---------------------------------------------------------------------------
// Measurement / cost projection, composed versus segment,
// with the per-step chain count AUDITED (20) rather than assumed.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(measurement_projection)
{
    const EcCompleteProjection p = GetEcCompleteProjection();
    BOOST_CHECK_EQUAL(p.chains_per_step, 20u);      // 12 add + 8 double
    BOOST_CHECK_EQUAL(p.rows, 8192u);
    BOOST_CHECK_EQUAL(p.columns, 948u);
    BOOST_TEST_MESSAGE(
        "complete-formula k*G measurement (per-step chain count AUDITED = 20; shape from the affine-ladder AIR baseline):"
        << "\n  per-step chains        : " << p.chains_per_step
        << " (add " << p.add_chains << " + double " << p.double_chains
        << "), rows/step " << p.rows_per_step
        << "\n  complete k*G AIR       : cols=" << p.columns
        << " rows=" << p.rows << " cells=" << p.cells
        << " proof~=" << p.proof_bytes << "B prove~=" << p.prove_seconds << "s"
        << "\n  affine-ladder baseline : cols=" << p.a5_columns
        << " rows=" << p.a5_rows << " proof=" << p.a5_proof_bytes
        << "B prove=" << p.a5_prove_seconds << "s"
        << "\n  COMPOSED (k*G + CKD)   : cols=" << p.composed_columns
        << " rows=" << p.composed_rows << " cells=" << p.composed_cells
        << " proof~=" << p.composed_proof_bytes << "B"
        << "\n  SEGMENT alternative    : CKD " << p.segment_ckd_proof_bytes
        << "B + k*G " << p.segment_kg_proof_bytes
        << "B = " << p.segment_total_bytes << "B (2 linked proofs)");
}

// ---------------------------------------------------------------------------
// STARK pass — EXACT serialized proof size for the AS-BUILT 1482-column k*G AIR
// (the number that replaces the ~388,645 B / 948-col PROJECTION with the real
// figure). Computed from the fixed STK2 serialization (byte-exact), not a run.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_stark_proof_size_exact)
{
    // k*G trace = (nbits+1) 32-row blocks. Power-of-two shapes:
    //   nbits=255 -> 256 blocks = 8192 rows (255-bit scalars),
    //   nbits=511 -> 512 blocks = 16384 rows (full 256-bit, readout padded).
    const uint64_t bytes_8192  = KgStarkProofBytes(8192);
    const uint64_t bytes_16384 = KgStarkProofBytes(16384);
    BOOST_CHECK_GT(bytes_8192, 0u);
    BOOST_CHECK_GT(bytes_16384, bytes_8192);
    BOOST_CHECK_EQUAL(KgStarkProofBytes(8193), 0u); // non-power-of-two rejected
    // Sanity: strictly larger than the affine-ladder AIR's measured 352,241 B (820 cols, 4096 rows).
    BOOST_CHECK_GT(bytes_8192, 352241u);
    BOOST_TEST_MESSAGE(
        "kG AIR EXACT STK2 proof size (1482 cols, byte-exact serialization):"
        << "\n  8192 rows  (255-bit ladder + readout) : " << bytes_8192 << " B"
        << "\n  16384 rows (full 256-bit, padded)     : " << bytes_16384 << " B"
        << "\n  vs the affine-ladder AIR's measured 352,241 B (820 cols, 4096 rows); vs the projection ~388,645 B."
        << "\n  (prove/verify wall-clock + peak RSS require the full STK2 prover/verifier build.)");
}

// ---------------------------------------------------------------------------
// STARK pass, stage A: the Fp constraint-group evaluator matches CheckTrace
// (vanishes on exactly the active rows) for small + full-block-count scalars.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_stark_groups_validate)
{
    BOOST_CHECK(KgStarkGroupsValidate(ScalarFromU64(0xB), 7));      // 8 blocks = 256 rows
    BOOST_CHECK(KgStarkGroupsValidate(ScalarFromU64(0x2A6), 15));   // 16 blocks = 512 rows
    BOOST_CHECK(KgStarkGroupsValidate(ScalarFromHex(kChildKi), 511)); // 512 blocks (full 256-bit)
}

// ---------------------------------------------------------------------------
// STARK pass — end-to-end prove -> deserialize -> verify at the unit shape
// (nbits=7, 256 rows), the exact-length pin, and the VERIFIER-LEVEL forged-P
// negative (obligation 1 at the consensus-relevant layer).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_stark_prove_verify_and_forged_p)
{
    const std::vector<unsigned char> binding(32, 0x5A);
    const auto k = ScalarFromU64(0xB);
    std::array<unsigned char, 64> point{};
    const std::vector<unsigned char> proof = ProveKgStark(k, 7, binding, point);
    BOOST_REQUIRE(!proof.empty());
    BOOST_CHECK_EQUAL(proof.size(), KgStarkProofBytes(256));

    // The journal point equals libsecp256k1's k*G.
    const auto expect = PubkeyCoords(k);
    BOOST_CHECK(std::memcmp(point.data(), expect.data(), 64) == 0);

    KgStarkProof dp;
    BOOST_REQUIRE(DeserializeKgProof(proof, dp));
    BOOST_CHECK(VerifyKgProofCore(dp, binding));
    // wrong binding -> reject.
    BOOST_CHECK(!VerifyKgProofCore(dp, std::vector<unsigned char>(32, 0x00)));

    // FORGED P: overwrite the journal point with a DIFFERENT valid curve point.
    // The readout boundary (Rx,Ry vs P) + the transcript binding reject it.
    std::vector<unsigned char> forged = proof;
    const auto other = PubkeyCoords(ScalarFromU64(0xC)); // (0xC)*G != (0xB)*G
    std::memcpy(forged.data() + 37, other.data(), 64);   // point offset = 4+1+24+8
    KgStarkProof fp;
    if (DeserializeKgProof(forged, fp)) BOOST_CHECK(!VerifyKgProofCore(fp, binding));
}

// ---------------------------------------------------------------------------
// FIX A — zero-knowledge witness hiding. (1) The UN-blinded openings recover the
// secret scalar k (its per-step bits) via the degree-<N model; (2) the BLINDED
// production proof defeats the SAME attack (inconsistent + wrong bits); (3) the
// 29 x (B+1) masking matrix diag(x_i^N-1)*Vandermonde has full row rank 29, so
// the mask can drive every column's 29 openings to a uniform, k-independent vector.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(zk_witness_hiding_k_recovery_and_rank)
{
    const std::vector<unsigned char> bind(32, 0x5A);
    const uint32_t nbits = 7; // 256 rows
    const auto k = ScalarFromU64(0xB);
    std::vector<Fp> truebits(nbits);
    for (uint32_t s = 0; s < nbits; ++s) { const uint32_t bp = nbits - 1 - s; truebits[s] = Fp(static_cast<uint64_t>((k[31 - bp / 8] >> (bp % 8)) & 1)); }

    std::array<unsigned char, 64> pt{};
    // (1) UNBLINDED proof: the attack recovers k's bits, consistent on spares.
    const auto unb = ProveKgStarkUnblinded_TESTONLY(k, nbits, bind, pt);
    BOOST_REQUIRE(!unb.empty());
    std::vector<Fp> ru; bool cu = false;
    BOOST_REQUIRE(RecoverKgBits(unb, bind, nbits, ru, cu));
    BOOST_CHECK_MESSAGE(cu, "unblinded: role-31 bit system must be consistent with the spare openings");
    for (uint32_t s = 0; s < nbits; ++s) BOOST_CHECK_MESSAGE(ru[s] == truebits[s], "unblinded recovery must reproduce k bit " << s);

    // (2) BLINDED production proof: the SAME attack fails.
    const auto bl = ProveKgStark(k, nbits, bind, pt);
    BOOST_REQUIRE(!bl.empty());
    std::vector<Fp> rb; bool cb = true;
    BOOST_REQUIRE(RecoverKgBits(bl, bind, nbits, rb, cb));
    BOOST_CHECK_MESSAGE(!cb, "blinded: degree-<N recovery must be inconsistent");
    bool any = false;
    for (uint32_t s = 0; s < nbits; ++s) if (rb[s] == truebits[s]) any = true;
    BOOST_CHECK_MESSAGE(!any, "blinded recovery must not reproduce any k bit");

    // (3) Hiding rank: the 29 x (B+1) masking matrix has full row rank 29.
    {
        QSAVE::seedproof::eccomplete::KgStarkProof proof;
        BOOST_REQUIRE(DeserializeKgProof(bl, proof));
        QSAVE::seedproof::eccomplete::KgOodQueryPoints pts;
        BOOST_REQUIRE(KgOodQueryPoints_TESTONLY(proof, bind, pts));
        std::vector<Fp> xs; xs.push_back(pts.z); xs.push_back(pts.z_g);
        for (const auto& qx : pts.query_x) xs.push_back(qx);
        const uint32_t B = 64, N = (nbits + 1) * 32;
        std::vector<std::vector<Fp>> M(xs.size(), std::vector<Fp>(B + 1));
        for (size_t i = 0; i < xs.size(); ++i) { const Fp zh = xs[i].Pow(N) - Fp::One(); Fp xk = Fp::One(); for (uint32_t kk = 0; kk <= B; ++kk) { M[i][kk] = zh * xk; xk = xk * xs[i]; } }
        BOOST_CHECK_EQUAL(GaussRank(M), xs.size()); // 29 openings, full row rank
        BOOST_TEST_MESSAGE("FIX-A hiding: unblinded recovers k, blinded inconsistent; masking rank = "
                           << GaussRank(M) << " / " << xs.size() << " openings (B=" << B << ")");
    }
}

// ---------------------------------------------------------------------------
// STARK pass — the fresh MEASURED perf table (env-gated; the fresh number that
// completes the transport measurement). Run with:
//   QSAVE_KG_STARK_MEASURE=1 [QSAVE_KG_STARK_NBITS=255|511] [QSAVE_KG_STARK_REPEAT=3]
//     ./build/bin/test_bitcoin --run_test=qsave_ec_complete_air_tests/kg_stark_measure
// nbits=255 -> 8192 rows (255-bit scalar); nbits=511 -> 16384 rows (full 256-bit).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_stark_measure)
{
    if (std::getenv("QSAVE_KG_STARK_MEASURE") == nullptr) {
        BOOST_TEST_MESSAGE("QSAVE_KG_STARK_MEASURE not set; skipping the full-size STARK measurement");
        return;
    }
    uint32_t nbits = 255; // 8192 rows by default
    if (const char* e = std::getenv("QSAVE_KG_STARK_NBITS")) nbits = static_cast<uint32_t>(std::stoul(e));
    int repeat = 3;
    if (const char* e = std::getenv("QSAVE_KG_STARK_REPEAT")) repeat = std::stoi(e);
    // 255-bit scalar for nbits=255 (top bit clear); full 256-bit key for nbits>=256.
    const std::array<unsigned char, 32> k = (nbits < 256)
        ? ScalarFromHex("6db2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea")
        : ScalarFromHex(kChildKi);
    const std::vector<unsigned char> binding(32, 0x5A);
    std::array<unsigned char, 64> point{};
    double best = 1e18;
    std::vector<unsigned char> proof;
    for (int i = 0; i < repeat; ++i) {
        const auto t0 = std::chrono::steady_clock::now();
        proof = ProveKgStark(k, nbits, binding, point);
        const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        BOOST_REQUIRE(!proof.empty());
        best = std::min(best, s);
        BOOST_TEST_MESSAGE("  prove run " << (i + 1) << "/" << repeat << ": " << s << " s");
    }
    KgStarkProof dp;
    BOOST_REQUIRE(DeserializeKgProof(proof, dp));
    const auto v0 = std::chrono::steady_clock::now();
    const bool ok = VerifyKgProofCore(dp, binding);
    const double vs = std::chrono::duration<double>(std::chrono::steady_clock::now() - v0).count();
    BOOST_CHECK(ok);
    // libsecp lock on the journal point.
    BOOST_CHECK(std::memcmp(point.data(), PubkeyCoords(k).data(), 64) == 0);
    struct rusage ru; getrusage(RUSAGE_SELF, &ru);
    const double rss_gib = static_cast<double>(ru.ru_maxrss) / (1024.0 * 1024.0 * 1024.0); // macOS: bytes
    BOOST_TEST_MESSAGE(
        "kG STK2 STARK MEASURED (Mac17,6 18-core 128GB; RelWithDebInfo; nbits=" << nbits
        << ", rows=" << (nbits + 1) * 32 << ", cols=" << GetKgAirShape().columns << "):"
        << "\n  proof bytes        : " << proof.size() << " (== KgStarkProofBytes " << KgStarkProofBytes((nbits + 1) * 32) << ")"
        << "\n  prove (best of " << repeat << ") : " << best << " s"
        << "\n  verify             : " << vs * 1000.0 << " ms  (accepted=" << ok << ")"
        << "\n  prover peak RSS    : " << rss_gib << " GiB");
}

// ---------------------------------------------------------------------------
// The COMPLETE-FORMULA k*G AIR. Check 1: the design shape.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_air_shape)
{
    const KgAirShape s = GetKgAirShape();
    BOOST_CHECK_EQUAL(s.rows_per_step, 32u);
    BOOST_CHECK_EQUAL(s.chains_per_step, 30u);
    BOOST_CHECK_EQUAL(s.double_chains + s.add_chains + s.reduce_chains, s.chains_per_step);
    BOOST_CHECK_EQUAL(s.reduce_chains, 3u);
    BOOST_CHECK_EQUAL(s.crumb_columns, 642u);
    // banks*16 + bit(1) + scalar-acc(16 limbs + 16 carries + 128 crumbs) + q'(17)
    //   + carries(32) + chain crumbs(642) + role selector(ROLE 1 + 5 bits)
    BOOST_CHECK_EQUAL(s.columns, s.banks * 16u + 1u + (16u + 16u + 128u) + 17u + 32u + s.crumb_columns + 6u);
    BOOST_TEST_MESSAGE("kG AIR shape: banks=" << s.banks << " cols=" << s.columns
                       << " rows/step=" << s.rows_per_step << " chains/step=" << s.chains_per_step
                       << " (double " << s.double_chains << " + add " << s.add_chains
                       << " + reduce " << s.reduce_chains << ")");
}

// ---------------------------------------------------------------------------
// Check 2: the 30-chain field layer of ONE double-and-add step closes in
// the affine-ladder AIR's gadget (reproduces the audit inside the AIR trace's FillChainWitness),
// on a GENERIC step and on the ±G-hitting step (acc == G).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_air_step_chains_close)
{
    const AffinePoint g = SecpGenerator();
    const AffinePoint g2 = PointDouble(g);

    for (bool bit : {false, true}) {
        uint32_t qtop = 0, closed = 0; int64_t maxc = 0;
        BOOST_CHECK(KgAirStepChainsClose(ToProjective(g2), bit, qtop, maxc, closed));
        BOOST_CHECK_EQUAL(closed, 30u);
        BOOST_CHECK_LT(qtop, 16u);
        BOOST_CHECK_LT(maxc, (int64_t{1} << 23));
    }
    // ±G step: accumulator == G (the affine ladder's ADD-inverse cannot handle this).
    {
        uint32_t qtop = 0, closed = 0; int64_t maxc = 0;
        BOOST_CHECK(KgAirStepChainsClose(ToProjective(g), /*bit=*/true, qtop, maxc, closed));
        BOOST_CHECK_EQUAL(closed, 30u);
        BOOST_CHECK_LT(qtop, 16u);
        BOOST_CHECK_LT(maxc, (int64_t{1} << 23));
        BOOST_TEST_MESSAGE("kG AIR ±G-step: 30 chains close, max q' top-limb=" << qtop
                           << " max|carry|=" << maxc << " (< 2^23)");
    }
    // O accumulator (ladder start / leading-zero bits): still 30 chains, in range.
    {
        uint32_t qtop = 0, closed = 0; int64_t maxc = 0;
        BOOST_CHECK(KgAirStepChainsClose(ProjInfinity(), /*bit=*/true, qtop, maxc, closed));
        BOOST_CHECK_EQUAL(closed, 30u);
    }
}

// ---------------------------------------------------------------------------
// Checks 3 and 4: a FULL nbits-step k*G trace passes native
// CheckTrace — every field-layer constraint AND all four composition-layer
// soundness constraints (copy-schedule no-re-seed, bit-forced select, scalar
// recomposition, step-±G-through-boundary) evaluate to zero — and the output
// equals k*G. Small scalars incl. k=1 (acc == G throughout), 2-bit, and larger.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_air_native_check_small_scalars)
{
    struct V { uint64_t k; uint32_t nbits; };
    for (const V& v : {V{1, 2}, V{2, 2}, V{3, 2}, V{5, 3}, V{7, 3},
                       V{0xB, 4}, V{0x2A, 6}, V{0x1234, 16}, V{0xABCDEF, 24},
                       V{0x1122334455ULL, 45}}) {
        const auto k = ScalarFromU64(v.k);
        const KgAirCheck c = KgAirNativeCheck(k, v.nbits);
        BOOST_CHECK(c.built);
        BOOST_CHECK(c.check_passed);
        BOOST_CHECK(c.point_locked);
        BOOST_CHECK_LT(c.max_q_top_limb, 16u);
        BOOST_CHECK_LT(c.max_abs_carry, (int64_t{1} << 23));
        if (c.point_locked) CheckCoords(c.point, PubkeyCoords(k)); // lock to libsecp256k1
    }
    // Report one representative shape.
    const KgAirCheck rep = KgAirNativeCheck(ScalarFromU64(0x1122334455ULL), 45);
    BOOST_TEST_MESSAGE("kG AIR native check (k=0x1122334455, 45 steps): rows=" << rep.rows
                       << " cols=" << rep.columns << " built=" << rep.built
                       << " check_passed=" << rep.check_passed << " point_locked=" << rep.point_locked
                       << " max_q_top=" << rep.max_q_top_limb << " max|carry|=" << rep.max_abs_carry);
}

// ---------------------------------------------------------------------------
// FULL 256-BIT: the limb-decomposed scalar accumulator makes the bits->scalar
// recomposition exact for a full-width k. 256-step ladder for k=1 (acc==G only
// at the last step), n-1 (largest valid scalar, top bit set), and the two BIP32
// fixture keys — all native-green and locked to libsecp256k1.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_air_native_check_full_256bit)
{
    const std::vector<std::array<unsigned char, 32>> ks = {
        ScalarFromU64(1),
        ScalarFromHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"), // n-1
        ScalarFromHex(kMasterIL),
        ScalarFromHex(kChildKi),
    };
    for (const auto& k : ks) {
        const KgAirCheck c = KgAirNativeCheck(k, 256);
        BOOST_CHECK(c.built);
        BOOST_CHECK(c.check_passed);
        BOOST_CHECK(c.point_locked);
        BOOST_CHECK_LT(c.max_q_top_limb, 16u);
        BOOST_CHECK_LT(c.max_abs_carry, (int64_t{1} << 23));
        if (c.point_locked) CheckCoords(c.point, PubkeyCoords(k));
    }
    const KgAirCheck rep = KgAirNativeCheck(ScalarFromHex(kChildKi), 256);
    BOOST_TEST_MESSAGE("kG AIR 256-bit native check (BIP32 child k_i): rows=" << rep.rows
                       << " cols=" << rep.columns << " built=" << rep.built
                       << " check_passed=" << rep.check_passed << " point_locked=" << rep.point_locked
                       << " max_q_top=" << rep.max_q_top_limb << " max|carry|=" << rep.max_abs_carry);
}

// ---------------------------------------------------------------------------
// The native CheckTrace is a real soundness gate: a corrupted trace fails.
// (Confidence that check_passed above is not vacuously true.)
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_air_native_check_rejects_wrong_scalar_width)
{
    // k requires >nbits bits -> rejected (fail-closed), not a false green.
    const auto k = ScalarFromU64(0x2A); // 6 bits
    const KgAirCheck c = KgAirNativeCheck(k, 4);
    BOOST_CHECK(!c.built || !c.check_passed || !c.point_locked);
}

// ---------------------------------------------------------------------------
// The native CheckTrace is a REAL soundness gate — corrupting any single cell
// (a register-bank limb, a q'/carry witness, a crumb, the scalar accumulator,
// the addend-select bank, or the accumulator-carry) makes it reject. Proves the
// green above is not vacuous.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(kg_air_native_check_tamper_rejected)
{
    const auto k = ScalarFromU64(0xABCDEF); // 24 steps
    const uint32_t nbits = 24;
    const KgAirShape s = GetKgAirShape();
    const uint32_t bank_ax = 0;                     // acc x limb 0
    const uint32_t bank_naz = 35u * 16u;            // reduced next-acc Z (B_naz)
    const uint32_t bank_azinv = 36u * 16u;          // readout: 1/AZ (B_AZinv)
    const uint32_t bank_rx = 37u * 16u;             // readout: affine x = output (B_Rx)
    const uint32_t bank_ry = 38u * 16u;             // readout: affine y = output (B_Ry)
    const uint32_t col_bit = s.banks * 16u;         // scalar bit (meaningful at role 31)
    const uint32_t col_sbl = col_bit + 1u;          // scalar accumulator limb 0
    const uint32_t col_q   = col_sbl + 16u;         // q' limb (every-row recomposed)
    const uint32_t col_c   = col_q + 17u;           // carry (every-row recomposed)
    const uint32_t col_fcr = col_c + 32u;           // fresh crumb (recomposed on chain rows)
    const uint32_t col_sbc = col_fcr + s.crumb_columns; // scalar doubling carries (read at role 31)
    const uint32_t col_role = col_fcr + s.crumb_columns + 16u + 128u; // proven-periodic ROLE counter
    const uint32_t col_rbit = col_role + 1u;        // ROLE bit 0
    const uint32_t ladder_last = nbits * 32u - 1u;  // last ladder role-31 row
    const uint32_t ro0 = nbits * 32u;               // readout block row 0

    // (col, row) pairs, each a cell the constraint system DOES read, spanning the
    // register banks, scalar bit + accumulator, q'/carry witnesses and crumbs,
    // the acc carry, AND the readout normalization + public-P pin (obligation 1).
    struct TP { uint32_t col, row; };
    const std::vector<TP> pts = {
        {bank_ax, 0}, {bank_ax, 5}, {bank_ax, 32}, {bank_ax, ladder_last}, // acc/boundary/copy
        {bank_naz, 0}, {bank_naz, 29}, {bank_naz, 63},                     // naz via copy/carry
        {col_bit, 31}, {col_bit, 63}, {col_bit, ladder_last},             // bit at role-31 rows
        {col_sbl, 0}, {col_sbl, 5}, {col_sbl, 31}, {col_sbl, ro0},        // scalar recomposition + final==k
        {col_q, 0}, {col_q, 5}, {col_q, 31},                              // q' (chain + every-row)
        {col_c, 0}, {col_c, 12}, {col_c, 31},                            // carry
        {col_fcr, 0}, {col_fcr, 5}, {col_fcr, 29},                       // fresh crumb on chain rows
        {bank_azinv, ro0}, {bank_azinv, ro0 + 1},                        // readout: 1/AZ chain
        {bank_rx, ro0}, {bank_ry, ro0},                                  // (1) output x,y pinned to public P
        {col_sbc, 31}, {col_sbc, 63},                                    // (3) scalar doubling carry at role 31
        {col_role, 5}, {col_role, 31}, {col_role, ro0 + 2},              // (2) role recomposition/periodicity
        {col_rbit, 5}, {col_rbit + 4u, 31},                             // (2) role bit booleanity/recomposition
    };
    for (const TP& p : pts) BOOST_CHECK(KgAirTamperRejected(k, nbits, p.col, p.row));
}

// ---------------------------------------------------------------------------
// The NON-HARDENED seg-2 reference arithmetic (serP + the
// non-hardened HMAC message + add-with-reduce) locked to BIP32 fixture m/0'/1
// and DeriveBip32Path + libsecp. The parent is m/0' (= the hardened step's child
// output k_i), the message uses serP(k_par*G) (NOT the hardened step's 0x00||k_par),
// and the child = (I_L + k_par) mod n. This is the witness arithmetic seg-2's
// AIR arithmetizes; the k_par-consistency LINK across segments is the C_k
// commitment binding documented in ec_complete_air.h (the remaining STARK build).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(non_hardened_seg2_locks_fixture_m0h_1)
{
    // Parent m/0' = the hardened step's child output (priv = k_i, chain = I_R').
    const auto k_par = ScalarFromHex("edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea");
    const auto c_par = ScalarFromHex("47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141");

    // serP(k_par*G) — the compressed PARENT pubkey fed into the message (0x03 = odd Y).
    AffinePoint P;
    BOOST_REQUIRE(ScalarMulG(k_par, P));
    const std::array<unsigned char, 33> ser = SerpCompressed(P);
    const std::array<unsigned char, 33> exp_ser = {
        0x03, 0x5a, 0x78, 0x46, 0x62, 0xa4, 0xa2, 0x0a, 0x65, 0xbf, 0x6a, 0xab,
        0x9a, 0xe9, 0x8a, 0x6c, 0x06, 0x8a, 0x81, 0xc5, 0x2e, 0x4b, 0x03, 0x2c,
        0x0f, 0xb5, 0x40, 0x0c, 0x70, 0x6c, 0xfc, 0xcc, 0x56};
    BOOST_CHECK(ser == exp_ser);
    // serP parity must equal libsecp's compressed pubkey (canonicity of the byte).
    {
        CKey key; key.Set(k_par.data(), k_par.data() + 32, /*compressed=*/true);
        BOOST_REQUIRE(key.IsValid());
        const CPubKey pub = key.GetPubKey();
        BOOST_REQUIRE_EQUAL(pub.size(), 33U);
        BOOST_CHECK(std::memcmp(ser.data(), pub.begin(), 33) == 0);
    }

    // The non-hardened child at index 1.
    std::array<unsigned char, 32> child_priv{}, child_chain{};
    BOOST_REQUIRE(NonHardenedChild(k_par, c_par, /*index=*/1, child_priv, child_chain));
    const auto hex = [](const std::array<unsigned char, 32>& v) { return HexStr(v); };
    BOOST_CHECK_EQUAL(hex(child_priv), "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368");
    BOOST_CHECK_EQUAL(hex(child_chain), "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19");

    // Ground truth: DeriveBip32Path(seed, [{0,hardened},{1,non-hardened}]) + libsecp.
    {
        const auto seed = ParseHex("000102030405060708090a0b0c0d0e0f");
        QSAVE::seedproof::Bip32Node node;
        std::vector<QSAVE::seedproof::PathElement> path{{0u, true}, {1u, false}};
        BOOST_REQUIRE(DeriveBip32Path(std::span<const unsigned char>(seed.data(), seed.size()), path, node));
        BOOST_CHECK(std::memcmp(node.private_key, child_priv.data(), 32) == 0);
        BOOST_CHECK(std::memcmp(node.chain_code, child_chain.data(), 32) == 0);
    }

    // Negative: a HARDENED index (>= 2^31) is rejected (seg-2 is non-hardened only).
    std::array<unsigned char, 32> cp{}, cc{};
    BOOST_CHECK(!NonHardenedChild(k_par, c_par, 0x80000000u, cp, cc));

    // Negative: a DIFFERENT k_par yields a DIFFERENT child (the link attack surface —
    // at the segment level, C_k binds k_par to P; here we show the arithmetic diverges).
    const auto k_other = ScalarFromHex("00000000000000000000000000000000000000000000000000000000deadbeef");
    std::array<unsigned char, 32> op{}, oc{};
    BOOST_REQUIRE(NonHardenedChild(k_other, c_par, 1, op, oc));
    BOOST_CHECK(hex(op) != hex(child_priv));
}

// ---------------------------------------------------------------------------
// C_k witness layer — the C_k commitment the in-circuit gadget must produce,
// and the SBL < n bound (airtightness condition #4). C_k =
// Poseidon(k) (NO blind), the AuthorityCommitment construction verbatim.
// Checks: (a) ComputeCk(k) == AuthorityCommitment(k) byte-parity; determinism;
// binding (a different scalar -> a different C_k, so a gadget pinning C_k to A
// while SBL holds B is caught by the in-circuit Poseidon output constraint); and
// (#4) SBL < n. Fixture: the hardened step's m/0' k_i (= seg-0 output, the register the gadget
// hashes).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(piece1_ck_commitment_and_sbl_lt_n)
{
    const auto k_i = ScalarFromHex(kChildKi); // m/0' key = seg-0 output = SBL_final

    // (a) ComputeCk is the AuthorityCommitment verbatim (byte-parity).
    const auto ck = ComputeCk(k_i);
    unsigned char ck_ref[32];
    QSAVE::seedproof::AuthorityCommitment(k_i.data(), ck_ref);
    BOOST_CHECK(std::memcmp(ck.data(), ck_ref, 32) == 0);
    // Determinism.
    BOOST_CHECK(ComputeCk(k_i) == ck);

    // Binding: a DIFFERENT scalar (the recomposition-slack attack: pin C_k to k_i
    // but feed a different SBL) yields a DIFFERENT C_k -> the in-circuit Poseidon
    // output constraint would reject it.
    const auto kB = ScalarFromHex("6db2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"); // k_i ^ top bit
    BOOST_CHECK(ComputeCk(kB) != ck);

    // Condition #4 — SBL < n (unique canonical preimage).
    BOOST_CHECK(ScalarLtN(k_i));                                                    // m/0' k_i < n
    BOOST_CHECK(ScalarLtN(ScalarFromHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"))); // n-1 < n
    BOOST_CHECK(!ScalarLtN(ScalarFromHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"))); // n  !< n
    BOOST_CHECK(!ScalarLtN(ScalarFromHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"))); // 2^256-1 !< n
}

// ---------------------------------------------------------------------------
// C_k in-circuit gadget (native-green). The additive Poseidon C_k
// gadget on the k*G AIR: the EXISTING k*G AIR stays green AND the in-
// circuit 30-round Poseidon sponge over SBL_final produces the journaled C_k. All
// airtightness conditions native-checked: #1 input == pack8_BE(SBL_final), #3 C_k
// is the Poseidon OUTPUT, #4 SBL_final < n, plus C_k == ComputeCk (ground
// truth). Fixture: m/0' k_i (seg-1 scalar); full 256-step ladder + smaller widths.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(piece1_ck_gadget_native_green)
{
    struct V { std::array<unsigned char, 32> k; uint32_t nbits; };
    const std::vector<V> cases = {
        {ScalarFromHex(kChildKi), 256}, // seg-1 fixture: m/0' k_i, full width
        {ScalarFromHex(kMasterIL), 256},
        {ScalarFromU64(0xB), 7},        // small width (matches the STARK unit shape)
        {ScalarFromU64(0x1122334455ULL), 45},
    };
    for (const V& v : cases) {
        const KgCkGadgetCheck c = KgSegmentCkNativeCheck(v.k, v.nbits);
        BOOST_CHECK(c.built);
        BOOST_CHECK(c.kg_check_passed);   // existing k*G AIR untouched + green
        BOOST_CHECK(c.ck_rounds_ok);      // in-circuit Poseidon rounds hold
        BOOST_CHECK(c.input_bound);       // #1: input == pack8_BE(SBL_final)
        BOOST_CHECK(c.ck_output_bound);   // #3: row30 state == journaled C_k
        BOOST_CHECK(c.sbl_lt_n);          // #4: SBL_final < n
        BOOST_CHECK(c.ck_matches_ref);    // C_k == ComputeCk == AuthorityCommitment
        BOOST_CHECK_EQUAL(c.added_columns, 24u);
        BOOST_CHECK_EQUAL(c.added_rows, 32u);
        // The journaled C_k is exactly the commitment of the ladder scalar.
        BOOST_CHECK(c.ck == ComputeCk(v.k));
    }
    const KgCkGadgetCheck rep = KgSegmentCkNativeCheck(ScalarFromHex(kChildKi), 256);
    BOOST_TEST_MESSAGE("C_k gadget (m/0' k_i, 256 steps): kG_green=" << rep.kg_check_passed
                       << " rounds=" << rep.ck_rounds_ok << " input_bound=" << rep.input_bound
                       << " ck_output=" << rep.ck_output_bound << " sbl<n=" << rep.sbl_lt_n
                       << " ck==ref=" << rep.ck_matches_ref
                       << " added " << rep.added_columns << " cols x " << rep.added_rows << " rows");
}

// ---------------------------------------------------------------------------
// C_k gadget negative — RECOMPOSITION-SLACK: a trace that pins C_k to scalar A (k_commit) while KG_COL_SBL
// accumulates a DIFFERENT scalar B (k_air) MUST be rejected by the in-circuit
// input-binding constraint. The gadget hashes SBL DIRECTLY, so C_k(A) with SBL==B
// fails condition #1. Confirms the native green above is a real soundness gate.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(piece1_ck_gadget_rejects_recomposition_slack)
{
    const auto A = ScalarFromHex(kMasterIL); // committed-to scalar
    const auto B = ScalarFromHex(kChildKi);  // the scalar the ladder actually runs
    BOOST_REQUIRE(A != B);
    // SBL holds B but C_k commits A -> REJECT.
    BOOST_CHECK(KgCkRecompositionSlackRejected(/*k_air=*/B, /*k_commit=*/A, 256));
    BOOST_CHECK(KgCkRecompositionSlackRejected(/*k_air=*/A, /*k_commit=*/B, 256));
    // A single-bit difference is still caught (pack8 is injective per 32-bit limb).
    const auto Bp = ScalarFromU64(0xB);
    const auto Bp_flip = ScalarFromU64(0xA);
    BOOST_CHECK(KgCkRecompositionSlackRejected(/*k_air=*/Bp, /*k_commit=*/Bp_flip, 7));
    // Control: committing the SAME scalar the ladder runs is NOT a slack rejection
    // (i.e. the negative surface is not vacuously always-true) -> honest path holds.
    const KgCkGadgetCheck ok = KgSegmentCkNativeCheck(B, 256);
    BOOST_CHECK(ok.input_bound && ok.ck_output_bound && ok.ck_matches_ref);
}

BOOST_AUTO_TEST_SUITE_END()
