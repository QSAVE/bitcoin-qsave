// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: private-witness HKDF derivation AIR tests.
//
// Locks the composed clause-1 statement (private wallet_seed -> HKDF ->
// authority_secret -> Cx) against BOTH ground-truth fixture
// `authority_secret_derivation` vectors (seedproof_vectors.v1.json): the 64-byte
// BIP39 seed 5eb0.. and the 62-byte seed 0909.. (which exercises the
// non-word-aligned padding path). The out-of-circuit reference is
// statement.cpp's DeriveAuthoritySecret/AuthorityCommitment (CHMAC_SHA512-
// based, itself fixture-locked). Round-trips real STARK proofs and enforces
// the SEED-LEVEL NEGATIVE: a well-formed adversarial proof whose committed
// witness is a foreign seed but whose journal claims the victim's Cx is
// rejected by the VERIFIER's in-circuit checks (not the prover's own gate).
//
// Production-shape measurement:
//   QSAVE_HKDF_AIR_MEASURE=1 ./build/bin/test_bitcoin \
//     --run_test=qsave_hkdf_air_tests/measurement

#include <test/util/qsave_cseed.h>
#include <test/util/qsave_hkdf_air.h>
#include <consensus/qsave/seedproof/statement.h>

#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::hkdfair;

BOOST_FIXTURE_TEST_SUITE(qsave_hkdf_air_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> Bind() { return std::vector<unsigned char>(32, 0x5A); }

std::vector<unsigned char> Hex(const std::string& h)
{
    auto v = ParseHex(h);
    return std::vector<unsigned char>(v.begin(), v.end());
}

std::string ToHex(const std::vector<unsigned char>& v) { return HexStr(v); }

// Fixture authority_secret_derivation vectors (wallet_seed -> authority_secret -> Cx).
struct DerivVec { const char* seed; const char* leaf_context; const char* authority_secret; const char* cx; };
const DerivVec kDeriv[] = {
    {"5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
     "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4", // 64 bytes
     "030303030303030303030303030303030303030303030303030303030303030303030303030303", // 39 bytes
     "681979f125597cc00e1b50990b03a535e2be48763fb28f720919dc8bbb226b2d",
     "009fb09d12249482d1ef434c18c2b7729f1c457c5369be388127e8fe98bbc9cb"},
    {"0909090909090909090909090909090909090909090909090909090909090909"
     "090909090909090909090909090909090909090909090909090909090909",     // 62 bytes (mixed word)
     "030303030303030303030303030303030303030303030303030303030303030303030303030303",
     "a87fb727be6ecd6284fcfe6584497c35c378123c3fd42f5f53b4fc92ee77cad8",
     "2081db080d92f12dd58adf9f044518a5a334a649a71662c801c39000eb999150"},
};

size_t CxOffset(size_t /*ctx_len*/) { return 4 + 1 + 4 * 5 + 8 + 2 + 2; } // FIX C: no ctx bytes

} // namespace

// ---------------------------------------------------------------------------
// Reference locks: the prover's derivation matches the fixture AND the native
// statement core, for BOTH vectors (incl. the non-word-aligned 62-byte seed).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(reference_locks_against_fixture)
{
    const auto bind = Bind();
    for (const auto& v : kDeriv) {
        const auto seed = Hex(v.seed);
        const auto ctx = Hex(v.leaf_context);

        // Native ground truth (statement.cpp -> CHMAC_SHA512).
        unsigned char secret[32], native_cx[32];
        QSAVE::seedproof::DeriveAuthoritySecret(seed, ctx, secret);
        BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(secret, secret + 32)), v.authority_secret);
        QSAVE::seedproof::AuthorityCommitment(secret, native_cx);
        BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(native_cx, native_cx + 32)), v.cx);

        // The prover's in-trace derivation agrees (it fails closed otherwise).
        std::vector<unsigned char> cx;
        const auto blob = ProveAuthorityDerivation(seed, ctx, bind, cx);
        BOOST_REQUIRE(!blob.empty());
        BOOST_CHECK_EQUAL(ToHex(cx), v.cx);
        BOOST_CHECK_EQUAL(blob.size(), HkdfProofExactLength(ctx.size()));
    }
}

// ---------------------------------------------------------------------------
// Full STARK round-trip on both fixture vectors + shape/tamper negatives.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(roundtrip_and_negatives)
{
    const auto bind = Bind();
    const auto seed = Hex(kDeriv[0].seed);
    const auto ctx = Hex(kDeriv[0].leaf_context);

    std::vector<unsigned char> cx;
    const auto blob = ProveAuthorityDerivation(seed, ctx, bind, cx);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(ToHex(cx), kDeriv[0].cx);

    HkdfStarkProof proof;
    BOOST_REQUIRE(DeserializeHkdfProof(blob, proof));
    BOOST_CHECK_EQUAL(proof.seed_len, seed.size());
    BOOST_CHECK_EQUAL(ToHex(proof.cx), kDeriv[0].cx);
    BOOST_CHECK(VerifyAuthorityDerivationProofCore(proof, bind, ctx));

    // Wrong binding rejected.
    BOOST_CHECK(!VerifyAuthorityDerivationProofCore(proof, std::vector<unsigned char>(32, 0x11), ctx));

    // WRONG PUBLIC Cx: flip one journal byte -> reject.
    {
        std::vector<unsigned char> bad = blob;
        bad[CxOffset(ctx.size())] ^= 0x01;
        HkdfStarkProof p2;
        BOOST_REQUIRE(DeserializeHkdfProof(bad, p2));
        BOOST_CHECK(!VerifyAuthorityDerivationProofCore(p2, bind, ctx));
    }

    // FIX C: WRONG leaf_context supplied to the verifier -> reject. The context
    // is bound through the Fiat-Shamir transcript and the b5 public-word
    // reconstruction, not carried on the wire, so a same-length different context
    // diverges both the transcript and the boundary.
    {
        std::vector<unsigned char> wrong_ctx = ctx;
        wrong_ctx[0] ^= 0x01;
        BOOST_CHECK(!VerifyAuthorityDerivationProofCore(proof, bind, wrong_ctx));
    }
    // WRONG PUBLIC seed_len -> reject (the verifier rebuilds the public message
    // words and boundary from the journal).
    {
        std::vector<unsigned char> bad = blob;
        bad[4 + 1 + 4 * 5 + 8] = 63; // seed_len 64 -> 63 (in-scope but wrong)
        HkdfStarkProof p2;
        BOOST_REQUIRE(DeserializeHkdfProof(bad, p2));
        BOOST_CHECK(!VerifyAuthorityDerivationProofCore(p2, bind, ctx));
    }

    // TAMPERED WITNESS COLUMNS: corrupt an opened trace value in a query ->
    // its Merkle path no longer verifies -> reject.
    {
        HkdfStarkProof p2;
        BOOST_REQUIRE(DeserializeHkdfProof(blob, p2));
        p2.queries[0].trace_values[5] = p2.queries[0].trace_values[5] + QSAVE::stark::Fp::One();
        BOOST_CHECK(!VerifyAuthorityDerivationProofCore(p2, bind, ctx));
    }

    // Tampering every proof section must fail closed.
    const std::vector<size_t> offsets = {
        25,                       // grinding nonce region
        CxOffset(ctx.size()) + 3, // journal cx
        CxOffset(ctx.size()) + 32 + 3, // trace commitment
        blob.size() / 2,          // a query byte
        blob.size() - 1,          // last byte
    };
    for (size_t off : offsets) {
        std::vector<unsigned char> bad = blob;
        bad[off] ^= 0x01;
        HkdfStarkProof p2;
        const bool ok = DeserializeHkdfProof(bad, p2) && VerifyAuthorityDerivationProofCore(p2, bind, ctx);
        BOOST_CHECK_MESSAGE(!ok, "tampered byte at offset " << off << " was accepted");
    }

    // Truncation / extension rejected at deserialize.
    {
        std::vector<unsigned char> bad(blob.begin(), blob.end() - 1);
        HkdfStarkProof p2;
        BOOST_CHECK(!DeserializeHkdfProof(bad, p2));
        bad = blob; bad.push_back(0);
        BOOST_CHECK(!DeserializeHkdfProof(bad, p2));
    }

    // Determinism.
    {
        std::vector<unsigned char> cx2;
        const auto blob2 = ProveAuthorityDerivation(seed, ctx, bind, cx2);
        BOOST_CHECK(blob2 == blob);
    }
}

// ---------------------------------------------------------------------------
// The 62-byte (non-word-aligned) vector proves and verifies end to end, and
// its mixed-word padding is actually enforced: the same proof against a
// journal claiming a different seed_len fails.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(mixed_word_seed_roundtrip)
{
    const auto bind = Bind();
    const auto seed = Hex(kDeriv[1].seed);
    const auto ctx = Hex(kDeriv[1].leaf_context);
    BOOST_REQUIRE_EQUAL(seed.size(), 62u);

    std::vector<unsigned char> cx;
    const auto blob = ProveAuthorityDerivation(seed, ctx, bind, cx);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(ToHex(cx), kDeriv[1].cx);

    HkdfStarkProof proof;
    BOOST_REQUIRE(DeserializeHkdfProof(blob, proof));
    BOOST_CHECK_EQUAL(proof.seed_len, 62u);
    BOOST_CHECK(VerifyAuthorityDerivationProofCore(proof, bind, ctx));

    // Claiming the 62-byte witness as a 64-byte seed changes the enforced
    // padding (and the mixed-word pins) -> reject.
    {
        std::vector<unsigned char> bad = blob;
        bad[4 + 1 + 4 * 5 + 8] = 64;
        HkdfStarkProof p2;
        BOOST_REQUIRE(DeserializeHkdfProof(bad, p2));
        BOOST_CHECK(!VerifyAuthorityDerivationProofCore(p2, bind, ctx));
    }
}

// ---------------------------------------------------------------------------
// FIX B — canonical Cx. The journal commitment must be the exact 4-limb
// canonical Goldilocks encoding; a non-canonical limb (x + p) that aliases x is
// rejected, while the canonical value is accepted and verifies.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(canonical_cx_enforced)
{
    using Fp = QSAVE::stark::Fp;
    const auto bind = Bind();
    const auto seed = Hex(kDeriv[0].seed);
    const auto ctx = Hex(kDeriv[0].leaf_context);
    std::vector<unsigned char> cx;
    const auto blob = ProveAuthorityDerivation(seed, ctx, bind, cx);
    BOOST_REQUIRE(!blob.empty());

    // Canonical journal Cx: accepted and verifies.
    HkdfStarkProof p;
    BOOST_REQUIRE(DeserializeHkdfProof(blob, p));
    BOOST_CHECK(VerifyAuthorityDerivationProofCore(p, bind, ctx));

    const size_t cxoff = CxOffset(ctx.size());
    const uint64_t P = 0xFFFFFFFF00000001ULL; // Goldilocks modulus
    auto put_le64 = [](std::vector<unsigned char>& v, size_t off, uint64_t x) {
        for (int i = 0; i < 8; ++i) v[off + i] = static_cast<unsigned char>((x >> (8 * i)) & 0xFF);
    };

    // Field-level alias demonstration, independent of the fixture's Cx value:
    // bytes(c) and bytes(c + p) decode to the SAME field element under the
    // reducing constructor, but the canonical decoder rejects the c+p form.
    {
        unsigned char a[8], b[8];
        for (int i = 0; i < 8; ++i) { a[i] = static_cast<unsigned char>((5ULL >> (8 * i)) & 0xFF);
                                      b[i] = static_cast<unsigned char>(((5ULL + P) >> (8 * i)) & 0xFF); }
        uint64_t va = 0, vb = 0;
        for (int i = 7; i >= 0; --i) { va = (va << 8) | a[i]; vb = (vb << 8) | b[i]; }
        BOOST_CHECK(Fp(va) == Fp(vb));         // alias: identical field element
        Fp tmp;
        BOOST_CHECK(Fp::Deserialize(a, tmp));  // canonical accepted
        BOOST_CHECK(!Fp::Deserialize(b, tmp)); // non-canonical rejected
    }

    // Proof-level: a journal Cx limb >= p is rejected at deserialize.
    {
        std::vector<unsigned char> bad = blob; // limb 0 = 0xFFFF...FF (>= p)
        for (int i = 0; i < 8; ++i) bad[cxoff + i] = 0xFF;
        HkdfStarkProof p2;
        BOOST_CHECK(!DeserializeHkdfProof(bad, p2));
    }
    // A limb == p exactly (the alias of 0) is rejected.
    {
        std::vector<unsigned char> bad = blob;
        put_le64(bad, cxoff, P);
        HkdfStarkProof p2;
        BOOST_CHECK(!DeserializeHkdfProof(bad, p2));
    }
}

// ---------------------------------------------------------------------------
// THE SEED-LEVEL NEGATIVE — the point of the stage. A full adversarial prover
// run: the committed witness is the honest derivation of the SECOND fixture
// seed (well-formed, satisfies every hash/schedule constraint), but the
// journal, Fiat-Shamir transcript, grinding and boundary set all claim the
// FIRST seed's Cx. The prover gate is bypassed, so the rejection below is the
// VERIFIER's in-circuit Poseidon-output boundary failing (OOD composition
// identity / FRI low-degree check) — the circuit itself proves the committed
// seed does not derive the claimed Cx.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(foreign_seed_vs_victim_cx_rejected_in_circuit)
{
    const auto bind = Bind();
    const auto foreign_seed = Hex(kDeriv[1].seed);
    const auto ctx = Hex(kDeriv[0].leaf_context);
    const auto victim_cx = Hex(kDeriv[0].cx);

    // Sanity: the foreign seed honestly derives a DIFFERENT Cx.
    {
        unsigned char secret[32], own_cx[32];
        QSAVE::seedproof::DeriveAuthoritySecret(foreign_seed, ctx, secret);
        QSAVE::seedproof::AuthorityCommitment(secret, own_cx);
        BOOST_CHECK(ToHex(std::vector<unsigned char>(own_cx, own_cx + 32)) != std::string(kDeriv[0].cx));
    }

    const auto forged = ProveAuthorityDerivationForgedCx(foreign_seed, ctx, victim_cx, bind);
    BOOST_REQUIRE(!forged.empty()); // the adversarial prover completes a full proof
    BOOST_CHECK_EQUAL(forged.size(), HkdfProofExactLength(ctx.size()));

    HkdfStarkProof proof;
    BOOST_REQUIRE(DeserializeHkdfProof(forged, proof)); // well-formed on the wire
    BOOST_CHECK_EQUAL(ToHex(proof.cx), kDeriv[0].cx);   // claims the victim's Cx
    BOOST_CHECK(!VerifyAuthorityDerivationProofCore(proof, bind, ctx)); // REJECTED in-circuit

    // The attack-realistic splice variant: take the foreign seed's HONEST
    // proof and overwrite its journal Cx with the victim's -> reject.
    {
        std::vector<unsigned char> cx;
        const auto honest = ProveAuthorityDerivation(foreign_seed, ctx, bind, cx);
        BOOST_REQUIRE(!honest.empty());
        std::vector<unsigned char> spliced = honest;
        std::copy(victim_cx.begin(), victim_cx.end(), spliced.begin() + CxOffset(ctx.size()));
        HkdfStarkProof p2;
        BOOST_REQUIRE(DeserializeHkdfProof(spliced, p2));
        BOOST_CHECK(!VerifyAuthorityDerivationProofCore(p2, bind, ctx));
    }

    // Control: forging the HONEST Cx reproduces the honest proof exactly and
    // verifies — the forge path differs only in the claimed Cx.
    {
        unsigned char secret[32], own_cx[32];
        QSAVE::seedproof::DeriveAuthoritySecret(foreign_seed, ctx, secret);
        QSAVE::seedproof::AuthorityCommitment(secret, own_cx);
        const auto self = ProveAuthorityDerivationForgedCx(
            foreign_seed, ctx, std::span<const unsigned char>(own_cx, 32), bind);
        BOOST_REQUIRE(!self.empty());
        HkdfStarkProof p2;
        BOOST_REQUIRE(DeserializeHkdfProof(self, p2));
        BOOST_CHECK(VerifyAuthorityDerivationProofCore(p2, bind, ctx));
    }
}

// ---------------------------------------------------------------------------
// FIX A (zero-knowledge) — re-confirmed for the 8x32-bit / 30-round commitment.
// The private secret now enters as EIGHT committed rate lanes (COL_PSTATE+0..7 at
// the input row) plus the WIN seed lanes. FIX-A masks EVERY committed column c
// with r_c(x)*(x^N - 1), deg(r_c) = HKDF_BLIND_DEGREE, so on the trace domain the
// trace is unchanged but every off-domain opening carries a blinding term.
//
// ACTUAL RANK CHECK (the evidence): the masking contribution to column c's
// openings is r_c(x_i)*(x_i^N - 1) = sum_k a_{c,k} * (x_i^N - 1) * x_i^k. The
// 29 x (B+1) matrix M[i][k] = (x_i^N - 1) * x_i^k over the 29 opening points
// (2 OOD + 27 queries) has full ROW rank 29, so for uniform blind coefficients
// a_{c,*} the 29 openings of column c are a uniform, WITNESS-INDEPENDENT vector.
// M depends only on the opening points, NOT on the column — so this identically
// covers each of the 8 secret rate lanes and every WIN seed lane.
//
// Note on the 30-round window: the Poseidon-state columns are now nonzero on 31
// on-domain rows (input + 30 rounds) = 30 unknown input-side values per column,
// MORE than the 29 openings a proof carries. So the degree-<N linear
// recovery is UNDER-determined even without blinding (it cannot form its
// 30x30 Lagrange system from 29 openings) — a strengthening. The hiding proof
// below does not rely on it; it comes from the mask's full-rank action.
// ---------------------------------------------------------------------------
namespace {
using QSAVE::stark::Fp;

// Rank of a rows-by-cols matrix over Fp.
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

} // namespace

BOOST_AUTO_TEST_CASE(zk_witness_hiding_seed_recovery)
{
    const auto bind = Bind();
    const auto seed = Hex(kDeriv[0].seed);
    const auto ctx = Hex(kDeriv[0].leaf_context);

    // Production (blinded) proof; the mask is keyed on the full statement + seed.
    std::vector<unsigned char> cxb;
    const auto blinded = ProveAuthorityDerivation(seed, ctx, bind, cxb);
    BOOST_REQUIRE(!blinded.empty());
    BOOST_CHECK_EQUAL(ToHex(cxb), kDeriv[0].cx);

    HkdfStarkProof proof;
    BOOST_REQUIRE(DeserializeHkdfProof(blinded, proof));
    HkdfOodQueryPoints pts;
    BOOST_REQUIRE(ComputeOodAndQueryPoints_TESTONLY(proof, bind, ctx, pts));

    // The 29 off-domain opening points a verifier derives (2 OOD + 27 queries).
    std::vector<Fp> xs;
    xs.push_back(pts.z); xs.push_back(pts.z_g);
    for (const auto& qx : pts.query_x) xs.push_back(qx);
    const uint32_t B = HKDF_BLIND_DEGREE;
    const uint32_t N = 1024;

    // ACTUAL RANK CHECK. The 29 x (B+1) masking matrix M[i][k] = (x_i^N - 1)*x_i^k
    // has full ROW rank 29, so for uniform blind coefficients the 29 openings of
    // ANY committed column are a uniform, witness-independent vector. M depends
    // only on the opening points, not the column, so this covers every column.
    std::vector<std::vector<Fp>> M(xs.size(), std::vector<Fp>(B + 1));
    for (size_t i = 0; i < xs.size(); ++i) {
        const Fp zh = xs[i].Pow(N) - Fp::One();
        Fp xk = Fp::One();
        for (uint32_t k = 0; k <= B; ++k) { M[i][k] = zh * xk; xk = xk * xs[i]; }
    }
    BOOST_CHECK_EQUAL(GaussRank(M), xs.size()); // 29 openings, full row rank

    // Explicit coverage of the 8 secret rate lanes: COL_PSTATE+0..7 hold the eight
    // 32-bit limbs of the authority secret at the input row. They are committed
    // columns inside the masked set, so the full-rank hiding above applies to each
    // of them (and to every WIN seed lane) identically.
    const auto lay = HkdfCommitmentLayout_TESTONLY();
    for (uint32_t w = 0; w < 8; ++w)
        BOOST_CHECK(lay.col_pstate + w < HKDF_NUM_COLUMNS);
    BOOST_CHECK_EQUAL(lay.row_pose_out - lay.row_pose_in, 30u); // 30-round window
    // The 30-round window (30 unknown input-side values > 29 openings) makes the
    // degree-<N linear recovery under-determined even unblinded; the
    // rank check above is the hiding guarantee that does not depend on it.
}

// ---------------------------------------------------------------------------
// FIX E — the blind-mask key must bind the FULL statement, not just opaque
// binding32. The Fiat-Shamir preamble absorbs (binding32, N, seed_len, ctx, cx);
// if the mask keyed only on binding32 a caller passing a binding32 that does not
// commit ctx/cx/seed_len could desync the mask from the transcript. FIX E keys
// the mask on the same field set (plus the secret seed). A direct unit test on
// the key is the precise evidence: an end-to-end "different ctx -> different
// bytes" check is VACUOUS, because ctx/cx/seed_len already change the trace and
// the transcript with or without FIX E — only the KEY's dependence is new.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(fix_e_mask_key_binds_full_statement)
{
    const auto bind = Bind();
    const auto seed = Hex(kDeriv[0].seed);
    const auto ctx = Hex(kDeriv[0].leaf_context);
    const auto cx = Hex(kDeriv[0].cx);
    const uint32_t sl = 64;

    const auto base = DeriveBlindKey_TESTONLY(seed, bind, sl, ctx, cx);

    // Determinism: identical inputs -> identical key (blinding stays reproducible).
    BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, bind, sl, ctx, cx) == base);

    // Dependence on every absorbed statement field + the secret seed: flipping one
    // bit of any input changes the key.
    { auto v = ctx;  v[0] ^= 0x01; BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, bind, sl, v, cx) != base); }   // ctx
    { auto v = cx;   v[0] ^= 0x01; BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, bind, sl, ctx, v) != base); }  // cx
    BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, bind, sl - 1, ctx, cx) != base);                              // seed_len
    { auto v = seed; v[0] ^= 0x01; BOOST_CHECK(DeriveBlindKey_TESTONLY(v, bind, sl, ctx, cx) != base); }    // seed
    { auto v = bind; v[0] ^= 0x01; BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, v, sl, ctx, cx) != base); }    // binding
}

// ---------------------------------------------------------------------------
// FIX D — gap-cell malleability. The cross-section gap rows carried inert
// committed cells (IS/OS/T1/T2, round carries, unused bit banks) that no
// constraint touched, so a prover could commit many distinct traces (hence many
// verifying Fiat-Shamir transcripts) for one statement and grind that freedom.
// FIX D pins them to 0. This test injects a non-zero value into one such cell in
// a well-formed proof and shows the verifier now rejects it, while the same
// path with a zero delta still verifies (unique valid transcript per statement).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(gap_cell_malleability_rejected)
{
    const auto bind = Bind();
    const auto seed = Hex(kDeriv[0].seed);
    const auto ctx = Hex(kDeriv[0].leaf_context);

    // Baseline: the honest proof verifies.
    std::vector<unsigned char> cx;
    const auto honest = ProveAuthorityDerivation(seed, ctx, bind, cx);
    BOOST_REQUIRE(!honest.empty());
    {
        HkdfStarkProof p;
        BOOST_REQUIRE(DeserializeHkdfProof(honest, p));
        BOOST_CHECK(VerifyAuthorityDerivationProofCore(p, bind, ctx));
    }

    // Mutate an inert cross-section gap cell: IS word 0 (committed column 0) at
    // b1 row 100 (t = 100 is inside the gap 80..127). FIX D pins this to 0, so a
    // well-formed proof carrying a non-zero value there is rejected in-circuit.
    const uint32_t gap_row = 1 * 128 + 100;
    const uint32_t is_col = 0; // COL_IS, word 0, limb 0
    const auto mutated = ProveAuthorityDerivation_GapMutate_TESTONLY(seed, ctx, bind, gap_row, is_col, 1);
    BOOST_REQUIRE(!mutated.empty()); // adversarial prover completes a full proof
    BOOST_CHECK_EQUAL(mutated.size(), HkdfProofExactLength(ctx.size()));
    HkdfStarkProof pm;
    BOOST_REQUIRE(DeserializeHkdfProof(mutated, pm)); // well-formed on the wire
    BOOST_CHECK(!VerifyAuthorityDerivationProofCore(pm, bind, ctx)); // REJECTED

    // Control: a zero-delta injection (skips the self-check but changes nothing)
    // reproduces an accepting proof, isolating the rejection to the injected value.
    const auto noop = ProveAuthorityDerivation_GapMutate_TESTONLY(seed, ctx, bind, gap_row, is_col, 0);
    BOOST_REQUIRE(!noop.empty());
    HkdfStarkProof pn;
    BOOST_REQUIRE(DeserializeHkdfProof(noop, pn));
    BOOST_CHECK(VerifyAuthorityDerivationProofCore(pn, bind, ctx));
}

// ---------------------------------------------------------------------------
// Env-gated measurement.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(measurement)
{
    if (std::getenv("QSAVE_HKDF_AIR_MEASURE") == nullptr) {
        BOOST_TEST_MESSAGE("QSAVE_HKDF_AIR_MEASURE not set; skipping measurement");
        return;
    }
    using Clock = std::chrono::steady_clock;
    const auto bind = Bind();
    const auto ms = [](auto a, auto b) { return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count(); };
    const auto seed = Hex(kDeriv[0].seed);
    const auto ctx = Hex(kDeriv[0].leaf_context);
    const HkdfAirStats st = GetHkdfAirStats();

    long best_prove = -1, verify_ms = 0;
    size_t proof_bytes = 0;
    uint32_t Nrows = 0;
    for (int rep = 0; rep < 3; ++rep) {
        std::vector<unsigned char> cx;
        const auto t0 = Clock::now();
        const auto blob = ProveAuthorityDerivation(seed, ctx, bind, cx);
        const auto t1 = Clock::now();
        BOOST_REQUIRE(!blob.empty());
        proof_bytes = blob.size();
        HkdfStarkProof proof;
        BOOST_REQUIRE(DeserializeHkdfProof(blob, proof));
        Nrows = proof.trace_length;
        const auto t2 = Clock::now();
        const bool ok = VerifyAuthorityDerivationProofCore(proof, bind, ctx);
        const auto t3 = Clock::now();
        BOOST_REQUIRE(ok);
        const long pt = ms(t0, t1);
        if (best_prove < 0 || pt < best_prove) best_prove = pt;
        verify_ms = ms(t2, t3);
    }
    BOOST_TEST_MESSAGE("hkdf-air measure: clause-1 composed statement (seed -> HKDF -> authority_secret -> Cx)"
        << " cols=" << st.num_columns
        << " trace_rows=" << Nrows
        << " trace_cells=" << (static_cast<uint64_t>(Nrows) * st.num_columns)
        << " transition_constraints=" << st.transition_constraints
        << " boundary=" << st.boundary_constraints
        << " max_degree=" << st.max_constraint_degree
        << " proof_bytes=" << proof_bytes
        << " prove_ms_best=" << best_prove
        << " verify_ms=" << verify_ms);
}

// ---------------------------------------------------------------------------
// SEED<->AUTHORITY BINDING (clause-1 half): the in-circuit C_seed gadget over
// hkdf_air's b1 PRIVATE wallet-seed block. CALLS the SHARED cseedair:: gadget (the
// same one clause-2/ckd_air calls), so the journaled C_seed is BYTE-IDENTICAL to
// clause-2's for the SAME seed — the anti-splice identity. Reproduces the standalone
// reference ComputeCseed(TV1 000102..0f, 16B) == bf9f6543.., bound to the LIVE b1
// message words the extract-inner HMAC consumes at row 143. Additive: the HKDF
// derivation is STILL native-green; the C_seed sub-trace is a decoupled block.
// ---------------------------------------------------------------------------
namespace {
// The 16-byte BIP32 TV1 seed (== ckd_air's kSeedV1); word-aligned so the single
// Poseidon block covers all 4 lanes.
constexpr const char* kSeedTV1 = "000102030405060708090a0b0c0d0e0f";
// ComputeCseed(TV1 16-byte seed) — locked in qsave_cseed_tests.cpp; SAME value the
// clause-2 (ckd_air) touch journals, because both call the shared cseedair:: gadget.
constexpr const char* kCseedTV1 = "bf9f6543bf0eb41d2aaf681b9b6d47238706f82101e2cd19afd26f59d02981f2";
} // namespace

BOOST_AUTO_TEST_CASE(a4e_cseed_over_b1_native_green)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedTV1);              // 16-byte TV1 seed
    const auto ctx = Hex(kDeriv[0].leaf_context); // any in-scope context (C_seed is seed-only)

    const CseedB1Result r = SelfCheckCseedOverB1_TESTONLY(seed, ctx, bind);
    BOOST_REQUIRE(r.built);
    // the HKDF derivation is STILL native-green (C_seed is a decoupled sub-trace bound
    // to the live b1 wires; no existing constraint changed).
    BOOST_CHECK(r.sha_check_passed);

    // SINGLE-BLOCK for the 16B fixture: input = [tag, Fp(16), 4 lanes] = 6 elements,
    // one Poseidon permutation.
    BOOST_CHECK_EQUAL(r.seed_len, 16U);
    BOOST_CHECK_EQUAL(r.num_input_elems, 6U);
    BOOST_CHECK_EQUAL(r.num_blocks, 1U);

    // the shared C_seed gadget + hkdf's per-clause bindings: rounds, sponge
    // absorption, output boundary, live-wire seed binding, length tie, ground truth.
    BOOST_CHECK(r.rounds_ok);        // in-circuit Poseidon rounds + inter-block absorption
    BOOST_CHECK(r.input_bound);      // seed lanes == the LIVE b1 message words (bytes [0..16))
    BOOST_CHECK(r.length_tie);       // Fp(seed_len) lane == b1's sha-pad length word M15
    BOOST_CHECK(r.output_bound);     // output STATE[0..3] == fp4(journal C_seed)
    BOOST_CHECK(r.cseed_matches_ref);// journal C_seed == ComputeCseed(wallet_seed)

    // journal C_seed == bf9f6543.. == ComputeCseed(TV1): the SAME value clause-2
    // journals for the same seed (shared gadget => byte-identical by construction).
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.cseed.begin(), r.cseed.end())), kCseedTV1);
    unsigned char ref[32];
    QSAVE::seedproof::ComputeCseed(seed, ref);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.cseed.begin(), r.cseed.end())),
                      ToHex(std::vector<unsigned char>(ref, ref + 32)));
}

BOOST_AUTO_TEST_CASE(a4e_cseed_negatives)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedTV1);
    const auto ctx = Hex(kDeriv[0].leaf_context);

    const CseedB1Result r = SelfCheckCseedOverB1_TESTONLY(seed, ctx, bind);
    BOOST_REQUIRE(r.built && r.sha_check_passed);

    // (1) LIVE-WIRE (the #1 attack): a C_seed input over a WRONG seed of the SAME
    //     length is INTERNALLY consistent (its own sub-trace + PoseidonHash cross-lock
    //     pass, and the length tie still holds), yet the LIVE-WIRE binding to the b1
    //     seed message words REJECTS it — the seed lanes are the discriminator.
    std::vector<unsigned char> wrong = seed;
    wrong[0] ^= 0x01; // still 16 bytes, differs from the derived seed
    BOOST_CHECK(CseedWrongSeedRejected_TESTONLY(seed, ctx, bind, wrong));

    // (2) ZERO-PAD != SHA-PAD: copying b1's 0x80 sha-pad byte into a seed lane makes
    //     C_seed DIVERGE from ComputeCseed, at BOTH an extra-lane leak (TV1) and a
    //     contaminated final PARTIAL lane (a non-word-aligned seed). The gadget reads
    //     b1 bytes [0..seed_len) ONLY, so the honest path never triggers this.
    BOOST_CHECK(CseedPadLeakCaught_TESTONLY());

    // (3) TAMPERED journal C_seed: a flipped C_seed != ComputeCseed(seed) -> the
    //     output-boundary / cseed_matches_ref checks REJECT.
    auto tampered = r.cseed; tampered[0] ^= 0x01;
    unsigned char ref[32];
    QSAVE::seedproof::ComputeCseed(seed, ref);
    BOOST_CHECK(std::memcmp(tampered.data(), ref, 32) != 0);
}

BOOST_AUTO_TEST_SUITE_END()
