// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: authority-commitment AIR tests.
//
// Locks the in-circuit commitment gadget against the ground-truth fixture
// (seedproof_vectors.v1.json):
//   * commitment_parity: secret -> Cx (the KEYSTONE parity vectors).
//   * authority_secret_derivation: wallet_seed -> authority_secret -> Cx, where
//     the seed->authority_secret step is the native HKDF (statement.cpp
//     DeriveAuthoritySecret, itself libcrypto/fixture-locked) and the
//     authority_secret->Cx step is PROVED + STARK-VERIFIED by this gadget with
//     the secret as a PRIVATE witness.
// The out-of-circuit reference is additionally cross-checked against
// statement::AuthorityCommitment (the standard Poseidon sponge). Round-trips
// real STARK proofs through the prover, deserializer and verifier, and rejects
// the soundness negatives (foreign Cx; a wrong-seed proof cannot be reused
// against the fixture Cx).
//
// Production-shape measurement:
//   QSAVE_COMMIT_AIR_MEASURE=1 ./build/bin/test_bitcoin \
//     --run_test=qsave_commit_air_tests/measurement

#include <test/util/qsave_commit_air.h>
#include <consensus/qsave/seedproof/statement.h>

#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstdlib>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::commitair;

BOOST_FIXTURE_TEST_SUITE(qsave_commit_air_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> Bind() { return std::vector<unsigned char>(32, 0x5A); }

std::vector<unsigned char> Hex(const std::string& h)
{
    auto v = ParseHex(h);
    return std::vector<unsigned char>(v.begin(), v.end());
}

std::string ToHex(const std::vector<unsigned char>& v) { return HexStr(v); }

// Fixture commitment_parity vectors (secret -> Cx). 8x32-bit injective packing,
// standard round-constant Poseidon sponge (the zero-secret vector is dropped —
// COMMIT(0^32) != 0^32 now, so it carries no extra discriminating power).
struct ParityVec { const char* secret; const char* cx; };
const ParityVec kParity[] = {
    {"0707070707070707070707070707070707070707070707070707070707070707",
     "a5b9a2227cf69461086b9f873570577d3013a3426d29faae2b08c8d6d662c061"},
    {"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
     "122db3ded2e0dcc627fce0eb1846fc8c51e4940c7e2da69cd324e6f40df365d2"},
};

// Fixture authority_secret_derivation vectors (wallet_seed -> authority_secret -> Cx).
struct DerivVec { const char* seed; const char* leaf_context; const char* authority_secret; const char* cx; };
const DerivVec kDeriv[] = {
    {"5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
     "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
     "030303030303030303030303030303030303030303030303030303030303030303030303030303",
     "681979f125597cc00e1b50990b03a535e2be48763fb28f720919dc8bbb226b2d",
     "009fb09d12249482d1ef434c18c2b7729f1c457c5369be388127e8fe98bbc9cb"},
    {"0909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909",
     "030303030303030303030303030303030303030303030303030303030303030303030303030303",
     "a87fb727be6ecd6284fcfe6584497c35c378123c3fd42f5f53b4fc92ee77cad8",
     "2081db080d92f12dd58adf9f044518a5a334a649a71662c801c39000eb999150"},
};

} // namespace

// ---------------------------------------------------------------------------
// The out-of-circuit reference matches the fixture AND the chain commitment.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(reference_locks_against_fixture)
{
    const auto bind = Bind();

    // commitment_parity: ProveCommitment's Cx == fixture Cx == AuthorityCommitment.
    for (const auto& v : kParity) {
        const auto secret = Hex(v.secret);
        std::vector<unsigned char> cx;
        const auto blob = ProveCommitment(secret, bind, cx);
        BOOST_REQUIRE(!blob.empty());
        BOOST_CHECK_EQUAL(ToHex(cx), v.cx);
        unsigned char native[32];
        QSAVE::seedproof::AuthorityCommitment(secret.data(), native);
        BOOST_CHECK(std::equal(cx.begin(), cx.end(), native));
    }

    // authority_secret_derivation: native HKDF then in-circuit commitment.
    for (const auto& v : kDeriv) {
        const auto seed = Hex(v.seed);
        const auto ctx = Hex(v.leaf_context);
        unsigned char secret[32];
        QSAVE::seedproof::DeriveAuthoritySecret(seed, ctx, secret);
        BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(secret, secret + 32)), v.authority_secret);
        std::vector<unsigned char> cx;
        const auto blob = ProveCommitment(std::span<const unsigned char>(secret, 32), bind, cx);
        BOOST_REQUIRE(!blob.empty());
        BOOST_CHECK_EQUAL(ToHex(cx), v.cx);
    }
}

// ---------------------------------------------------------------------------
// Full STARK round-trip + soundness negatives.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(roundtrip_and_negatives)
{
    const auto bind = Bind();
    const auto secret = Hex(kDeriv[0].authority_secret);

    std::vector<unsigned char> cx;
    const auto blob = ProveCommitment(secret, bind, cx);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(cx.size(), 32u);
    BOOST_CHECK_EQUAL(ToHex(cx), kDeriv[0].cx);
    BOOST_CHECK_EQUAL(blob.size(), CommitProofExactLength());

    CommitStarkProof proof;
    BOOST_REQUIRE(DeserializeCommitProof(blob, proof));
    BOOST_CHECK(VerifyCommitmentProofCore(proof, bind));

    // Wrong binding rejected.
    BOOST_CHECK(!VerifyCommitmentProofCore(proof, std::vector<unsigned char>(32, 0x11)));

    // FOREIGN Cx (the confirmed attack in miniature): overwrite the journal Cx
    // with a different, self-chosen commitment. The committed trace no longer
    // opens to it, so the OOD composition identity fails -> reject.
    {
        std::vector<unsigned char> bad = blob;
        const size_t cx_off = 4 + 1 + 4 * 5 + 8; // header
        bad[cx_off] ^= 0x01;
        CommitStarkProof p2;
        BOOST_REQUIRE(DeserializeCommitProof(bad, p2));
        BOOST_CHECK(!VerifyCommitmentProofCore(p2, bind));
    }

    // Tampering every touched section must fail closed.
    const size_t cx_off = 4 + 1 + 4 * 5 + 8;
    const std::vector<size_t> offsets = {
        25,                  // grinding nonce region
        cx_off + 3,          // journal cx
        cx_off + 32 + 3,     // trace commitment
        blob.size() / 2,     // a query byte
        blob.size() - 1,     // last byte
    };
    for (size_t off : offsets) {
        std::vector<unsigned char> bad = blob;
        bad[off] ^= 0x01;
        CommitStarkProof p2;
        const bool ok = DeserializeCommitProof(bad, p2) && VerifyCommitmentProofCore(p2, bind);
        BOOST_CHECK_MESSAGE(!ok, "tampered byte at offset " << off << " was accepted");
    }

    // Truncation / extension rejected at deserialize.
    {
        std::vector<unsigned char> bad(blob.begin(), blob.end() - 1);
        CommitStarkProof p2;
        BOOST_CHECK(!DeserializeCommitProof(bad, p2));
        bad = blob; bad.push_back(0);
        BOOST_CHECK(!DeserializeCommitProof(bad, p2));
    }

    // Determinism.
    {
        std::vector<unsigned char> cx2;
        const auto blob2 = ProveCommitment(secret, bind, cx2);
        BOOST_CHECK(blob2 == blob);
    }
}

// ---------------------------------------------------------------------------
// End-to-end seed -> authority_secret -> Cx, and the wrong-seed negative.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(seed_to_cx_end_to_end_and_wrong_seed)
{
    const auto bind = Bind();

    // Both fixture derivation vectors reproduce end to end (proved + verified).
    for (const auto& v : kDeriv) {
        const auto seed = Hex(v.seed);
        const auto ctx = Hex(v.leaf_context);
        unsigned char secret[32];
        QSAVE::seedproof::DeriveAuthoritySecret(seed, ctx, secret);
        std::vector<unsigned char> cx;
        const auto blob = ProveCommitment(std::span<const unsigned char>(secret, 32), bind, cx);
        BOOST_REQUIRE(!blob.empty());
        BOOST_CHECK_EQUAL(ToHex(cx), v.cx);
        CommitStarkProof proof;
        BOOST_REQUIRE(DeserializeCommitProof(blob, proof));
        BOOST_CHECK(VerifyCommitmentProofCore(proof, bind));
    }

    // WRONG SEED: derive from a foreign seed, prove its (different) Cx, then try
    // to pass it off as the fixture Cx by overwriting the journal. The proof's
    // committed secret does not open to the fixture Cx -> reject.
    {
        const auto good = kDeriv[0];
        const auto foreign_seed = Hex(kDeriv[1].seed);
        const auto ctx = Hex(good.leaf_context);
        unsigned char foreign_secret[32];
        QSAVE::seedproof::DeriveAuthoritySecret(foreign_seed, ctx, foreign_secret);
        std::vector<unsigned char> foreign_cx;
        const auto blob = ProveCommitment(std::span<const unsigned char>(foreign_secret, 32), bind, foreign_cx);
        BOOST_REQUIRE(!blob.empty());
        BOOST_CHECK(ToHex(foreign_cx) != std::string(good.cx)); // different Cx

        // Splice the target (fixture) Cx into the journal.
        std::vector<unsigned char> spliced = blob;
        const size_t cx_off = 4 + 1 + 4 * 5 + 8;
        const auto target = Hex(good.cx);
        std::copy(target.begin(), target.end(), spliced.begin() + cx_off);
        CommitStarkProof p2;
        BOOST_REQUIRE(DeserializeCommitProof(spliced, p2));
        BOOST_CHECK(!VerifyCommitmentProofCore(p2, bind)); // wrong-seed proof rejected for the target Cx
    }
}

// ---------------------------------------------------------------------------
// Env-gated measurement.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(measurement)
{
    if (std::getenv("QSAVE_COMMIT_AIR_MEASURE") == nullptr) {
        BOOST_TEST_MESSAGE("QSAVE_COMMIT_AIR_MEASURE not set; skipping measurement");
        return;
    }
    using Clock = std::chrono::steady_clock;
    const auto bind = Bind();
    const auto ms = [](auto a, auto b) { return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count(); };
    const auto secret = Hex(kDeriv[0].authority_secret);
    const CommitAirStats st = GetCommitAirStats();

    long best_prove = -1, verify_ms = 0;
    size_t proof_bytes = 0;
    uint32_t N = 0;
    for (int rep = 0; rep < 3; ++rep) {
        std::vector<unsigned char> cx;
        const auto t0 = Clock::now();
        const auto blob = ProveCommitment(secret, bind, cx);
        const auto t1 = Clock::now();
        BOOST_REQUIRE(!blob.empty());
        proof_bytes = blob.size();
        CommitStarkProof proof;
        BOOST_REQUIRE(DeserializeCommitProof(blob, proof));
        N = proof.trace_length;
        const auto t2 = Clock::now();
        const bool ok = VerifyCommitmentProofCore(proof, bind);
        const auto t3 = Clock::now();
        BOOST_REQUIRE(ok);
        const long pt = ms(t0, t1);
        if (best_prove < 0 || pt < best_prove) best_prove = pt;
        verify_ms = ms(t2, t3);
    }
    BOOST_TEST_MESSAGE("commit-air measure: COMMIT(secret)"
        << " cols=" << st.num_columns
        << " trace_rows=" << N
        << " trace_cells=" << (static_cast<uint64_t>(N) * st.num_columns)
        << " transition_constraints=" << st.transition_constraints
        << " boundary=" << st.boundary_constraints
        << " max_degree=" << st.max_constraint_degree
        << " proof_bytes=" << proof_bytes
        << " prove_ms_best=" << best_prove
        << " verify_ms=" << verify_ms);
}

BOOST_AUTO_TEST_SUITE_END()
