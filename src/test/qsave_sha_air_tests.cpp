// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: SHA-256 / SHA-512 / HMAC-SHA512 AIR tests.
//
// Locks the gadget against KNOWN-ANSWER vectors: NIST SHA-256/SHA-512 KATs
// ("abc" and ""), and the BIP32 HMAC-SHA512 vector (HMAC("Bitcoin seed",
// 000102..0f) = master private key || chain code). The out-of-circuit reference
// used by the witness generator is additionally cross-checked, byte-for-byte,
// against libbitcoin_crypto (CSHA256/CSHA512/CHMAC_SHA512 — the repo's vendored
// independent implementation). Round-trips real STARK proofs through the prover,
// deserializer and verifier, and tamper-rejects (wrong digest, wrong message).
//
// The production-shape measurement runs via the env-gated case at the bottom:
//   QSAVE_SHA_AIR_MEASURE=1 ./build/bin/test_bitcoin \
//     --run_test=qsave_sha_air_tests/measurement

#include <consensus/qsave/seedproof/sha_air.h>

#include <crypto/hmac_sha512.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstdlib>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::shaair;

BOOST_FIXTURE_TEST_SUITE(qsave_sha_air_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> Bind() { return std::vector<unsigned char>(32, 0x5A); }

std::vector<unsigned char> Bytes(const std::string& s)
{
    return std::vector<unsigned char>(s.begin(), s.end());
}

std::vector<unsigned char> Hex(const std::string& h)
{
    auto v = ParseHex(h);
    return std::vector<unsigned char>(v.begin(), v.end());
}

std::string ToHex(const std::vector<unsigned char>& v)
{
    return HexStr(v);
}

} // namespace

// ---------------------------------------------------------------------------
// Reference locks: the witness generator's digests match libbitcoin_crypto AND
// the published NIST/BIP32 KATs, before any proving.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(reference_locks_against_kats_and_libcrypto)
{
    const auto bind = Bind();

    // SHA-256("abc"), SHA-256("").
    {
        std::vector<unsigned char> d;
        ProveSha(ShaVariant::SHA256, Bytes("abc"), bind, d); // digest_out only
        BOOST_CHECK_EQUAL(ToHex(d), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        unsigned char lib[32];
        CSHA256().Write(reinterpret_cast<const unsigned char*>("abc"), 3).Finalize(lib);
        BOOST_CHECK(std::equal(d.begin(), d.end(), lib));
    }
    {
        std::vector<unsigned char> d;
        ProveSha(ShaVariant::SHA256, {}, bind, d);
        BOOST_CHECK_EQUAL(ToHex(d), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    // SHA-512("abc"), SHA-512("").
    {
        std::vector<unsigned char> d;
        ProveSha(ShaVariant::SHA512, Bytes("abc"), bind, d);
        BOOST_CHECK_EQUAL(ToHex(d),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
        unsigned char lib[64];
        CSHA512().Write(reinterpret_cast<const unsigned char*>("abc"), 3).Finalize(lib);
        BOOST_CHECK(std::equal(d.begin(), d.end(), lib));
    }
    {
        std::vector<unsigned char> d;
        ProveSha(ShaVariant::SHA512, {}, bind, d);
        BOOST_CHECK_EQUAL(ToHex(d),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    }
    // HMAC-SHA512("Bitcoin seed", 000102..0f) — BIP32 test vector 1 master node
    // (private key || chain code). Cross-checked against CHMAC_SHA512.
    {
        const auto key = Bytes("Bitcoin seed");
        const auto data = Hex("000102030405060708090a0b0c0d0e0f");
        std::vector<unsigned char> mac;
        ProveHmacSha512(key, data, bind, mac); // mac_out only
        BOOST_CHECK_EQUAL(ToHex(mac),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
            "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508");
        unsigned char lib[64];
        CHMAC_SHA512(key.data(), key.size()).Write(data.data(), data.size()).Finalize(lib);
        BOOST_CHECK(std::equal(mac.begin(), mac.end(), lib));
    }
}

// ---------------------------------------------------------------------------
// SHA-256 in-circuit round-trip + negatives.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(sha256_roundtrip_and_negatives)
{
    const auto bind = Bind();
    const auto msg = Bytes("abc");

    std::vector<unsigned char> digest;
    const auto blob = ProveSha(ShaVariant::SHA256, msg, bind, digest);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(blob.size(), ShaProofExactLength(ShaVariant::SHA256, ShaTraceLength(ShaVariant::SHA256, msg.size())));

    ShaStarkProof proof;
    BOOST_REQUIRE(DeserializeShaProof(blob, proof));
    BOOST_CHECK(VerifyShaProofCore(proof, msg, bind));

    // Wrong binding rejected.
    BOOST_CHECK(!VerifyShaProofCore(proof, msg, std::vector<unsigned char>(32, 0x11)));
    // Wrong message rejected.
    BOOST_CHECK(!VerifyShaProofCore(proof, Bytes("abd"), bind));

    // Tampering: every touched section must fail closed.
    const size_t digest_off = 34; // header is 34 bytes
    const std::vector<size_t> offsets = {
        26,                     // grinding nonce
        digest_off + 5,         // public digest
        digest_off + 32 + 3,    // trace commitment
        blob.size() / 2,        // a query byte
        blob.size() - 1,        // last byte
    };
    for (size_t off : offsets) {
        std::vector<unsigned char> bad = blob;
        bad[off] ^= 0x01;
        ShaStarkProof p2;
        const bool ok = DeserializeShaProof(bad, p2) && VerifyShaProofCore(p2, msg, bind);
        BOOST_CHECK_MESSAGE(!ok, "tampered byte at offset " << off << " was accepted");
    }
    // Truncation / extension rejected at deserialize.
    {
        std::vector<unsigned char> bad(blob.begin(), blob.end() - 1);
        ShaStarkProof p2;
        BOOST_CHECK(!DeserializeShaProof(bad, p2));
        bad = blob; bad.push_back(0);
        BOOST_CHECK(!DeserializeShaProof(bad, p2));
    }

    // SHA-256("") round-trip (padding-only block).
    {
        std::vector<unsigned char> d2;
        const auto blob2 = ProveSha(ShaVariant::SHA256, {}, bind, d2);
        BOOST_REQUIRE(!blob2.empty());
        ShaStarkProof p2;
        BOOST_REQUIRE(DeserializeShaProof(blob2, p2));
        BOOST_CHECK(VerifyShaProofCore(p2, {}, bind));
    }

    // Determinism.
    {
        std::vector<unsigned char> d3;
        const auto blob3 = ProveSha(ShaVariant::SHA256, msg, bind, d3);
        BOOST_CHECK(blob3 == blob);
    }
}

// ---------------------------------------------------------------------------
// SHA-512 in-circuit round-trip + negative (80 rounds padded to 128).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(sha512_roundtrip_and_negative)
{
    const auto bind = Bind();
    const auto msg = Bytes("abc");

    std::vector<unsigned char> digest;
    const auto blob = ProveSha(ShaVariant::SHA512, msg, bind, digest);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(blob.size(), ShaProofExactLength(ShaVariant::SHA512, ShaTraceLength(ShaVariant::SHA512, msg.size())));

    ShaStarkProof proof;
    BOOST_REQUIRE(DeserializeShaProof(blob, proof));
    BOOST_CHECK(VerifyShaProofCore(proof, msg, bind));
    BOOST_CHECK(!VerifyShaProofCore(proof, Bytes("abd"), bind));

    // Wrong-digest negative: overwrite the public digest with SHA-512("abd").
    {
        unsigned char other[64];
        CSHA512().Write(reinterpret_cast<const unsigned char*>("abd"), 3).Finalize(other);
        std::vector<unsigned char> bad = blob;
        std::memcpy(bad.data() + 34, other, 64);
        ShaStarkProof p2;
        BOOST_REQUIRE(DeserializeShaProof(bad, p2));
        BOOST_CHECK(!VerifyShaProofCore(p2, msg, bind));
    }
}

// ---------------------------------------------------------------------------
// HMAC-SHA512 in-circuit round-trip (BIP32 vector) — inner + outer blocks in
// one trace. This is the primitive a derivation step is composed of.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(hmac_sha512_bip32_roundtrip)
{
    const auto bind = Bind();
    const auto key = Bytes("Bitcoin seed");
    const auto data = Hex("000102030405060708090a0b0c0d0e0f");

    std::vector<unsigned char> mac;
    const auto blob = ProveHmacSha512(key, data, bind, mac);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(ToHex(mac),
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508");

    ShaStarkProof proof;
    BOOST_REQUIRE(DeserializeShaProof(blob, proof));
    BOOST_CHECK(VerifyHmacSha512ProofCore(proof, key, data, bind));
    // Wrong data rejected.
    BOOST_CHECK(!VerifyHmacSha512ProofCore(proof, key, Hex("000102030405060708090a0b0c0d0eff"), bind));
}

// ---------------------------------------------------------------------------
// Env-gated measurement.
//   QSAVE_SHA_AIR_MEASURE=1 ./build/bin/test_bitcoin \
//     --run_test=qsave_sha_air_tests/measurement
// Run under /usr/bin/time -l for prover peak RSS.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(measurement)
{
    if (std::getenv("QSAVE_SHA_AIR_MEASURE") == nullptr) {
        BOOST_TEST_MESSAGE("QSAVE_SHA_AIR_MEASURE not set; skipping measurement");
        return;
    }
    using Clock = std::chrono::steady_clock;
    const auto bind = Bind();
    const auto ms = [](auto a, auto b) { return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count(); };

    struct Case { const char* name; ShaVariant v; bool hmac; };
    const auto key = Bytes("Bitcoin seed");
    const auto data = Hex("000102030405060708090a0b0c0d0e0f");
    const auto abc = Bytes("abc");

    for (int which = 0; which < 3; ++which) {
        const char* name = which == 0 ? "SHA-256(abc)" : which == 1 ? "SHA-512(abc)" : "HMAC-SHA512(BIP32)";
        const ShaVariant v = which == 0 ? ShaVariant::SHA256 : ShaVariant::SHA512;
        const ShaAirStats st = GetShaAirStats(v);
        long best_prove = -1, verify_ms = 0;
        size_t proof_bytes = 0;
        uint32_t N = 0;
        for (int rep = 0; rep < 3; ++rep) {
            std::vector<unsigned char> out;
            const auto t0 = Clock::now();
            std::vector<unsigned char> blob =
                which == 2 ? ProveHmacSha512(key, data, bind, out)
                           : ProveSha(v, abc, bind, out);
            const auto t1 = Clock::now();
            BOOST_REQUIRE(!blob.empty());
            proof_bytes = blob.size();
            ShaStarkProof proof;
            BOOST_REQUIRE(DeserializeShaProof(blob, proof));
            N = proof.trace_length;
            const auto t2 = Clock::now();
            const bool ok = which == 2 ? VerifyHmacSha512ProofCore(proof, key, data, bind)
                                       : VerifyShaProofCore(proof, abc, bind);
            const auto t3 = Clock::now();
            BOOST_REQUIRE(ok);
            const long pt = ms(t0, t1);
            if (best_prove < 0 || pt < best_prove) best_prove = pt;
            verify_ms = ms(t2, t3);
        }
        BOOST_TEST_MESSAGE("sha-air measure: " << name
            << " cols=" << st.num_columns
            << " trace_rows=" << N
            << " trace_cells=" << (static_cast<uint64_t>(N) * st.num_columns)
            << " transition_constraints=" << st.transition_constraints
            << " boundary_per_block=" << st.boundary_constraints
            << " max_degree=" << st.max_constraint_degree
            << " proof_bytes=" << proof_bytes
            << " prove_ms_best=" << best_prove
            << " verify_ms=" << verify_ms);
    }
}

BOOST_AUTO_TEST_CASE(sha256_perfect_zk_masking_and_rank)
{
    using namespace QSAVE::seedproof::shaair;
    using QSAVE::stark::Fp;

    const std::vector<unsigned char> msg(33, 0x02); // 33-byte serP-sized input (1 block, N=64)
    const std::array<unsigned char, 32> bind{};
    std::vector<unsigned char> dig_bl, dig_unb;

    const auto bl_bytes = ProveSha(ShaVariant::SHA256, msg, bind, dig_bl);
    const auto unb_bytes = ProveShaUnblinded_TESTONLY(ShaVariant::SHA256, msg, bind, dig_unb);
    BOOST_REQUIRE(!bl_bytes.empty() && !unb_bytes.empty());
    BOOST_CHECK_EQUAL(bl_bytes.size(), unb_bytes.size());
    BOOST_CHECK(dig_bl == dig_unb);

    ShaStarkProof bl, unb;
    BOOST_REQUIRE(DeserializeShaProof(bl_bytes, bl));
    BOOST_REQUIRE(DeserializeShaProof(unb_bytes, unb));
    BOOST_CHECK(VerifyShaProofCore(bl, msg, bind));
    BOOST_CHECK(VerifyShaProofCore(unb, msg, bind));

    ShaOodQueryPoints bp, up;
    BOOST_REQUIRE(ShaOodQueryPoints_TESTONLY(bl, msg, bind, bp));
    BOOST_REQUIRE(ShaOodQueryPoints_TESTONLY(unb, msg, bind, up));
    BOOST_CHECK(!bp.delta.IsZero());

    // Unblinded R(x_i) == 0; blinded R(x_i) nonzero and fri_final masked.
    for (const Fp& rv : up.rand_vals) BOOST_CHECK(rv.IsZero());
    size_t nz = 0;
    for (const Fp& rv : bp.rand_vals) if (!rv.IsZero()) ++nz;
    BOOST_CHECK_EQUAL(nz, bp.rand_vals.size());
    BOOST_CHECK(bp.fri_final_coeffs != up.fri_final_coeffs);

    // Full-rank check on S = {z, z_g} U {x_i} U {g*x_i} against B+1 = 65 mask coefficients.
    const uint32_t N = bl.trace_length;
    const uint32_t Bp1 = SHA_BLIND_DEGREE + 1; // 65
    std::vector<Fp> S;
    auto add_u = [&](const Fp& p) {
        for (const Fp& e : S) if (e == p) return;
        S.push_back(p);
    };
    add_u(bp.z); add_u(bp.z_g);
    for (const Fp& x : bp.query_x) { add_u(x); add_u(x * bp.omega_trace); }
    BOOST_CHECK_LE(S.size(), static_cast<size_t>(Bp1));

    // Gaussian elimination over Fp for |S| x (B+1) Vandermonde scaled by Z_H(p).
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

    // Tamper negative: flipping a byte in query_rand_vals rejects.
    {
        ShaStarkProof bad = bl;
        bad.query_rand_vals[0] = bad.query_rand_vals[0] + Fp::One();
        BOOST_CHECK(!VerifyShaProofCore(bad, msg, bind));
    }

    BOOST_TEST_MESSAGE("SHA-256 perfect-ZK masking: N=" << N << " |S|=" << S.size()
                       << " rank=" << rank << "/" << S.size() << " proof_bytes=" << bl_bytes.size());
}

BOOST_AUTO_TEST_SUITE_END()
