// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests of the STARK pieces the seed proof shares
// (consensus/qsave/stark/field.h, transcript.h, stark_common.h) and of the
// consensus proof_public_inputs_hash helper (bundle.h).
//
//   - qsave_ppih_consensus_helper: the proof_public_inputs_hash folds
//     claims_root, qsave_messages_root and
//     direct_authorization_public_inputs_root, so a change to any
//     consensus-visible claim field or to a per-claim message changes it.
//   - fri_degree_bound_non_vacuous: the FRI final low-degree bound of
//     stark_common.h.
//   - field_reduce_cross_platform: the two reduction paths of Fp agree.
//   - transcript_domain_separation: the Fiat-Shamir channel separates domains
//     and binds a leading salt.
//
// The Poseidon and TraceHashV2 known-answer vectors are in
// qsave_poseidon_tests.cpp.

#include <consensus/qsave/bundle.h>
#include <test/util/qsave_seed_stark.h> // SEED_BLOWUP_FACTOR
#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/stark_common.h>
#include <consensus/qsave/stark/transcript.h>

#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <span>
#include <vector>

using QSAVE::stark::Fp;

BOOST_FIXTURE_TEST_SUITE(qsave_stark_tests, BasicTestingSetup)

namespace {

//! A uint256 with every byte == `b`. uint256's only integer constructor takes a
//! single uint8_t, so multi-byte fixed values are built from a 32-byte fill (the
//! same pattern as qsave_bundle_tests.cpp). // QSAVE
uint256 Fill(unsigned char b) // QSAVE
{
    return uint256{std::span<const unsigned char>{std::vector<unsigned char>(32, b)}};
}


//! Build a minimal QSAVEClaim with a populated, script-revealing
//! script_matching assertion so the PPIH helper test can tamper one field. // QSAVE
QSAVE::QSAVEClaim MakeSampleClaim(uint32_t input_index) // QSAVE
{
    QSAVE::QSAVEClaim c;
    c.input_index = input_index;
    c.prevout = COutPoint{Txid::FromUint256(Fill(0xa1)), input_index};
    c.prevout_script_type = QSAVE::PrevoutScriptType::P2TR;
    c.auth_mode = QSAVE::AuthMode::SCRIPT_POLICY_ROOT;
    c.commitment_id = Fill(0x55);
    c.policy_id = Fill(0x66);
    c.proof_descriptor_index = 0;
    c.aggregate_claim_index = input_index;
    c.claim_metadata_hash = QSAVE::EmptyClaimMetadataHash();
    // Script-revealing claim: populate the wire-carried script_matching inputs.
    c.script_matching.present = true;
    c.script_matching.script_hash = Fill(0x77);
    c.script_matching.merkle_root = Fill(0x88);
    c.script_matching.internal_key.assign(32, 0x02);
    c.script_matching.output_key.assign(32, 0x03);
    c.script_matching.taproot_leaf_script = {0x51}; // OP_1
    c.script_matching.taproot_leaf_version = 0xc0;
    return c;
}

} // namespace

// QSAVE: consensus PPIH helper test. Builds a small claims+messages subrange,
// computes proof_public_inputs_hash via the REAL bundle.h helpers, and proves it
// is deterministic and tamper-evident: changing a claim field (script_matching.
// script_hash) or a per-claim message changes the resulting hash. Phase B
// recomputes this hash for every descriptor and a proof binds to it.
BOOST_AUTO_TEST_CASE(qsave_ppih_consensus_helper)
{
    using namespace QSAVE;

    // Two-claim descriptor subrange + matching per-claim messages.
    std::vector<QSAVEClaim> claims{MakeSampleClaim(0), MakeSampleClaim(1)};
    std::vector<uint256> messages{Fill(0xAA), Fill(0xBB)};

    const uint256 network_id = Fill(0xF1);
    const uint256 activation_id = Fill(0xF2);
    const uint256 verifier_id = Fill(0xF3);
    const uint256 proof_shape_id = Fill(0xF4);
    const uint16_t proof_system_id = 0;
    const AggregationMode mode = AggregationMode::PER_TRANSACTION;
    const uint32_t first_claim_index = 0;
    const uint32_t claim_count = static_cast<uint32_t>(claims.size());

    auto ppih_of = [&](const std::vector<QSAVEClaim>& cs,
                       const std::vector<uint256>& ms) {
        return ProofPublicInputsHash(
            network_id, activation_id, proof_system_id, verifier_id, proof_shape_id,
            mode, first_claim_index, claim_count,
            ClaimsRoot(cs), QsaveMessagesRoot(ms),
            DirectStarkAuthorizationProofsRoot(),
            DirectAuthorizationPublicInputsRoot(cs));
    };

    // Deterministic: same inputs -> same hash, and nonzero.
    const uint256 ppih = ppih_of(claims, messages);
    BOOST_CHECK(ppih == ppih_of(claims, messages));
    BOOST_CHECK(ppih != uint256{});

    // Tamper a claim field (script_matching.script_hash) -> hash changes.
    std::vector<QSAVEClaim> claims_tampered = claims;
    claims_tampered[1].script_matching.script_hash = Fill(0x99);
    BOOST_CHECK(ppih != ppih_of(claims_tampered, messages));

    // Tamper another script_matching field (taproot_leaf_version) -> hash changes,
    // proving the wire-carried P2TR extras are folded into the PPIH.
    std::vector<QSAVEClaim> claims_leaf = claims;
    claims_leaf[0].script_matching.taproot_leaf_version = 0x00;
    BOOST_CHECK(ppih != ppih_of(claims_leaf, messages));

    // Tamper a per-claim message -> hash changes (qsave_messages_root binding).
    std::vector<uint256> messages_tampered = messages;
    messages_tampered[0] = Fill(0xCC);
    BOOST_CHECK(ppih != ppih_of(claims, messages_tampered));
}

//! Regression test: the FRI final low-degree bound must be NON-VACUOUS and
//! tied to the rate = MAX_CONSTRAINT_DEGREE/blowup, i.e.
//!   final_poly_len = MAX_CONSTRAINT_DEGREE * final_domain / blowup_factor
//! with final_poly_len < final_domain (so the low-degree test actually constrains
//! the polynomial). The old (forgeable) bound was final_domain/2. This pins the
//! formula so a regression to a vacuous bound is caught without making a proof.
BOOST_AUTO_TEST_CASE(fri_degree_bound_non_vacuous)
{
    // The blowup factor every seed-proof AIR uses.
    const uint32_t blowup = QSAVE::seedproof::SEED_BLOWUP_FACTOR;
    BOOST_REQUIRE_EQUAL(blowup, 128u);

    auto bound = [&](uint32_t final_domain) {
        uint32_t len{0};
        BOOST_REQUIRE(QSAVE::stark::FinalFriPolynomialLength(final_domain, blowup, len));
        return len;
    };

    // Canonical case from the verifier comment: final_domain = 2*blowup -> len = 16.
    BOOST_CHECK_EQUAL(bound(2 * blowup), QSAVE::stark::MAX_CONSTRAINT_DEGREE * 2u);
    BOOST_CHECK_EQUAL(bound(2 * blowup), 16u);

    // Non-vacuous across the valid range of FRI final domains: the bound is a fixed
    // fraction (8/128 = 1/16) of the domain, strictly less than it.
    for (uint32_t fd = blowup; fd <= 64u * blowup; fd *= 2) {
        const uint32_t len = bound(fd);
        BOOST_CHECK(len > 0);          // not degenerate
        BOOST_CHECK(len < fd);         // non-vacuous low-degree test
        BOOST_CHECK_EQUAL(len, fd / 16u); // rate-tied (8/128), not the old fd/2
    }

    // Prover and verifier share this helper. Degenerate zero-length final
    // bounds fail closed instead of being clamped by the prover and rejected by
    // the verifier.
    uint32_t len{42};
    BOOST_CHECK(!QSAVE::stark::FinalFriDomainSize(0, 0, len));
    BOOST_CHECK_EQUAL(len, 0u);
    BOOST_CHECK(!QSAVE::stark::FinalFriPolynomialLength(1, blowup, len));
    BOOST_CHECK_EQUAL(len, 0u);
    BOOST_CHECK(!QSAVE::stark::FinalFriPolynomialLength(0, blowup, len));
    BOOST_CHECK_EQUAL(len, 0u);
    BOOST_CHECK(!QSAVE::stark::FinalFriPolynomialLength(blowup, 0, len));
    BOOST_CHECK_EQUAL(len, 0u);
}

//! Regression test. Fp::operator* selects a 128-bit reduction
//! by `#ifdef __SIZEOF_INT128__`. The non-__int128 fallback (ReduceFull64 + the
//! manual 64x64->128 multiply) MUST be byte-identical to the __int128 reference
//! (ReduceFull / native product) or a node built without the extension computes
//! different field arithmetic — hence different Fiat-Shamir challenges, FRI
//! results and Merkle roots — and splits consensus. This test runs on the
//! __int128 reference build and cross-checks the fallback against the reference
//! over edge and random products.
BOOST_AUTO_TEST_CASE(field_reduce_cross_platform)
{
#ifdef __SIZEOF_INT128__
    constexpr uint64_t P = Fp::MODULUS;
    // Deterministic xorshift64 (fixed seed) so the vector set never varies.
    uint64_t s = 0x9E3779B97F4A7C15ULL;
    auto next = [&s]() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; };

    auto check = [&](uint64_t a, uint64_t b) {
        __uint128_t prod = static_cast<__uint128_t>(a) * static_cast<__uint128_t>(b);
        uint64_t lo = static_cast<uint64_t>(prod);
        uint64_t hi = static_cast<uint64_t>(prod >> 64);
        uint64_t ref = Fp::ReduceFull(prod);
        // (1) the reference path equals the true mathematical residue;
        BOOST_CHECK_EQUAL(ref, static_cast<uint64_t>(prod % P));
        // (2) the 64-bit emulated reduction is byte-identical to the reference;
        BOOST_CHECK_EQUAL(Fp::ReduceFull64(lo, hi), ref);
        // (3) operator* on canonical reps equals the true product residue.
        uint64_t am = a % P, bm = b % P;
        uint64_t expect = static_cast<uint64_t>((static_cast<__uint128_t>(am) * bm) % P);
        BOOST_CHECK_EQUAL((Fp(am) * Fp(bm)).m_val, expect);
    };

    const uint64_t edges[] = {0, 1, 2, 3, P - 1, P - 2, P,
                              0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL,
                              0x00000000FFFFFFFFULL, 0x0000000100000000ULL};
    for (uint64_t a : edges)
        for (uint64_t b : edges) check(a, b);
    for (int i = 0; i < 200000; ++i) check(next(), next());
#else
    BOOST_CHECK(true); // reference path unavailable; nothing to cross-check here.
#endif
}

//! Fiat-Shamir domain plumbing (transcript.h). Locks: (a) the default channel
//! is squeeze-identical to an explicit "STARKv1" channel; (b) the "STARKv2"
//! domain separates; (c) a salt absorbed first shifts every later challenge,
//! so a proof with one salt bit changed draws other challenges. // QSAVE
BOOST_AUTO_TEST_CASE(transcript_domain_separation)
{
    using QSAVE::stark::FiatShamirChannel;
    FiatShamirChannel def;
    FiatShamirChannel v1("STARKv1");
    FiatShamirChannel v2("STARKv2");
    const unsigned char msg[4] = {'t', 'e', 's', 't'};
    def.Absorb(msg, 4);
    v1.Absorb(msg, 4);
    v2.Absorb(msg, 4);
    const Fp a = def.SqueezeField();
    const Fp b = v1.SqueezeField();
    const Fp c = v2.SqueezeField();
    BOOST_CHECK(a == b);   // default ctor == explicit "STARKv1"
    BOOST_CHECK(a != c);   // "STARKv2" domain-separates

    FiatShamirChannel with_salt("STARKv2");
    unsigned char salt1[32] = {};
    salt1[0] = 0x01;
    with_salt.Absorb(salt1, 32);
    with_salt.Absorb(msg, 4);
    FiatShamirChannel zero_salt("STARKv2");
    unsigned char salt0[32] = {};
    zero_salt.Absorb(salt0, 32);
    zero_salt.Absorb(msg, 4);
    BOOST_CHECK(with_salt.SqueezeField() != zero_salt.SqueezeField());
}

BOOST_AUTO_TEST_SUITE_END()
