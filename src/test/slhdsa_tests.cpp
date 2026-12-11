// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for SLH-DSA (FIPS 205) verification, key generation and
// signing (crypto/slhdsa.h, crypto/slhdsa_sign.h).
//
// Known answers come from a committed subset of the official NIST ACVP vectors
// (test/data/qsave/slhdsa_acvp_subset.json, made by
// contrib/qsave/slhdsa/make_acvp_subset.py). The complete official files are
// run by the standalone test_slhdsa_acvp binary.
//
// A green honest run does not establish soundness: the bulk of this file is
// the negative suite of test/slhdsa_negatives.h, run for every parameter set.

#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_sign.h>
#include <test/data/qsave/slhdsa_acvp_subset.json.h>
#include <test/slhdsa_negatives.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

const slhdsa::ParamSet ALL_SETS[] = {
    slhdsa::ParamSet::SHA2_128S, slhdsa::ParamSet::SHA2_128F, slhdsa::ParamSet::SHA2_192S,
    slhdsa::ParamSet::SHA2_192F, slhdsa::ParamSet::SHA2_256S, slhdsa::ParamSet::SHA2_256F,
};

std::optional<slhdsa::ParamSet> SetFromName(const std::string& name)
{
    for (slhdsa::ParamSet ps : ALL_SETS) {
        if (name == slhdsa::GetParams(ps)->name) return ps;
    }
    return std::nullopt;
}

const UniValue& Subset()
{
    static const UniValue v = [] {
        UniValue u;
        BOOST_REQUIRE(u.read(json_tests::slhdsa_acvp_subset));
        return u;
    }();
    return v;
}

} // namespace

BOOST_AUTO_TEST_SUITE(slhdsa_tests)

// FIPS 205 Table 2: public key and signature sizes, and fail-closed lookup.
BOOST_AUTO_TEST_CASE(parameter_table)
{
    struct Row { slhdsa::ParamSet ps; const char* name; uint32_t n; size_t pk; size_t sig; };
    const Row rows[] = {
        {slhdsa::ParamSet::SHA2_128S, "SLH-DSA-SHA2-128s", 16, 32, 7856},
        {slhdsa::ParamSet::SHA2_128F, "SLH-DSA-SHA2-128f", 16, 32, 17088},
        {slhdsa::ParamSet::SHA2_192S, "SLH-DSA-SHA2-192s", 24, 48, 16224},
        {slhdsa::ParamSet::SHA2_192F, "SLH-DSA-SHA2-192f", 24, 48, 35664},
        {slhdsa::ParamSet::SHA2_256S, "SLH-DSA-SHA2-256s", 32, 64, 29792},
        {slhdsa::ParamSet::SHA2_256F, "SLH-DSA-SHA2-256f", 32, 64, 49856},
    };
    for (const Row& r : rows) {
        const slhdsa::Params* p = slhdsa::GetParams(r.ps);
        BOOST_REQUIRE(p != nullptr);
        BOOST_CHECK_EQUAL(std::string(p->name), r.name);
        BOOST_CHECK_EQUAL(p->n, r.n);
        BOOST_CHECK_EQUAL(p->pk_bytes, r.pk);
        BOOST_CHECK_EQUAL(p->sk_bytes, 2 * r.pk);
        BOOST_CHECK_EQUAL(p->sig_bytes, r.sig);
    }
    int known = 0;
    for (int b = 0; b < 256; ++b) {
        if (slhdsa::GetParams(static_cast<uint8_t>(b)) != nullptr) ++known;
    }
    BOOST_CHECK_EQUAL(known, 6);
    BOOST_CHECK(slhdsa::GetParams(uint8_t{0}) == nullptr);
    BOOST_CHECK(slhdsa::GetParams(uint8_t{19}) == nullptr);
    BOOST_CHECK(slhdsa::GetParams(uint8_t{26}) == nullptr);
}

// Official ACVP sigVer (subset): the result must equal NIST's testPassed.
BOOST_AUTO_TEST_CASE(acvp_sigver_subset)
{
    int valid = 0, invalid = 0;
    for (const UniValue& t : Subset()["sigVer"].getValues()) {
        const auto ps = SetFromName(t["parameterSet"].get_str());
        BOOST_REQUIRE(ps);
        const bool want = t["testPassed"].get_bool();
        const bool got = slhdsa::Verify(*ps, ParseHex(t["pk"].get_str()), ParseHex(t["message"].get_str()),
                                        ParseHex(t["context"].get_str()), ParseHex(t["signature"].get_str()));
        BOOST_CHECK_MESSAGE(got == want, "tcId " << t["tcId"].getInt<int>() << " (" << t["reason"].get_str() << ")");
        (want ? valid : invalid) += 1;
    }
    BOOST_CHECK_EQUAL(valid + invalid, 14);
    BOOST_CHECK(valid >= 1);
    BOOST_CHECK(invalid >= 6);
}

// The negative suite on the OFFICIAL valid signatures of the subset (NIST's own
// key, message, context and signature; nothing here was signed by this code).
BOOST_AUTO_TEST_CASE(negatives_on_official_signatures)
{
    int bases = 0;
    uint64_t tried = 0, rejected = 0;
    for (const UniValue& t : Subset()["sigVer"].getValues()) {
        if (!t["testPassed"].get_bool()) continue;
        const auto ps = SetFromName(t["parameterSet"].get_str());
        BOOST_REQUIRE(ps);
        const slhdsa_negatives::Result r = slhdsa_negatives::Run(*ps, ParseHex(t["pk"].get_str()), ParseHex(t["message"].get_str()),
                                                                 ParseHex(t["context"].get_str()), ParseHex(t["signature"].get_str()));
        BOOST_REQUIRE(r.baseline_ok);
        for (const std::string& a : r.accepted) BOOST_ERROR("ACCEPTED " + a);
        for (const auto& [cls, c] : r.by_class) {
            BOOST_CHECK_MESSAGE(c.tried == c.rejected, cls);
            BOOST_TEST_MESSAGE("official tcId " << t["tcId"].getInt<int>() << " " << cls << " tried=" << c.tried << " rejected=" << c.rejected);
        }
        tried += r.Tried();
        rejected += r.Rejected();
        ++bases;
    }
    BOOST_CHECK(bases >= 1);
    BOOST_CHECK(tried > 1000);
    BOOST_CHECK_EQUAL(tried, rejected);
    BOOST_TEST_MESSAGE("OFFICIAL-SIGNATURE NEGATIVES bases=" << bases << " tried=" << tried << " rejected=" << rejected);
}

// The instrumentation, on an official signature: one H_msg call, the exact
// number of H and T calls the structure fixes, and no hashing at all for a
// wrong-length input.
BOOST_AUTO_TEST_CASE(verify_stats_official)
{
    for (const UniValue& t : Subset()["sigVer"].getValues()) {
        if (!t["testPassed"].get_bool()) continue;
        const auto ps = SetFromName(t["parameterSet"].get_str());
        BOOST_REQUIRE(ps);
        const slhdsa::Params& p = *slhdsa::GetParams(*ps);
        const Bytes pk = ParseHex(t["pk"].get_str()), msg = ParseHex(t["message"].get_str()), ctx = ParseHex(t["context"].get_str());
        const Bytes sig = ParseHex(t["signature"].get_str());
        slhdsa::VerifyStats st;
        BOOST_REQUIRE(slhdsa::Verify(*ps, pk, msg, ctx, sig, &st));
        BOOST_CHECK_EQUAL(st.hmsg_calls, 1U);
        BOOST_CHECK_EQUAL(st.h_calls, uint64_t{p.k} * p.a + p.h);
        BOOST_CHECK_EQUAL(st.t_calls, uint64_t{1} + p.d);
        BOOST_CHECK(st.f_calls >= p.k);
        BOOST_CHECK(st.f_calls <= uint64_t{p.k} + uint64_t{p.d} * p.wots_len * 15);
        slhdsa::VerifyStats st2;
        BOOST_CHECK(!slhdsa::Verify(*ps, pk, msg, ctx, Bytes(sig.begin(), sig.end() - 1), &st2));
        BOOST_CHECK(!slhdsa::Verify(*ps, Bytes(pk.begin(), pk.end() - 1), msg, ctx, sig, &st2));
        BOOST_CHECK_EQUAL(st2.sha256_blocks + st2.sha512_blocks, 0U);
    }
}

// ---- Tests that need key generation and signing (crypto/slhdsa_sign.h) ----

namespace {

//! A fixed, public test key for parameter set `ps`: the three seeds are the
//! byte runs tag, tag+1, ... (never a real key).
void TestKey(slhdsa::ParamSet ps, unsigned char tag, slhdsa::SecretKey& sk, Bytes& pk)
{
    const uint32_t n = slhdsa::GetParams(ps)->n;
    Bytes s1(n), s2(n), s3(n);
    for (uint32_t i = 0; i < n; ++i) {
        s1[i] = static_cast<unsigned char>(tag + i);
        s2[i] = static_cast<unsigned char>(tag + 0x40 + i);
        s3[i] = static_cast<unsigned char>(tag + 0x80 + i);
    }
    BOOST_REQUIRE(slhdsa::KeyGenInternal(ps, s1, s2, s3, sk, pk));
}

Bytes TestMessage32(unsigned char tag)
{
    Bytes m(32);
    for (size_t i = 0; i < m.size(); ++i) m[i] = static_cast<unsigned char>(tag ^ (i * 7));
    return m;
}

} // namespace

// Official ACVP keyGen: all 60 SHA-2 cases.
BOOST_AUTO_TEST_CASE(acvp_keygen)
{
    int n_cases = 0;
    for (const UniValue& t : Subset()["keyGen"].getValues()) {
        const auto ps = SetFromName(t["parameterSet"].get_str());
        BOOST_REQUIRE(ps);
        slhdsa::SecretKey sk;
        Bytes pk;
        BOOST_REQUIRE(slhdsa::KeyGenInternal(*ps, ParseHex(t["skSeed"].get_str()), ParseHex(t["skPrf"].get_str()),
                                             ParseHex(t["pkSeed"].get_str()), sk, pk));
        BOOST_CHECK_MESSAGE(pk == ParseHex(t["pk"].get_str()), "pk mismatch tcId " << t["tcId"].getInt<int>());
        BOOST_CHECK_MESSAGE(Bytes(sk.begin(), sk.end()) == ParseHex(t["sk"].get_str()), "sk mismatch tcId " << t["tcId"].getInt<int>());
        ++n_cases;
    }
    BOOST_CHECK_EQUAL(n_cases, 60);
}

// Official ACVP sigGen (subset): the signature must be reproduced byte for
// byte (compared by SHA-256), and must verify.
BOOST_AUTO_TEST_CASE(acvp_siggen_subset)
{
    int n_cases = 0;
    for (const UniValue& t : Subset()["sigGen"].getValues()) {
        const auto ps = SetFromName(t["parameterSet"].get_str());
        BOOST_REQUIRE(ps);
        const Bytes sk = ParseHex(t["sk"].get_str());
        const Bytes pk = ParseHex(t["pk"].get_str());
        const Bytes msg = ParseHex(t["message"].get_str());
        const Bytes ctx = ParseHex(t["context"].get_str());
        const Bytes addrnd = ParseHex(t["additionalRandomness"].get_str());
        BOOST_CHECK_EQUAL(addrnd.empty(), t["deterministic"].get_bool());
        Bytes sig;
        const bool internal = t["signatureInterface"].get_str() == "internal";
        if (internal) {
            BOOST_REQUIRE(slhdsa::SignInternal(*ps, sk, msg, addrnd, sig));
            BOOST_CHECK(slhdsa::VerifyInternal(*ps, pk, msg, sig));
        } else {
            BOOST_REQUIRE(slhdsa::Sign(*ps, sk, msg, ctx, addrnd, sig));
            BOOST_CHECK(slhdsa::Verify(*ps, pk, msg, ctx, sig));
        }
        unsigned char h[32];
        CSHA256().Write(sig.data(), sig.size()).Finalize(h);
        BOOST_CHECK_MESSAGE(Bytes(h, h + 32) == ParseHex(t["signatureSha256"].get_str()),
                            "signature mismatch tcId " << t["tcId"].getInt<int>());
        ++n_cases;
    }
    BOOST_CHECK_EQUAL(n_cases, 18);
}

// The negative suite, for every parameter set, on the QD5 Profile S shape (a
// 32-byte message, the empty context string) and on a non-empty context.
BOOST_AUTO_TEST_CASE(negatives_every_parameter_set)
{
    for (slhdsa::ParamSet ps : ALL_SETS) {
        const slhdsa::Params& p = *slhdsa::GetParams(ps);
        slhdsa::SecretKey sk;
        Bytes pk;
        TestKey(ps, 0x11, sk, pk);
        const Bytes msg = TestMessage32(0x5a);
        uint64_t tried = 0, rejected = 0;
        for (const Bytes& ctx : {Bytes{}, Bytes{'c', 't', 'x', '-', 'A'}}) {
            Bytes sig;
            BOOST_REQUIRE(slhdsa::Sign(ps, sk, msg, ctx, {}, sig));
            BOOST_REQUIRE_EQUAL(sig.size(), p.sig_bytes);
            const slhdsa_negatives::Result r = slhdsa_negatives::Run(ps, pk, msg, ctx, sig);
            BOOST_REQUIRE(r.baseline_ok);
            for (const std::string& a : r.accepted) BOOST_ERROR(std::string(p.name) + ": ACCEPTED " + a);
            for (const auto& [cls, c] : r.by_class) {
                BOOST_CHECK_MESSAGE(c.tried == c.rejected, p.name << " " << cls);
                BOOST_TEST_MESSAGE(p.name << " ctx_len=" << ctx.size() << " " << cls << " tried=" << c.tried << " rejected=" << c.rejected);
            }
            tried += r.Tried();
            rejected += r.Rejected();
        }
        BOOST_CHECK_EQUAL(tried, rejected);
        BOOST_CHECK(tried > 1000);
        BOOST_TEST_MESSAGE(p.name << " NEGATIVES tried=" << tried << " rejected=" << rejected);
    }
}

// A signature that is VALID under one parameter set, for a key made from the
// same seeds, does not verify under another parameter set.
BOOST_AUTO_TEST_CASE(valid_signature_of_another_parameter_set)
{
    int tried = 0;
    const Bytes msg = TestMessage32(0x21);
    for (slhdsa::ParamSet a : ALL_SETS) {
        slhdsa::SecretKey sk_a;
        Bytes pk_a, sig_a;
        TestKey(a, 0x33, sk_a, pk_a);
        BOOST_REQUIRE(slhdsa::Sign(a, sk_a, msg, {}, {}, sig_a));
        BOOST_REQUIRE(slhdsa::Verify(a, pk_a, msg, {}, sig_a));
        for (slhdsa::ParamSet b : ALL_SETS) {
            if (a == b) continue;
            slhdsa::SecretKey sk_b;
            Bytes pk_b;
            TestKey(b, 0x33, sk_b, pk_b); // same seed bytes (prefix-equal where n differs)
            // (1) a's signature under b with b's key, (2) with a's key,
            // (3) a's signature cut or padded to b's length, with b's key.
            BOOST_CHECK(!slhdsa::Verify(b, pk_b, msg, {}, sig_a));
            BOOST_CHECK(!slhdsa::Verify(b, pk_a, msg, {}, sig_a));
            Bytes forced = sig_a;
            forced.resize(slhdsa::GetParams(b)->sig_bytes, 0);
            BOOST_CHECK(!slhdsa::Verify(b, pk_b, msg, {}, forced));
            tried += 3;
        }
    }
    BOOST_CHECK_EQUAL(tried, 90);
}

// Signatures for another context, another message and another key; and R
// spliced from another valid signature by the same key.
BOOST_AUTO_TEST_CASE(context_message_key_substitution)
{
    for (slhdsa::ParamSet ps : {slhdsa::ParamSet::SHA2_128S, slhdsa::ParamSet::SHA2_128F, slhdsa::ParamSet::SHA2_192S}) {
        const uint32_t n = slhdsa::GetParams(ps)->n;
        slhdsa::SecretKey sk1, sk2;
        Bytes pk1, pk2;
        TestKey(ps, 0x01, sk1, pk1);
        TestKey(ps, 0x02, sk2, pk2);
        const Bytes m1 = TestMessage32(0x01), m2 = TestMessage32(0x02);
        const Bytes ctx_a = {'A'}, ctx_b = {'B'};
        Bytes s_empty, s_a, s_m2, s_k2;
        BOOST_REQUIRE(slhdsa::Sign(ps, sk1, m1, {}, {}, s_empty));
        BOOST_REQUIRE(slhdsa::Sign(ps, sk1, m1, ctx_a, {}, s_a));
        BOOST_REQUIRE(slhdsa::Sign(ps, sk1, m2, {}, {}, s_m2));
        BOOST_REQUIRE(slhdsa::Sign(ps, sk2, m1, {}, {}, s_k2));
        // Honest baselines.
        BOOST_CHECK(slhdsa::Verify(ps, pk1, m1, {}, s_empty));
        BOOST_CHECK(slhdsa::Verify(ps, pk1, m1, ctx_a, s_a));
        // A signature valid for context "A" is not valid for "" or "B", and the reverse.
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m1, {}, s_a));
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m1, ctx_b, s_a));
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m1, ctx_a, s_empty));
        // Another message, another key.
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m1, {}, s_m2));
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m2, {}, s_empty));
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m1, {}, s_k2));
        BOOST_CHECK(!slhdsa::Verify(ps, pk2, m1, {}, s_empty));
        // R of one valid signature spliced onto the body of another, both ways.
        Bytes splice = s_empty;
        std::copy(s_m2.begin(), s_m2.begin() + n, splice.begin());
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m1, {}, splice));
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m2, {}, splice));
        // An internal-interface signature over M is not a pure signature over M.
        Bytes s_int;
        BOOST_REQUIRE(slhdsa::SignInternal(ps, sk1, m1, {}, s_int));
        BOOST_CHECK(slhdsa::VerifyInternal(ps, pk1, m1, s_int));
        BOOST_CHECK(!slhdsa::Verify(ps, pk1, m1, {}, s_int));
    }
}

// Deterministic signing repeats; hedged signing differs and still verifies.
BOOST_AUTO_TEST_CASE(deterministic_and_hedged)
{
    const slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128F;
    slhdsa::SecretKey sk;
    Bytes pk;
    TestKey(ps, 0x07, sk, pk);
    const Bytes msg = TestMessage32(0x77);
    Bytes d1, d2, h1, h2;
    BOOST_REQUIRE(slhdsa::Sign(ps, sk, msg, {}, {}, d1));
    BOOST_REQUIRE(slhdsa::Sign(ps, sk, msg, {}, {}, d2));
    BOOST_CHECK(d1 == d2);
    BOOST_REQUIRE(slhdsa::Sign(ps, sk, msg, {}, Bytes(16, 0x01), h1));
    BOOST_REQUIRE(slhdsa::Sign(ps, sk, msg, {}, Bytes(16, 0x02), h2));
    BOOST_CHECK(h1 != h2);
    BOOST_CHECK(h1 != d1);
    BOOST_CHECK(slhdsa::Verify(ps, pk, msg, {}, h1));
    BOOST_CHECK(slhdsa::Verify(ps, pk, msg, {}, h2));
}

// Key generation and signing reject malformed inputs.
BOOST_AUTO_TEST_CASE(keygen_and_sign_input_checks)
{
    for (slhdsa::ParamSet ps : ALL_SETS) {
        const uint32_t n = slhdsa::GetParams(ps)->n;
        slhdsa::SecretKey sk;
        Bytes pk, sig;
        const Bytes good(n, 1);
        for (size_t bad_len : {size_t{0}, size_t{n - 1}, size_t{n + 1}}) {
            const Bytes bad(bad_len, 1);
            BOOST_CHECK(!slhdsa::KeyGenInternal(ps, bad, good, good, sk, pk));
            BOOST_CHECK(!slhdsa::KeyGenInternal(ps, good, bad, good, sk, pk));
            BOOST_CHECK(!slhdsa::KeyGenInternal(ps, good, good, bad, sk, pk));
        }
        BOOST_CHECK(!slhdsa::KeyGenInternal(static_cast<slhdsa::ParamSet>(0), good, good, good, sk, pk));
        const Bytes msg = TestMessage32(1);
        BOOST_CHECK(!slhdsa::Sign(ps, Bytes(4 * n - 1, 1), msg, {}, {}, sig));
        BOOST_CHECK(sig.empty());
        BOOST_CHECK(!slhdsa::Sign(ps, Bytes(4 * n + 1, 1), msg, {}, {}, sig));
        BOOST_CHECK(!slhdsa::Sign(ps, Bytes(4 * n, 1), msg, {}, Bytes(n - 1, 1), sig)); // addrnd wrong length
        BOOST_CHECK(!slhdsa::Sign(ps, Bytes(4 * n, 1), msg, Bytes(256, 0), {}, sig));   // ctx over 255 bytes
        BOOST_CHECK(!slhdsa::Sign(static_cast<slhdsa::ParamSet>(26), Bytes(4 * n, 1), msg, {}, {}, sig));
    }
    // A secret key whose embedded PK.root is wrong produces a signature that
    // fails the built-in self-check, and nothing is returned.
    const slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128F;
    slhdsa::SecretKey sk;
    Bytes pk, sig;
    TestKey(ps, 0x09, sk, pk);
    Bytes bad_sk(sk.begin(), sk.end());
    bad_sk.back() ^= 1;
    BOOST_CHECK(!slhdsa::Sign(ps, bad_sk, TestMessage32(3), {}, {}, sig));
    BOOST_CHECK(sig.empty());
}

// The instrumentation counts one H_msg call and a plausible number of hashes.
BOOST_AUTO_TEST_CASE(verify_stats)
{
    for (slhdsa::ParamSet ps : ALL_SETS) {
        const slhdsa::Params& p = *slhdsa::GetParams(ps);
        slhdsa::SecretKey sk;
        Bytes pk, sig;
        TestKey(ps, 0x55, sk, pk);
        const Bytes msg = TestMessage32(0x10);
        BOOST_REQUIRE(slhdsa::Sign(ps, sk, msg, {}, {}, sig));
        slhdsa::VerifyStats st;
        BOOST_REQUIRE(slhdsa::Verify(ps, pk, msg, {}, sig, &st));
        BOOST_CHECK_EQUAL(st.hmsg_calls, 1U);
        // H: k*a FORS path nodes + h hypertree path nodes. T: 1 FORS + d WOTS public keys.
        BOOST_CHECK_EQUAL(st.h_calls, uint64_t{p.k} * p.a + p.h);
        BOOST_CHECK_EQUAL(st.t_calls, uint64_t{1} + p.d);
        // F: k FORS leaves + at most d*len*(w-1) chain steps.
        BOOST_CHECK(st.f_calls >= p.k);
        BOOST_CHECK(st.f_calls <= uint64_t{p.k} + uint64_t{p.d} * p.wots_len * 15);
        // A rejected length costs no hashing at all.
        slhdsa::VerifyStats st2;
        Bytes shorter(sig.begin(), sig.end() - 1);
        BOOST_CHECK(!slhdsa::Verify(ps, pk, msg, {}, shorter, &st2));
        BOOST_CHECK_EQUAL(st2.sha256_blocks + st2.sha512_blocks, 0U);
    }
}

BOOST_AUTO_TEST_SUITE_END()
