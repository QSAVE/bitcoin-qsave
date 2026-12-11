// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE registered route (QD5 Profile S): wallet-side derivation, signing and
// registration record. Also owns the vector file
// test/data/qsave/qd5_profile_s_vectors_v1.json (wallet seed in, SLH-DSA public
// key and record out, per parameter set): the test recomputes every value from
// the file's inputs, and regenerates the file when the environment variable
// QD5_PROFILE_S_WRITE_VECTORS names an output path.
//
// The only seed used is the public BIP39 test vector (24 x "abandon ... art",
// passphrase "TREZOR"). No real key material is in this file or its vectors.

#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/statement.h>
#include <crypto/hkdf_sha512.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <key_io.h>
#include <script/script.h>
#include <test/data/qsave/qd5_profile_s_vectors_v1.json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <fstream>
#include <set>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;
using namespace wallet::qsave::qd5;

// BIP39 test vector: 24 words "abandon" x23 + "art", passphrase "TREZOR".
const char* const TEST_WALLET_SEED_HEX =
    "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971"
    "70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8";

// Test inputs for the authorization message. They are NOT registry values: the
// factor id and the transaction message are defined elsewhere.
const char* const TEST_FACTOR_ID_HEX = "5144352d50524f46494c452d532d544553542d464143544f52"; // "QD5-PROFILE-S-TEST-FACTOR"
const uint64_t TEST_FACTOR_VERSION = 1;
const char* const TEST_PQ2F_MESSAGE_HEX = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0";

const slhdsa::ParamSet ALL_SETS[] = {
    slhdsa::ParamSet::SHA2_128S, slhdsa::ParamSet::SHA2_128F, slhdsa::ParamSet::SHA2_192S,
    slhdsa::ParamSet::SHA2_192F, slhdsa::ParamSet::SHA2_256S, slhdsa::ParamSet::SHA2_256F,
};

template <typename C>
std::string Hex(const C& c) { return HexStr(std::span<const unsigned char>(c.data(), c.size())); }

RegistrationRequest Req(slhdsa::ParamSet ps, uint8_t format_id = 0x41, uint32_t index = 0, uint8_t network = 0, uint8_t source_family = 0x02)
{
    return RegistrationRequest{ps, PROFILE_S_SUGGESTED_AUTHORITY_PROFILE, format_id, network, source_family,
                               /*account=*/0, /*change=*/0, index, /*revision=*/0};
}

UniValue VectorCase(const Bytes& seed, const RegistrationRequest& req)
{
    Registration r;
    BOOST_REQUIRE(BuildRegistration(seed, req, r));
    const slhdsa::Params& p = *slhdsa::GetParams(req.param_set);
    const Hash32 am = AuthorizationMessage(ParseHex(TEST_FACTOR_ID_HEX), TEST_FACTOR_VERSION, ParseHex(TEST_PQ2F_MESSAGE_HEX));
    Bytes sig;
    BOOST_REQUIRE(SignAuthorization(req.param_set, r.key.sk, am, {}, sig));
    BOOST_REQUIRE(slhdsa::Verify(req.param_set, r.key.pk, am, {}, sig));
    unsigned char sig_hash[32];
    CSHA256().Write(sig.data(), sig.size()).Finalize(sig_hash);

    UniValue in(UniValue::VOBJ);
    in.pushKV("parameter_set", p.name);
    in.pushKV("parameter_set_selector", static_cast<int>(req.param_set));
    in.pushKV("authority_profile", req.authority_profile);
    in.pushKV("format_id", req.format_id);
    in.pushKV("network_id", req.network_id);
    in.pushKV("source_family", req.source_family);
    in.pushKV("account", req.account);
    in.pushKV("change", req.change);
    in.pushKV("address_index", static_cast<uint64_t>(req.address_index));
    in.pushKV("revision", req.revision);

    UniValue out(UniValue::VOBJ);
    out.pushKV("header_core", Hex(r.header_core));
    out.pushKV("script_pub_key", Hex(r.script_pub_key));
    out.pushKV("asset_descriptor_cbor", Hex(r.asset_descriptor_cbor));
    out.pushKV("asset_hash", Hex(r.asset_hash));
    out.pushKV("leaf_context", Hex(r.leaf_context));
    out.pushKV("authority_secret", Hex(r.authority_secret));
    out.pushKV("commitment_blind", Hex(r.commitment_blind));
    out.pushKV("slh_dsa_sk_seed", HexStr(std::span<const unsigned char>(r.key.sk.data(), p.n)));
    out.pushKV("slh_dsa_sk_prf", HexStr(std::span<const unsigned char>(r.key.sk.data() + p.n, p.n)));
    out.pushKV("slh_dsa_pk_seed", HexStr(std::span<const unsigned char>(r.key.sk.data() + 2 * p.n, p.n)));
    out.pushKV("slh_dsa_secret_key", Hex(r.key.sk));
    out.pushKV("slh_dsa_public_key", Hex(r.key.pk));
    out.pushKV("authority_hash", Hex(r.authority_hash));
    out.pushKV("claim_context_hash", Hex(r.claim_context_hash));
    out.pushKV("registration_message", Hex(r.registration_message));
    out.pushKV("bip322_full_signature", Hex(r.bip322_full_signature));
    out.pushKV("source_control_proof_cbor", Hex(r.source_control_proof_cbor));
    out.pushKV("source_control_proof_hash", Hex(r.source_control_proof_hash));
    out.pushKV("leaf_body_hash", Hex(r.leaf_body_hash));
    out.pushKV("leaf_hash", Hex(r.leaf_hash));
    out.pushKV("scan_tag", Hex(r.scan_tag));
    out.pushKV("checksum", Hex(r.checksum));
    out.pushKV("record", Hex(r.record));
    out.pushKV("authorization_message", Hex(am));
    out.pushKV("deterministic_signature_bytes", static_cast<uint64_t>(sig.size()));
    out.pushKV("deterministic_signature_sha256", HexStr(sig_hash));

    UniValue c(UniValue::VOBJ);
    c.pushKV("inputs", in);
    c.pushKV("outputs", out);
    return c;
}

//! One batch record (format 0x42): the record, all 64 leaf hashes, scripts and
//! public keys, and three leaves in full with their Merkle paths.
UniValue BatchVectorCase(const Bytes& seed, const RegistrationRequest& req)
{
    BatchRegistration b;
    BOOST_REQUIRE(BuildBatchRegistration(seed, req, b));
    const slhdsa::Params& p = *slhdsa::GetParams(req.param_set);
    UniValue in(UniValue::VOBJ);
    in.pushKV("parameter_set", p.name);
    in.pushKV("parameter_set_selector", static_cast<int>(req.param_set));
    in.pushKV("authority_profile", req.authority_profile);
    in.pushKV("format_id", req.format_id);
    in.pushKV("network_id", req.network_id);
    in.pushKV("source_family", req.source_family);
    in.pushKV("account", req.account);
    in.pushKV("change", req.change);
    in.pushKV("batch_index", static_cast<uint64_t>(req.address_index));
    in.pushKV("revision", req.revision);
    UniValue out(UniValue::VOBJ);
    out.pushKV("header_core", Hex(b.header_core));
    out.pushKV("commitment_root", Hex(b.commitment_root));
    out.pushKV("scan_tag", Hex(b.scan_tag));
    out.pushKV("checksum", Hex(b.checksum));
    out.pushKV("record", Hex(b.record));
    UniValue hashes(UniValue::VARR), scripts(UniValue::VARR), keys(UniValue::VARR);
    for (const Registration& leaf : b.leaves) {
        hashes.push_back(Hex(leaf.leaf_hash));
        scripts.push_back(Hex(leaf.script_pub_key));
        keys.push_back(Hex(leaf.key.pk));
    }
    out.pushKV("leaf_hashes", hashes);
    out.pushKV("script_pub_keys", scripts);
    out.pushKV("slh_dsa_public_keys", keys);
    UniValue leaves(UniValue::VARR);
    for (const uint32_t i : {0U, 37U, 63U}) {
        const Registration& r = b.leaves[i];
        UniValue l(UniValue::VOBJ);
        l.pushKV("leaf_index", static_cast<uint64_t>(i));
        l.pushKV("address_index", static_cast<uint64_t>(req.address_index) * 64 + i);
        l.pushKV("script_pub_key", Hex(r.script_pub_key));
        l.pushKV("asset_descriptor_cbor", Hex(r.asset_descriptor_cbor));
        l.pushKV("asset_hash", Hex(r.asset_hash));
        l.pushKV("leaf_context", Hex(r.leaf_context));
        l.pushKV("authority_secret", Hex(r.authority_secret));
        l.pushKV("commitment_blind", Hex(r.commitment_blind));
        l.pushKV("slh_dsa_public_key", Hex(r.key.pk));
        l.pushKV("authority_hash", Hex(r.authority_hash));
        l.pushKV("claim_context_hash", Hex(r.claim_context_hash));
        l.pushKV("registration_message", Hex(r.registration_message));
        l.pushKV("bip322_full_signature", Hex(r.bip322_full_signature));
        l.pushKV("source_control_proof_hash", Hex(r.source_control_proof_hash));
        l.pushKV("leaf_body_hash", Hex(r.leaf_body_hash));
        l.pushKV("leaf_hash", Hex(r.leaf_hash));
        l.pushKV("merkle_path", HexStr(b.MerklePath(i)));
        leaves.push_back(l);
    }
    out.pushKV("leaves", leaves);
    UniValue c(UniValue::VOBJ);
    c.pushKV("inputs", in);
    c.pushKV("outputs", out);
    return c;
}

UniValue BuildVectorFile()
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    UniValue root(UniValue::VOBJ);
    root.pushKV("schema", "qsave-qd5-profile-s-vectors/v1");
    root.pushKV("status",
                "TEST VECTORS for an unratified profile. authority_profile 0x03 is the QD5 specification's suggestion and is "
                "not assigned (QD5 open decision 1). The parameter set is not decided (QD5 open decision 7): one case per "
                "FIPS 205 SHA-2 parameter set is given. factor_id, factor_version and pq2f_transaction_message are test "
                "inputs, not registry values. Source families P2PKH, P2SH-P2WPKH, P2WPKH and P2TR key path (QD4 section 9); single-address formats 0x41 and 0x43 in \"cases\", the batch format 0x42 in \"batch_cases\". Because every "
                "case here uses the same authority_profile byte, cases that differ only in parameter set share one HKDF output "
                "(QD5 section 5.2 puts only the profile byte in the HKDF info), so their key generation seeds are prefixes of one "
                "another. A deployed profile byte pins exactly one parameter set.");
    root.pushKV("derivation", "QD4 SPEC v1.2.3 sections 8-14 and 17; QD5-SPECIFICATION v0.3 section 5.2; FIPS 205 slh_keygen_internal "
                              "and slh_sign (pure, empty context, deterministic variant)");
    root.pushKV("mnemonic", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
                            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art");
    root.pushKV("bip39_passphrase", "TREZOR");
    root.pushKV("wallet_seed", TEST_WALLET_SEED_HEX);
    root.pushKV("factor_id", TEST_FACTOR_ID_HEX);
    root.pushKV("factor_version", TEST_FACTOR_VERSION);
    root.pushKV("pq2f_transaction_message", TEST_PQ2F_MESSAGE_HEX);
    UniValue cases(UniValue::VARR);
    for (slhdsa::ParamSet ps : ALL_SETS) cases.push_back(VectorCase(seed, Req(ps)));
    // Same wallet, another address; the checkable format; another network.
    cases.push_back(VectorCase(seed, Req(slhdsa::ParamSet::SHA2_128S, 0x41, /*index=*/1)));
    cases.push_back(VectorCase(seed, Req(slhdsa::ParamSet::SHA2_128S, 0x43, /*index=*/0)));
    cases.push_back(VectorCase(seed, Req(slhdsa::ParamSet::SHA2_128S, 0x41, /*index=*/0, /*network=*/0x02)));
    // The other three source families (added after the first nine cases, which are unchanged).
    for (const uint8_t family : {uint8_t{0x00}, uint8_t{0x01}, uint8_t{0x03}}) {
        cases.push_back(VectorCase(seed, Req(slhdsa::ParamSet::SHA2_128S, 0x41, /*index=*/0, /*network=*/0, family)));
    }
    root.pushKV("cases", cases);
    // One batch record (QD4 format 0x42), batch index 3: address indexes 192 to 255.
    UniValue batch_cases(UniValue::VARR);
    batch_cases.push_back(BatchVectorCase(seed, RegistrationRequest{slhdsa::ParamSet::SHA2_128F, PROFILE_S_SUGGESTED_AUTHORITY_PROFILE, 0x42, /*network=*/0,
                                                                    /*source_family=*/0x02, /*account=*/0, /*change=*/0, /*batch index=*/3, /*revision=*/0}));
    root.pushKV("batch_cases", batch_cases);
    return root;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_qd5_profile_s_tests, BasicTestingSetup)

// HKDF-SHA-512 against values computed by OpenSSL 4.1.0 ("openssl kdf ... HKDF")
// and, independently, by Python's hmac module; both gave the bytes below.
BOOST_AUTO_TEST_CASE(hkdf_sha512_known_answers)
{
    {
        // The QD5 section 5.2 shape: salt "QD5/v1/slh-dsa-keygen", IKM 00..1f, info 0x03, L = 96.
        Bytes ikm(32);
        for (size_t i = 0; i < 32; ++i) ikm[i] = static_cast<unsigned char>(i);
        const std::string salt = "QD5/v1/slh-dsa-keygen";
        unsigned char prk[64];
        HkdfSha512Extract({reinterpret_cast<const unsigned char*>(salt.data()), salt.size()}, ikm, prk);
        Bytes okm(96);
        const unsigned char info[1] = {0x03};
        BOOST_REQUIRE(HkdfSha512Expand(prk, info, okm));
        BOOST_CHECK_EQUAL(HexStr(okm),
                          "c9ffebb196b4bbf5bb754881972092a4ae9508a72dbd46e1688db29509fac69bb6d0d6ce629e052825cca7ac98eff750"
                          "bf19d30646298fbf614d26d70a1aadbda78c9ec57e6dc366b635fd58248dc2da8f379a69679d53ac88627e3703cad7c7");
    }
    {
        // RFC 5869 test case 1 inputs under SHA-512 (the RFC gives SHA-256 outputs only), L = 200 (four blocks).
        const Bytes ikm(22, 0x0b);
        const Bytes salt = ParseHex("000102030405060708090a0b0c");
        const Bytes info = ParseHex("f0f1f2f3f4f5f6f7f8f9");
        unsigned char prk[64];
        HkdfSha512Extract(salt, ikm, prk);
        BOOST_CHECK_EQUAL(HexStr(prk),
                          "665799823737ded04a88e47e54a5890bb2c3d247c7a4254a8e61350723590a26c36238127d8661b88cf80ef802d57e2f"
                          "7cebcf1e00e083848be19929c61b4237");
        Bytes okm(200);
        BOOST_REQUIRE(HkdfSha512Expand(prk, info, okm));
        BOOST_CHECK_EQUAL(HexStr(okm),
                          "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cbcce0dff70987"
                          "69cf15959867d571c1715450cb530137be3fb62f3cf32b84feba8f1eb1b563e20d9749b8640b8264c4b69b14ad519911"
                          "5e1d609c83c6940ce5b4214a0c79946983547a35cdcc17e0daf31b647dec0d0e6142b1deaa036b348422068ca66631c0"
                          "ca5586485a276a4336e1cde0e83159b53f017201c7ccfe4ef0d5b543e6715821462a0e876aec3e7ff562173a205240fb"
                          "1fa67a81bfa3e267");
    }
    Bytes too_long(255 * 64 + 1);
    unsigned char prk[64] = {};
    BOOST_CHECK(!HkdfSha512Expand(prk, {}, too_long));
}

// The BIP322 construction, checked against the BIP's own P2WPKH test vector:
// address bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l, message "Hello World".
// The witness below is the BIP's simple signature; wrapped in the to_sign
// transaction built here it must pass the node's script interpreter. A
// signature by a key this test does not hold cannot verify unless to_spend and
// to_sign are built exactly as BIP322 says.
BOOST_AUTO_TEST_CASE(bip322_official_vector_verifies)
{
    const CTxDestination dest = DecodeDestination("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l");
    BOOST_REQUIRE(IsValidDestination(dest));
    const CScript spk = GetScriptForDestination(dest);
    const auto witness_b64 = DecodeBase64("AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=");
    BOOST_REQUIRE(witness_b64);
    const std::string msg = "Hello World";
    const std::span<const unsigned char> m{reinterpret_cast<const unsigned char*>(msg.data()), msg.size()};

    // Take the canonical to_sign bytes from our own signer (any key of the
    // right shape gives the same non-witness part), then swap in the BIP's witness.
    // Layout: version(4) marker(1) flag(1) vin_count(1) outpoint(36) scriptSig_len(1)
    // sequence(4) vout_count(1) value(8) spk_len(1) OP_RETURN(1) | witness | locktime(4)
    const CKey bip_key = DecodeSecret("L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k");
    BOOST_REQUIRE(bip_key.IsValid());
    Bytes ours;
    BOOST_REQUIRE(SignBip322FullP2WPKH(UCharCast(bip_key.begin()), spk, m, ours));
    BOOST_REQUIRE(VerifyBip322FullP2WPKH(spk, m, ours));
    const size_t prefix = 4 + 1 + 1 + 1 + 36 + 1 + 4 + 1 + 8 + 1 + 1;
    Bytes official(ours.begin(), ours.begin() + prefix);
    official.insert(official.end(), witness_b64->begin(), witness_b64->end());
    official.insert(official.end(), {0, 0, 0, 0});
    BOOST_CHECK(VerifyBip322FullP2WPKH(spk, m, official));

    // Negatives: another message, another script, trailing bytes, a flipped signature bit.
    const std::string other = "Hello World!";
    BOOST_CHECK(!VerifyBip322FullP2WPKH(spk, {reinterpret_cast<const unsigned char*>(other.data()), other.size()}, official));
    CScript spk2 = spk;
    spk2[5] ^= 1;
    BOOST_CHECK(!VerifyBip322FullP2WPKH(spk2, m, official));
    Bytes trailing = official;
    trailing.push_back(0);
    BOOST_CHECK(!VerifyBip322FullP2WPKH(spk, m, trailing));
    Bytes flipped = official;
    flipped[prefix + 10] ^= 1;
    BOOST_CHECK(!VerifyBip322FullP2WPKH(spk, m, flipped));
    // A third witness item (stuffing) is rejected.
    Bytes stuffed(ours.begin(), ours.begin() + prefix);
    stuffed.push_back(3);
    stuffed.insert(stuffed.end(), witness_b64->begin() + 1, witness_b64->end());
    stuffed.insert(stuffed.end(), {1, 0x51});
    stuffed.insert(stuffed.end(), {0, 0, 0, 0});
    BOOST_CHECK(!VerifyBip322FullP2WPKH(spk, m, stuffed));
}

// Demonstrates an observation about QD5 section 5.2 AS WRITTEN (the HKDF info
// is the profile byte alone); it changes no derivation. If two parameter sets
// were registered under one profile byte, their SLH-DSA seeds would overlap:
// sets with the same n get the SAME SK.seed, SK.prf and PK.seed, and a set
// with a larger n gets seeds whose first bytes are the smaller set's. A profile
// byte must therefore pin exactly one parameter set (or the set must enter the
// info). A different profile byte gives unrelated seeds.
BOOST_AUTO_TEST_CASE(shared_profile_byte_shares_seed_material)
{
    Bytes secret(32);
    for (size_t i = 0; i < 32; ++i) secret[i] = static_cast<unsigned char>(0xa0 + i);
    ProfileSKey s128, f128, s192, s256, s128_other;
    BOOST_REQUIRE(DeriveProfileSKey(slhdsa::ParamSet::SHA2_128S, 0x03, secret, s128));
    BOOST_REQUIRE(DeriveProfileSKey(slhdsa::ParamSet::SHA2_128F, 0x03, secret, f128));
    BOOST_REQUIRE(DeriveProfileSKey(slhdsa::ParamSet::SHA2_192S, 0x03, secret, s192));
    BOOST_REQUIRE(DeriveProfileSKey(slhdsa::ParamSet::SHA2_256S, 0x03, secret, s256));
    BOOST_REQUIRE(DeriveProfileSKey(slhdsa::ParamSet::SHA2_128S, 0x04, secret, s128_other));
    // FIPS 205 secret key layout: SK.seed || SK.prf || PK.seed || PK.root, n bytes each.
    const auto part = [](const ProfileSKey& k, size_t from, size_t to) { return Bytes(k.sk.begin() + from, k.sk.begin() + to); };
    // 128s and 128f (both n = 16): the three seeds are identical; only PK.root differs.
    BOOST_CHECK(part(s128, 0, 48) == part(f128, 0, 48));
    BOOST_CHECK(part(s128, 48, 64) != part(f128, 48, 64));
    // 128s against 192s (n = 24): SK.seed of 128s is the first 16 bytes of SK.seed of 192s,
    // and the 48 seed bytes of 128s are the first 48 of the 72 seed bytes of 192s.
    BOOST_CHECK(part(s128, 0, 16) == part(s192, 0, 16));
    BOOST_CHECK(part(s128, 0, 48) == part(s192, 0, 48));
    // 192s against 256s (n = 32): the same, 72 of 96.
    BOOST_CHECK(part(s192, 0, 72) == part(s256, 0, 72));
    // Another profile byte: no overlap in SK.seed.
    BOOST_CHECK(part(s128, 0, 16) != part(s128_other, 0, 16));
}

BOOST_AUTO_TEST_CASE(profile_s_key_derivation)
{
    Bytes secret(32);
    for (size_t i = 0; i < 32; ++i) secret[i] = static_cast<unsigned char>(i);
    std::set<Bytes> pks;
    for (slhdsa::ParamSet ps : ALL_SETS) {
        const slhdsa::Params& p = *slhdsa::GetParams(ps);
        ProfileSKey k1, k2, k_other_profile, k_other_secret;
        BOOST_REQUIRE(DeriveProfileSKey(ps, 0x03, secret, k1));
        BOOST_REQUIRE(DeriveProfileSKey(ps, 0x03, secret, k2));
        BOOST_CHECK_EQUAL(k1.pk.size(), p.pk_bytes);
        BOOST_CHECK_EQUAL(k1.sk.size(), p.sk_bytes);
        BOOST_CHECK(k1.pk == k2.pk); // deterministic: no random fallback
        BOOST_CHECK(k1.sk == k2.sk);
        BOOST_REQUIRE(DeriveProfileSKey(ps, 0x04, secret, k_other_profile));
        BOOST_CHECK(k1.pk != k_other_profile.pk); // the profile byte is in the derivation
        Bytes secret2 = secret;
        secret2[31] ^= 1;
        BOOST_REQUIRE(DeriveProfileSKey(ps, 0x03, secret2, k_other_secret));
        BOOST_CHECK(k1.pk != k_other_secret.pk);
        pks.insert(k1.pk);
        // The first n bytes of the secret key are the first n bytes of the HKDF
        // output checked in hkdf_sha512_known_answers (same IKM and info).
        BOOST_CHECK_EQUAL(HexStr(std::span<const unsigned char>(k1.sk.data(), 16)), "c9ffebb196b4bbf5bb754881972092a4");
        // Wrong lengths and unknown parameter sets fail closed.
        ProfileSKey bad;
        BOOST_CHECK(!DeriveProfileSKey(ps, 0x03, Bytes(31, 1), bad));
        BOOST_CHECK(!DeriveProfileSKey(ps, 0x03, Bytes(33, 1), bad));
    }
    BOOST_CHECK_EQUAL(pks.size(), 6U);
    ProfileSKey bad;
    BOOST_CHECK(!DeriveProfileSKey(static_cast<slhdsa::ParamSet>(0), 0x03, secret, bad));
}

BOOST_AUTO_TEST_CASE(registration_record_and_restoration)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    const slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128F; // fastest to sign; the logic is the same for every set
    Registration a, b;
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps), a));
    // QD4 section 18 restoration self-test: rebuild from the seed, all bytes equal.
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps), b));
    BOOST_CHECK(a.record == b.record);
    BOOST_CHECK(a.bip322_full_signature == b.bip322_full_signature);
    BOOST_CHECK(a.key.pk == b.key.pk);

    // Record shape (QD4 section 12).
    BOOST_REQUIRE_EQUAL(a.record.size(), 68U);
    BOOST_CHECK_EQUAL(HexStr(std::span<const unsigned char>(a.record.data(), 8)), "5144340141000301");
    BOOST_CHECK(std::equal(a.leaf_hash.begin(), a.leaf_hash.end(), a.record.begin() + 16));
    const auto chk = QSAVE::seedproof::qd4recon::TaggedHash("QD4/v1/checksum", std::span<const unsigned char>(a.record.data(), 64));
    BOOST_CHECK(std::equal(chk.begin(), chk.begin() + 4, a.record.begin() + 64));
    // The record shows no key and no script.
    const std::string rec_hex = HexStr(a.record);
    BOOST_CHECK(rec_hex.find(HexStr(std::span<const unsigned char>(a.key.pk.data(), 16))) == std::string::npos);
    BOOST_CHECK(rec_hex.find(HexStr(std::span<const unsigned char>(a.script_pub_key.data() + 2, 20))) == std::string::npos);

    // The authority secret agrees with the existing native QD4 reference.
    unsigned char ref_secret[32];
    QSAVE::seedproof::DeriveAuthoritySecret(seed, a.leaf_context, ref_secret);
    BOOST_CHECK(std::equal(a.authority_secret.begin(), a.authority_secret.end(), ref_secret));

    // The source proof verifies for this script and message, and for no other.
    BOOST_CHECK(VerifyBip322FullP2WPKH(a.script_pub_key, a.registration_message, a.bip322_full_signature));
    Hash32 other_msg = a.registration_message;
    other_msg[0] ^= 1;
    BOOST_CHECK(!VerifyBip322FullP2WPKH(a.script_pub_key, other_msg, a.bip322_full_signature));

    // Unlinkability inputs: every change of address, network, format or profile
    // byte gives a different key, blind, scan tag and commitment.
    std::vector<RegistrationRequest> variants = {Req(ps, 0x41, 1), Req(ps, 0x43, 0), Req(ps, 0x41, 0, 0x02)};
    RegistrationRequest other_profile = Req(ps);
    other_profile.authority_profile = 0x04;
    variants.push_back(other_profile);
    RegistrationRequest other_account = Req(ps);
    other_account.account = 1;
    variants.push_back(other_account);
    RegistrationRequest change_branch = Req(ps);
    change_branch.change = 1;
    variants.push_back(change_branch);
    for (const RegistrationRequest& v : variants) {
        Registration r;
        BOOST_REQUIRE(BuildRegistration(seed, v, r));
        BOOST_CHECK(r.key.pk != a.key.pk);
        BOOST_CHECK(r.authority_secret != a.authority_secret);
        BOOST_CHECK(r.commitment_blind != a.commitment_blind);
        BOOST_CHECK(r.scan_tag != a.scan_tag);
        BOOST_CHECK(r.leaf_hash != a.leaf_hash);
        BOOST_CHECK_EQUAL(r.record.size(), v.format_id == 0x43 ? 80U : 68U);
    }
    // Another seed: nothing in common.
    Bytes seed2 = seed;
    seed2[0] ^= 1;
    Registration c;
    BOOST_REQUIRE(BuildRegistration(seed2, Req(ps), c));
    BOOST_CHECK(c.key.pk != a.key.pk);
    BOOST_CHECK(c.scan_tag != a.scan_tag);

    // Unsupported requests fail closed.
    Registration x;
    RegistrationRequest bad = Req(ps);
    bad.format_id = 0x42; // a batch record is not built by the single-record builder
    BOOST_CHECK(!BuildRegistration(seed, bad, x));
    bad.format_id = 0x40;
    BOOST_CHECK(!BuildRegistration(seed, bad, x));
    bad = Req(ps);
    bad.source_family = 0x04;
    BOOST_CHECK(!BuildRegistration(seed, bad, x));
    bad.source_family = 0xff;
    BOOST_CHECK(!BuildRegistration(seed, bad, x));
    bad = Req(ps);
    bad.revision = 1;
    BOOST_CHECK(!BuildRegistration(seed, bad, x));
    bad = Req(ps);
    bad.network_id = 4;
    BOOST_CHECK(!BuildRegistration(seed, bad, x));
    bad = Req(static_cast<slhdsa::ParamSet>(1));
    BOOST_CHECK(!BuildRegistration(seed, bad, x));
    BOOST_CHECK(!BuildRegistration(Bytes(15, 1), Req(ps), x));
}

BOOST_AUTO_TEST_CASE(spend_authorization_signature)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    const slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128F;
    Registration r;
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps), r));
    const Bytes factor_id = ParseHex(TEST_FACTOR_ID_HEX);
    const Bytes txmsg = ParseHex(TEST_PQ2F_MESSAGE_HEX);
    const Hash32 am = AuthorizationMessage(factor_id, 1, txmsg);
    Bytes sig;
    BOOST_REQUIRE(SignAuthorization(ps, r.key.sk, am, {}, sig));
    BOOST_CHECK(slhdsa::Verify(ps, r.key.pk, am, {}, sig));
    // A signature over another transaction message, factor id or version does not verify here.
    Bytes txmsg2 = txmsg;
    txmsg2[0] ^= 1;
    BOOST_CHECK(AuthorizationMessage(factor_id, 1, txmsg2) != am);
    BOOST_CHECK(AuthorizationMessage(factor_id, 2, txmsg) != am);
    Bytes factor2 = factor_id;
    factor2.back() ^= 1;
    BOOST_CHECK(AuthorizationMessage(factor2, 1, txmsg) != am);
    BOOST_CHECK(!slhdsa::Verify(ps, r.key.pk, AuthorizationMessage(factor_id, 1, txmsg2), {}, sig));
    BOOST_CHECK(!slhdsa::Verify(ps, r.key.pk, AuthorizationMessage(factor_id, 2, txmsg), {}, sig));
    // The key of another address of the same wallet does not verify it.
    Registration r2;
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, 1), r2));
    BOOST_CHECK(!slhdsa::Verify(ps, r2.key.pk, am, {}, sig));
    // Hedged signing verifies too.
    Bytes hedged;
    BOOST_REQUIRE(SignAuthorization(ps, r.key.sk, am, Bytes(16, 0x5c), hedged));
    BOOST_CHECK(hedged != sig);
    BOOST_CHECK(slhdsa::Verify(ps, r.key.pk, am, {}, hedged));
}

// The committed vector file equals what this code computes from its inputs.
BOOST_AUTO_TEST_CASE(vector_file_matches)
{
    const UniValue computed = BuildVectorFile();
    if (const char* path = std::getenv("QD5_PROFILE_S_WRITE_VECTORS")) {
        std::ofstream f(path);
        f << computed.write(1) << "\n";
        BOOST_TEST_MESSAGE("wrote " << path);
    }
    UniValue committed;
    BOOST_REQUIRE(committed.read(json_tests::qd5_profile_s_vectors_v1));
    BOOST_CHECK_EQUAL(committed["cases"].size(), 12U);
    BOOST_CHECK_EQUAL(computed.write(), committed.write());
}

BOOST_AUTO_TEST_SUITE_END()
