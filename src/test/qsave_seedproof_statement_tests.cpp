// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation second factor — statement-core conformance tests.
//
// Every expected value here comes from test/data/qsave/seedproof_vectors_v1.json,
// the single ground-truth fixture generated AND self-verified by the locked
// Rust reference (whose
// commitment is parity-locked to the wallet computeCommitment and whose
// BIP32/BIP86 relations are locked against bitcoinjs-lib ground truth).
//
// These tests cover five items:
//   1. commitment parity (secret -> Cx byte-identical to the chain COMMIT)
//   2. BIP32 vectors (m/0', m/0'/1 from the BIP32 test seed)
//   3. script/BIP86 vectors (P2PKH/P2SH-P2WPKH/P2WPKH/P2TR, abandon seed)
//   4. composed statement accepts a consistent pair
//   5. soundness negatives all REJECT — including the foreign-seed +
//      victim-script attack that clause 2 exists to stop.

#include <consensus/qsave/seedproof/statement.h>

#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <test/data/qsave/seedproof_vectors_v1.json.h>
#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <string>
#include <vector>

using namespace QSAVE::seedproof;

BOOST_FIXTURE_TEST_SUITE(qsave_seedproof_statement_tests, BasicTestingSetup)

namespace {

UniValue Fixture()
{
    UniValue root;
    BOOST_REQUIRE(root.read(std::string(json_tests::seedproof_vectors_v1)));
    BOOST_REQUIRE(root.isObject());
    return root;
}

std::vector<unsigned char> Unhex(const std::string& s)
{
    const auto parsed = TryParseHex<unsigned char>(s);
    BOOST_REQUIRE(parsed.has_value());
    return *parsed;
}

std::vector<PathElement> ParsePathElements(const UniValue& path)
{
    std::vector<PathElement> out;
    for (const UniValue& e : path["elements"].getValues()) {
        out.push_back(PathElement{static_cast<uint32_t>(e["index"].getInt<int64_t>()),
                                  e["hardened"].get_bool()});
    }
    return out;
}

SourceFamily ParseFamily(const std::string& s)
{
    if (s == "p2pkh") return SourceFamily::P2PKH;
    if (s == "p2shP2wpkh") return SourceFamily::P2SH_P2WPKH;
    if (s == "p2wpkh") return SourceFamily::P2WPKH;
    if (s == "p2trKeyPath") return SourceFamily::P2TR_KEY_PATH;
    BOOST_FAIL("unknown source_family in fixture: " + s);
    return SourceFamily::P2WPKH;
}

StatementError ParseReason(const std::string& s)
{
    if (s == "SeedTooShort") return StatementError::SEED_TOO_SHORT;
    if (s == "CommitmentMismatch") return StatementError::COMMITMENT_MISMATCH;
    if (s == "ScriptMismatch") return StatementError::SCRIPT_MISMATCH;
    if (s == "UnsupportedFamily") return StatementError::UNSUPPORTED_FAMILY;
    if (s == "PpihUnbound") return StatementError::PPIH_UNBOUND;
    if (s == "Bip32InvalidChild") return StatementError::BIP32_INVALID_CHILD;
    BOOST_FAIL("unknown reason in fixture: " + s);
    return StatementError::OK;
}

PublicJournal ParseJournal(const UniValue& pub)
{
    PublicJournal j;
    j.cx = Unhex(pub["cx"].get_str());
    j.spent_script_pub_key = Unhex(pub["spent_script_pub_key"].get_str());
    j.spent_amount = static_cast<uint64_t>(pub["spent_amount"].getInt<int64_t>());
    j.source_family = ParseFamily(pub["source_family"].get_str());
    j.ppih = Unhex(pub["ppih"].get_str());
    return j;
}

PrivateWitness ParseWitness(const UniValue& wit)
{
    PrivateWitness w;
    w.wallet_seed = Unhex(wit["wallet_seed"].get_str());
    w.path = ParsePathElements(wit["path"]);
    w.leaf_context = Unhex(wit["leaf_context"].get_str());
    return w;
}

} // namespace

// Item 1 — THE KEYSTONE. The native COMMIT must reproduce the fixture's
// (secret -> Cx) pairs byte-for-byte. The seed-lane commitment is the
// standard round-constant Poseidon sponge over an injective 8x32-bit packing
// (statement.cpp AuthorityCommitment). The independent ground truth is the fixture, emitted +
// self-verified by the Rust reference and cross-locked to an independent third
// implementation.
BOOST_AUTO_TEST_CASE(commitment_parity_vectors)
{
    const UniValue root = Fixture();
    const auto& cases = root["commitment_parity"].getValues();
    BOOST_REQUIRE(!cases.empty());
    for (const UniValue& c : cases) {
        const std::vector<unsigned char> secret = Unhex(c["secret"].get_str());
        const std::vector<unsigned char> expected_cx = Unhex(c["cx"].get_str());
        BOOST_REQUIRE_EQUAL(secret.size(), 32U);
        BOOST_REQUIRE_EQUAL(expected_cx.size(), 32U);

        unsigned char cx[32];
        AuthorityCommitment(secret.data(), cx);
        BOOST_CHECK_MESSAGE(std::memcmp(cx, expected_cx.data(), 32) == 0,
                            "commitment parity broken for secret " + c["secret"].get_str());
    }
}

// The derivation of the QD4 record format: (seed, leaf_context) -> authority_secret -> Cx.
BOOST_AUTO_TEST_CASE(authority_secret_derivation_vectors)
{
    const UniValue root = Fixture();
    const auto& cases = root["authority_secret_derivation"].getValues();
    BOOST_REQUIRE(!cases.empty());
    for (const UniValue& c : cases) {
        const std::vector<unsigned char> seed = Unhex(c["wallet_seed"].get_str());
        const std::vector<unsigned char> ctx = Unhex(c["leaf_context"].get_str());
        const std::vector<unsigned char> expected_secret = Unhex(c["authority_secret"].get_str());
        const std::vector<unsigned char> expected_cx = Unhex(c["cx"].get_str());

        unsigned char secret[32];
        DeriveAuthoritySecret(seed, ctx, secret);
        BOOST_CHECK(std::memcmp(secret, expected_secret.data(), 32) == 0);
        unsigned char cx[32];
        AuthorityCommitment(secret, cx);
        BOOST_CHECK(std::memcmp(cx, expected_cx.data(), 32) == 0);
    }
}

// Item 2 — BIP32 CKD (hardened + non-hardened) against the locked vectors.
BOOST_AUTO_TEST_CASE(bip32_vectors)
{
    const UniValue root = Fixture();
    const auto& cases = root["bip32"].getValues();
    BOOST_REQUIRE(!cases.empty());
    for (const UniValue& c : cases) {
        const std::vector<unsigned char> seed = Unhex(c["seed"].get_str());
        const std::vector<PathElement> path = ParsePathElements(c["path"]);
        const std::vector<unsigned char> expected_key = Unhex(c["private_key"].get_str());
        const std::vector<unsigned char> expected_chain = Unhex(c["chain_code"].get_str());

        Bip32Node node;
        BOOST_REQUIRE(DeriveBip32Path(seed, path, node));
        BOOST_CHECK(std::memcmp(node.private_key, expected_key.data(), 32) == 0);
        BOOST_CHECK(std::memcmp(node.chain_code, expected_chain.data(), 32) == 0);
    }
}

// Item 3 — script construction for all four families, incl. the BIP86 P2TR
// key-path tweak (the fixture's P2TR value equals the canonical BIP86 vector).
BOOST_AUTO_TEST_CASE(script_family_vectors)
{
    const UniValue root = Fixture();
    const auto& cases = root["script"].getValues();
    BOOST_REQUIRE_EQUAL(cases.size(), 4U);
    for (const UniValue& c : cases) {
        const std::vector<unsigned char> seed = Unhex(c["seed"].get_str());
        const std::vector<PathElement> path = ParsePathElements(c["path"]);
        const SourceFamily family = ParseFamily(c["source_family"].get_str());
        const std::vector<unsigned char> expected_key = Unhex(c["private_key"].get_str());
        const std::vector<unsigned char> expected_spk = Unhex(c["script_pub_key"].get_str());

        Bip32Node node;
        BOOST_REQUIRE(DeriveBip32Path(seed, path, node));
        BOOST_CHECK(std::memcmp(node.private_key, expected_key.data(), 32) == 0);

        const auto spk = ScriptPubKeyForPrivate(family, node.private_key);
        BOOST_REQUIRE(spk.has_value());
        BOOST_CHECK(*spk == expected_spk);

        // The shape classifier must round-trip the family (the consensus
        // adapter relies on it to check the declared family against the
        // actual spent script).
        const auto classified = ClassifySpkFamily(*spk);
        BOOST_REQUIRE(classified.has_value());
        BOOST_CHECK(*classified == family);
    }
}

// Item 4 — the composed statement accepts the fixture's consistent pair.
BOOST_AUTO_TEST_CASE(statement_accepts_consistent_pair)
{
    const UniValue root = Fixture();
    const auto& cases = root["statement_positive"].getValues();
    BOOST_REQUIRE(!cases.empty());
    for (const UniValue& c : cases) {
        const PublicJournal j = ParseJournal(c["public"]);
        const PrivateWitness w = ParseWitness(c["witness"]);
        BOOST_CHECK(VerifyStatementNative(j, w) == StatementError::OK);
    }
}

// Item 5 — every soundness negative REJECTS with the exact reference reason.
// The first case is THE attack clause 2 exists to stop: an attacker's own
// valid Cx paired with a victim's script.
BOOST_AUTO_TEST_CASE(statement_rejects_all_negatives)
{
    const UniValue root = Fixture();
    const auto& cases = root["statement_negative"].getValues();
    BOOST_REQUIRE_EQUAL(cases.size(), 4U);
    bool saw_victim_script_case = false;
    for (const UniValue& c : cases) {
        const PublicJournal j = ParseJournal(c["public"]);
        const PrivateWitness w = ParseWitness(c["witness"]);
        const StatementError expected = ParseReason(c["reason"].get_str());
        BOOST_CHECK_MESSAGE(VerifyStatementNative(j, w) == expected,
                            "wrong rejection for: " + c["description"].get_str());
        if (c["description"].get_str().find("victim script") != std::string::npos) {
            saw_victim_script_case = true;
            BOOST_CHECK(expected == StatementError::SCRIPT_MISMATCH);
        }
    }
    BOOST_CHECK_MESSAGE(saw_victim_script_case,
                        "fixture must contain the foreign-seed + victim-script negative");
}

// As in the reference, a seed shorter than 16 bytes is rejected before anything else.
BOOST_AUTO_TEST_CASE(statement_rejects_short_seed)
{
    const UniValue root = Fixture();
    const UniValue& c = root["statement_positive"].getValues()[0];
    const PublicJournal j = ParseJournal(c["public"]);
    PrivateWitness w = ParseWitness(c["witness"]);
    w.wallet_seed.resize(15);
    BOOST_CHECK(VerifyStatementNative(j, w) == StatementError::SEED_TOO_SHORT);
}

BOOST_AUTO_TEST_SUITE_END()
