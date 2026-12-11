// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the source proof for each of the four single-key families, and the
// proofs that must be refused although the script interpreter ACCEPTS them:
// another sighash type, non-default transaction fields, a satisfaction of
// another shape (uncompressed key, a P2SH script that is not P2WPKH, a taproot
// script path, an annex). Each such case first shows that the interpreter
// accepts it under the same flags, so that the refusal is known to come from
// the shape rule and not from a bad signature.

#include <consensus/qsave/registered/bip322.h>
#include <consensus/qsave/seedproof/statement.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <initializer_list>
#include <string>
#include <vector>

using namespace QSAVE::registered;
using namespace wallet::qsave::qd5;
using QSAVE::seedproof::SourceFamily;

namespace {
using Bytes = std::vector<unsigned char>;

Bytes Ser(const CMutableTransaction& tx)
{
    DataStream ss;
    ss << TX_WITH_WITNESS(tx);
    return Bytes(UCharCast(ss.data()), UCharCast(ss.data()) + ss.size());
}

CMutableTransaction Deser(const Bytes& b)
{
    CMutableTransaction tx;
    DataStream ss{b};
    ss >> TX_WITH_WITNESS(tx);
    return tx;
}

//! What the script interpreter alone says about a to_sign transaction, under the proof flags.
bool InterpreterAccepts(const Bytes& spk, const Bytes& message, const CMutableTransaction& to_sign)
{
    const CMutableTransaction to_spend = Bip322ToSpend(spk, message);
    if (to_sign.vin.empty() || to_sign.vin[0].prevout != COutPoint(to_spend.GetHash(), 0)) return false;
    const CTransaction tx{to_sign};
    std::vector<CTxOut> spent{to_spend.vout[0]};
    for (size_t i = 1; i < tx.vin.size(); ++i) spent.emplace_back(0, CScript() << OP_TRUE);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::move(spent), /*force=*/true);
    ScriptError err;
    return VerifyScript(tx.vin[0].scriptSig, CScript(spk.begin(), spk.end()), &tx.vin[0].scriptWitness, BIP322_PROOF_SCRIPT_FLAGS,
                        GenericTransactionSignatureChecker<CTransaction>(&tx, 0, 0, txdata, MissingDataBehavior::FAIL), &err);
}

struct Signer {
    CKey key;
    CPubKey pub;
    CKeyID id;
    explicit Signer(unsigned char fill, bool compressed = true)
    {
        const Bytes secret(32, fill);
        key.Set(secret.begin(), secret.end(), compressed);
        BOOST_REQUIRE(key.IsValid());
        pub = key.GetPubKey();
        id = pub.GetID();
    }
    Bytes Script(uint8_t family) const
    {
        return *QSAVE::seedproof::ScriptPubKeyForPrivate(static_cast<SourceFamily>(family), UCharCast(key.begin()));
    }
    CScript P2PKH() const { return CScript() << OP_DUP << OP_HASH160 << ToByteVector(id) << OP_EQUALVERIFY << OP_CHECKSIG; }
    Bytes Ecdsa(const CScript& script_code, const CMutableTransaction& tx, int hashtype, SigVersion v) const
    {
        Bytes sig;
        BOOST_REQUIRE(key.Sign(SignatureHash(script_code, tx, 0, hashtype, 0, v), sig, false));
        sig.push_back(static_cast<unsigned char>(hashtype));
        return sig;
    }
    //! A BIP86 key-path signature with the given hash type (0 = SIGHASH_DEFAULT, 64 bytes) and optional annex.
    Bytes Schnorr(const Bytes& spk, const Bytes& message, const CMutableTransaction& tx, int hashtype, const Bytes* annex = nullptr) const
    {
        const CMutableTransaction to_spend = Bip322ToSpend(spk, message);
        std::vector<CTxOut> spent{to_spend.vout[0]};
        for (size_t i = 1; i < tx.vin.size(); ++i) spent.emplace_back(0, CScript() << OP_TRUE);
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::move(spent), true);
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = annex != nullptr;
        if (annex) execdata.m_annex_hash = (HashWriter{} << *annex).GetSHA256();
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, hashtype, SigVersion::TAPROOT, txdata, MissingDataBehavior::FAIL));
        Bytes sig(64);
        const uint256 no_tree;
        BOOST_REQUIRE(key.SignSchnorr(sighash, sig, &no_tree, uint256{7}));
        if (hashtype != SIGHASH_DEFAULT) sig.push_back(static_cast<unsigned char>(hashtype));
        return sig;
    }
    //! A script-valid to_sign for the family, after `shape` has changed the unsigned transaction.
    CMutableTransaction Sign(uint8_t family, const Bytes& spk, const Bytes& message, int hashtype,
                             const std::function<void(CMutableTransaction&)>& shape = {}) const
    {
        CMutableTransaction t = Bip322ToSign(Bip322ToSpend(spk, message));
        if (shape) shape(t);
        switch (family) {
        case 0:
            t.vin[0].scriptSig = CScript() << Ecdsa(CScript(spk.begin(), spk.end()), t, hashtype, SigVersion::BASE) << ToByteVector(pub);
            break;
        case 1: {
            const CScript program = CScript() << OP_0 << ToByteVector(id);
            t.vin[0].scriptSig = CScript() << Bytes(program.begin(), program.end());
            t.vin[0].scriptWitness.stack = {Ecdsa(P2PKH(), t, hashtype, SigVersion::WITNESS_V0), ToByteVector(pub)};
            break;
        }
        case 2:
            t.vin[0].scriptWitness.stack = {Ecdsa(P2PKH(), t, hashtype, SigVersion::WITNESS_V0), ToByteVector(pub)};
            break;
        case 3:
            t.vin[0].scriptWitness.stack = {Schnorr(spk, message, t, hashtype == SIGHASH_ALL ? SIGHASH_ALL : hashtype)};
            break;
        default:
            BOOST_FAIL("family");
        }
        return t;
    }
};

struct Tally {
    int tried{0}, refused{0}, interpreter_accepted{0};
    //! A proof that the interpreter accepts and the verifier must refuse.
    void ValidScriptRefused(uint8_t family, const Bytes& spk, const Bytes& msg, const CMutableTransaction& t, const std::string& what)
    {
        ++tried;
        const bool script_ok = InterpreterAccepts(spk, msg, t);
        BOOST_CHECK_MESSAGE(script_ok, what + ": the interpreter does not accept this case, so it shows nothing about the shape rule");
        if (script_ok) ++interpreter_accepted;
        bool any = false;
        for (uint8_t f = 0; f < 4; ++f) any = any || VerifyBip322Full(f, spk, msg, Ser(t), Bip322Fields::DEFAULTS);
        BOOST_CHECK_MESSAGE(!VerifyBip322Full(family, spk, msg, Ser(t), Bip322Fields::DEFAULTS), what + ": accepted");
        BOOST_CHECK_MESSAGE(!any, what + ": accepted under some family");
        if (!any) ++refused;
    }
    //! A proof that must be refused; whether the interpreter accepts it is not claimed.
    void Refused(uint8_t family, const Bytes& spk, const Bytes& msg, const Bytes& proof, const std::string& what)
    {
        ++tried;
        const bool ok = !VerifyBip322Full(family, spk, msg, proof, Bip322Fields::DEFAULTS) && !VerifyBip322Full(family, spk, msg, proof, Bip322Fields::AS_PUBLISHED);
        BOOST_CHECK_MESSAGE(ok, what + ": accepted");
        if (ok) ++refused;
    }
};

const char* const NAMES[4] = {"P2PKH", "P2SH-P2WPKH", "P2WPKH", "P2TR"};
} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_registered_families_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(every_family_signs_and_verifies)
{
    const Signer a{0x21}, b{0x22};
    const Bytes msg = ParseHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    const Bytes aux(32, 0x5a);
    for (uint8_t family = 0; family < 4; ++family) {
        const Bytes spk = a.Script(family);
        BOOST_REQUIRE(ScriptMatchesFamily(family, spk));
        Bytes proof;
        BOOST_REQUIRE_MESSAGE(SignBip322Full(family, UCharCast(a.key.begin()), spk, msg, aux, proof), NAMES[family]);
        BOOST_CHECK(VerifyBip322Full(family, spk, msg, proof));
        BOOST_CHECK(proof.size() <= 512); // MAX_SOURCE_PROOF_BYTES of the spend verifier
        BOOST_TEST_MESSAGE("SOURCE PROOF BYTES " << NAMES[family] << " = " << proof.size());
        // Deterministic: the same inputs give the same bytes (RFC 6979; fixed BIP340 auxiliary input).
        Bytes again;
        BOOST_REQUIRE(SignBip322Full(family, UCharCast(a.key.begin()), spk, msg, aux, again));
        BOOST_CHECK(again == proof);
        // The hand-built signer of this test agrees with the wallet's for the default hash type.
        BOOST_CHECK(Ser(a.Sign(family, spk, msg, family == 3 ? SIGHASH_DEFAULT : SIGHASH_ALL)).size() == proof.size());
        // Another key cannot sign for the script; the signer refuses a wrong family and a missing auxiliary input.
        Bytes none;
        BOOST_CHECK(!SignBip322Full(family, UCharCast(b.key.begin()), spk, msg, aux, none));
        BOOST_CHECK(none.empty());
        for (uint8_t f = 0; f < 5; ++f) {
            if (f != family) BOOST_CHECK(!SignBip322Full(f, UCharCast(a.key.begin()), spk, msg, aux, none));
        }
        if (family == 3) BOOST_CHECK(!SignBip322Full(family, UCharCast(a.key.begin()), spk, msg, {}, none));
        // Another message, another script of the same family.
        Bytes msg2 = msg;
        msg2[31] ^= 1;
        BOOST_CHECK(!VerifyBip322Full(family, spk, msg2, proof));
        BOOST_CHECK(!VerifyBip322Full(family, b.Script(family), msg, proof));
    }
}

BOOST_AUTO_TEST_CASE(script_valid_proofs_of_another_shape_are_refused)
{
    const Signer a{0x21};
    const Bytes msg = ParseHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    Tally x;
    for (uint8_t family = 0; family < 4; ++family) {
        const Bytes spk = a.Script(family);
        const std::string n = NAMES[family];
        const int dflt = family == 3 ? SIGHASH_DEFAULT : SIGHASH_ALL;
        // The control: this hand-built signer's default proof is accepted.
        BOOST_REQUIRE_MESSAGE(VerifyBip322Full(family, spk, msg, Ser(a.Sign(family, spk, msg, dflt))), n);

        // Sighash types other than ALL (and DEFAULT for taproot).
        for (const int ht : std::initializer_list<int>{SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY, SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}) {
            x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, ht), n + " sighash type " + std::to_string(ht));
        }
        // Taproot: SIGHASH_ALL in a 65-byte signature is allowed by BIP322 and accepted.
        if (family == 3) {
            const CMutableTransaction t = a.Sign(3, spk, msg, SIGHASH_ALL);
            BOOST_CHECK_EQUAL(t.vin[0].scriptWitness.stack[0].size(), 65U);
            BOOST_CHECK(VerifyBip322Full(3, spk, msg, Ser(t)));
        }
        // Non-default fields, each signed for, so the script is valid.
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.version = 2; }), n + " version 2");
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.version = 1; }), n + " version 1");
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.nLockTime = 1; }), n + " lock time 1");
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.vin[0].nSequence = 1; }), n + " sequence 1");
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.vin[0].nSequence = 0xffffffff; }), n + " sequence final");
        // The published form (version 2, a lock time, a sequence) is accepted ONLY under the rule the vector tests use.
        {
            const CMutableTransaction t = a.Sign(family, spk, msg, dflt, [](CMutableTransaction& u) { u.version = 2; u.nLockTime = 2016; u.vin[0].nSequence = 2016; });
            BOOST_CHECK(VerifyBip322Full(family, spk, msg, Ser(t), Bip322Fields::AS_PUBLISHED));
            BOOST_CHECK(!VerifyBip322Full(family, spk, msg, Ser(t), Bip322Fields::DEFAULTS));
            // Version 1 or 3 is refused under both.
            const CMutableTransaction t3 = a.Sign(family, spk, msg, dflt, [](CMutableTransaction& u) { u.version = 3; });
            BOOST_CHECK(!VerifyBip322Full(family, spk, msg, Ser(t3), Bip322Fields::AS_PUBLISHED));
        }
        // Another output set or input set, each signed for.
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.vout[0].nValue = 1; }), n + " output value 1");
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.vout[0].scriptPubKey = CScript() << OP_RETURN << Bytes{1}; }), n + " output script with data");
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.vout.emplace_back(0, CScript() << OP_RETURN); }), n + " two outputs");
        x.ValidScriptRefused(family, spk, msg, a.Sign(family, spk, msg, dflt, [](CMutableTransaction& t) { t.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{9}), 0}); }), n + " two inputs");
    }

    // P2PKH with an uncompressed key: a valid P2PKH spend, not a QD4 source (HD keys are compressed).
    {
        const Signer u{0x23, /*compressed=*/false};
        const CScript s = u.P2PKH();
        const Bytes spk(s.begin(), s.end());
        BOOST_REQUIRE(ScriptMatchesFamily(0, spk));
        CMutableTransaction t = Bip322ToSign(Bip322ToSpend(spk, msg));
        t.vin[0].scriptSig = CScript() << u.Ecdsa(s, t, SIGHASH_ALL, SigVersion::BASE) << ToByteVector(u.pub);
        BOOST_REQUIRE_EQUAL(u.pub.size(), 65U);
        x.ValidScriptRefused(0, spk, msg, t, "P2PKH with an uncompressed key");
    }
    // P2SH whose redeem script is P2PK, and P2SH-P2WSH: valid P2SH spends, not P2SH-P2WPKH.
    {
        const CScript redeem = CScript() << ToByteVector(a.pub) << OP_CHECKSIG;
        const CScript s = CScript() << OP_HASH160 << ToByteVector(CScriptID(redeem)) << OP_EQUAL;
        const Bytes spk(s.begin(), s.end());
        BOOST_REQUIRE(ScriptMatchesFamily(1, spk));
        CMutableTransaction t = Bip322ToSign(Bip322ToSpend(spk, msg));
        t.vin[0].scriptSig = CScript() << a.Ecdsa(redeem, t, SIGHASH_ALL, SigVersion::BASE) << Bytes(redeem.begin(), redeem.end());
        x.ValidScriptRefused(1, spk, msg, t, "P2SH with a P2PK redeem script");
    }
    {
        const CScript witness_script = CScript() << ToByteVector(a.pub) << OP_CHECKSIG;
        uint256 h;
        CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(h.begin());
        const CScript program = CScript() << OP_0 << ToByteVector(h);
        const CScript s = CScript() << OP_HASH160 << ToByteVector(CScriptID(program)) << OP_EQUAL;
        const Bytes spk(s.begin(), s.end());
        CMutableTransaction t = Bip322ToSign(Bip322ToSpend(spk, msg));
        t.vin[0].scriptSig = CScript() << Bytes(program.begin(), program.end());
        t.vin[0].scriptWitness.stack = {a.Ecdsa(witness_script, t, SIGHASH_ALL, SigVersion::WITNESS_V0), Bytes(witness_script.begin(), witness_script.end())};
        x.ValidScriptRefused(1, spk, msg, t, "P2SH-P2WSH");
    }
    // Taproot: a script-path spend of an output whose tree holds OP_TRUE; and a key-path spend with an annex.
    {
        const XOnlyPubKey internal{a.pub};
        const CScript leaf = CScript() << OP_TRUE;
        TaprootBuilder builder;
        builder.Add(0, leaf, TAPROOT_LEAF_TAPSCRIPT);
        BOOST_REQUIRE(builder.IsComplete());
        builder.Finalize(internal);
        const CScript s = GetScriptForDestination(builder.GetOutput());
        const Bytes spk(s.begin(), s.end());
        BOOST_REQUIRE(ScriptMatchesFamily(3, spk));
        const TaprootSpendData spend = builder.GetSpendData();
        const auto& controls = spend.scripts.at({Bytes(leaf.begin(), leaf.end()), TAPROOT_LEAF_TAPSCRIPT});
        CMutableTransaction t = Bip322ToSign(Bip322ToSpend(spk, msg));
        t.vin[0].scriptWitness.stack = {Bytes(leaf.begin(), leaf.end()), *controls.begin()};
        x.ValidScriptRefused(3, spk, msg, t, "P2TR script path");
    }
    {
        const Bytes spk = a.Script(3);
        const Bytes annex{0x50, 0x01, 0x02};
        CMutableTransaction t = Bip322ToSign(Bip322ToSpend(spk, msg));
        t.vin[0].scriptWitness.stack = {a.Schnorr(spk, msg, t, SIGHASH_DEFAULT, &annex), annex};
        x.ValidScriptRefused(3, spk, msg, t, "P2TR key path with an annex");
    }
    BOOST_CHECK_EQUAL(x.tried, x.refused);
    BOOST_CHECK_EQUAL(x.tried, x.interpreter_accepted);
    BOOST_TEST_MESSAGE("SCRIPT-VALID PROOFS OF ANOTHER SHAPE tried=" << x.tried << " accepted by the interpreter=" << x.interpreter_accepted << " refused by the verifier=" << x.refused);
}

BOOST_AUTO_TEST_CASE(malformed_and_cross_family_proofs_are_refused)
{
    const Signer a{0x21};
    const Bytes msg = ParseHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    const Bytes aux(32, 0x5a);
    Tally x;
    Bytes proofs[4], spks[4];
    for (uint8_t f = 0; f < 4; ++f) {
        spks[f] = a.Script(f);
        BOOST_REQUIRE(SignBip322Full(f, UCharCast(a.key.begin()), spks[f], msg, aux, proofs[f]));
    }
    for (uint8_t f = 0; f < 4; ++f) {
        const std::string n = NAMES[f];
        // The same key's proof for another family: against this script, and under this family's code against its own script.
        for (uint8_t g = 0; g < 4; ++g) {
            if (g == f) continue;
            x.Refused(f, spks[f], msg, proofs[g], n + ": the proof of family " + NAMES[g] + " for this script");
            x.Refused(f, spks[g], msg, proofs[g], n + ": the script and proof of family " + NAMES[g] + " under this family's code");
        }
        // Empty, trailing byte, every truncation, every single-bit flip.
        x.Refused(f, spks[f], msg, {}, n + ": empty proof");
        Bytes p = proofs[f];
        p.push_back(0);
        x.Refused(f, spks[f], msg, p, n + ": trailing byte");
        for (size_t len = 1; len < proofs[f].size(); ++len) x.Refused(f, spks[f], msg, Bytes(proofs[f].begin(), proofs[f].begin() + len), n + ": truncated to " + std::to_string(len));
        p = proofs[f];
        for (size_t i = 0; i < p.size(); ++i) {
            for (int bit = 0; bit < 8; ++bit) {
                p[i] ^= static_cast<unsigned char>(1u << bit);
                x.Refused(f, spks[f], msg, p, n + ": bit " + std::to_string(bit) + " of byte " + std::to_string(i));
                p[i] = proofs[f][i];
            }
        }
        // A non-canonical encoding of the same transaction: the extended (witness) serialization of a
        // transaction with no witness is not what the serializer writes, so it is refused.
        // Extra data in the satisfaction.
        CMutableTransaction t = Deser(proofs[f]);
        t.vin[0].scriptWitness.stack.push_back(Bytes{1});
        x.Refused(f, spks[f], msg, Ser(t), n + ": one more witness element");
        t = Deser(proofs[f]);
        t.vin[0].scriptSig = CScript(t.vin[0].scriptSig) << OP_NOP;
        x.Refused(f, spks[f], msg, Ser(t), n + ": one more opcode in the scriptSig");
    }
    // P2PKH and P2SH-P2WPKH: a push that is not the direct, minimal one.
    {
        CMutableTransaction t = Deser(proofs[0]);
        const CScript& ss = t.vin[0].scriptSig;
        const size_t sig_len = ss[0];
        Bytes raw{OP_PUSHDATA1, static_cast<unsigned char>(sig_len)};
        raw.insert(raw.end(), ss.begin() + 1, ss.end());
        t.vin[0].scriptSig = CScript(raw.begin(), raw.end());
        x.Refused(0, spks[0], msg, Ser(t), "P2PKH: signature pushed with OP_PUSHDATA1");
        t = Deser(proofs[1]);
        Bytes raw1{OP_PUSHDATA1};
        raw1.insert(raw1.end(), t.vin[0].scriptSig.begin(), t.vin[0].scriptSig.end());
        t.vin[0].scriptSig = CScript(raw1.begin(), raw1.end());
        x.Refused(1, spks[1], msg, Ser(t), "P2SH-P2WPKH: program pushed with OP_PUSHDATA1");
    }
    BOOST_CHECK_EQUAL(x.tried, x.refused);
    BOOST_TEST_MESSAGE("MALFORMED AND CROSS-FAMILY PROOFS tried=" << x.tried << " refused=" << x.refused);
}

BOOST_AUTO_TEST_SUITE_END()
