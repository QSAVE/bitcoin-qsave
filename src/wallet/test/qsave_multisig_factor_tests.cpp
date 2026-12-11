// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the multisignature second factor (consensus/qsave/registered/
// multisig_factor.h), driven end to end by the wallet-side code: three signers
// with three seeds, one record each, a 2-of-3 spend signed by two of them, and
// the verifier's steps checked for bare, P2SH and P2WSH scripts.
//
// TEST CHOICES: profile byte 0x03. SLH-DSA-SHA2-128s is the parameter
// set; source profile 0x02 and the family values 0x10 to 0x12 are the
// multisignature factor's.
// The transaction message is a TEST STAND-IN (a hash of the transaction with
// every scriptSig and witness removed, and the input index): the exact-
// transaction digest is not part of this code.
//
// Seeds: the published BIP39 test mnemonic ("abandon" x23, "art") with the
// passphrases "qsave-test-signer-1" to "-3" and "qsave-test-other-1", "-2":
//   python3 -c "import hashlib;print(hashlib.pbkdf2_hmac('sha512',
//     ('abandon '*23+'art').encode(), b'mnemonic'+b'<passphrase>', 2048).hex())"
// The same command with "TREZOR" gives the published seed bda85446...fcc8.

#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/factor_carrier.h>
#include <test/util/qsave_factor_carrier_double.h>
#include <consensus/qsave/registered/multisig_factor.h>
#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/registered/spend_verifier.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <key.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_multisig.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <string>
#include <vector>

using namespace QSAVE::registered;
using namespace wallet::qsave::qd5;
namespace recon = QSAVE::seedproof::qd4recon;

namespace {
using Bytes = std::vector<unsigned char>;

const char* const SIGNER_SEED_HEX[3] = {
    "23002ab4f900081bbbd034473dba583123160d756ed830b3220e8839a31a7ed06712d73cf698b0dde538db0376ccaa81fec701a5ad6ac7c207692e6e1cf1cfff",
    "a43429b01732c83bbb3d4986c2e11b8a028f44f10fcdc6305407e04b66cbf3bf8ea09577b7a9a1f0886a37629901dcfcfdb4c4d98ce66b98c4743130fefe8768",
    "66131c176e4ff80bd19f86c671a72fb6154b77bd0daf570134a90eac6911516221a0004ae60b79df77e84b230d24e078cb4c1be975419570b50d9531bf409a05",
};
const char* const OTHER_SEED_HEX[2] = {
    "52ec7ff5070d39a395bd43264d59dc539e3d24228bb0d3b612ff602a147305214431b1a9630f7cc62d87eebdfe82db75b33a26be8737af4812713bd19d3b2cdb",
    "ddca5c3ffc5638d3d93bdc0942d2bd878fd8597e30fb40d3eac5e31a8427c684ba3abf37f52938e1b5d2d6bb07a64257245b442074b54e8723f646f4d9d3c25d",
};

constexpr slhdsa::ParamSet PS = slhdsa::ParamSet::SHA2_128S; // a test choice
constexpr int CUTOFF = 10;
constexpr int ENFORCEMENT = 16;
constexpr int SPEND_HEIGHT = 20;
constexpr CAmount SPENT_AMOUNT = 50'000;

struct MemoryStore final : AnchorStore {
    std::optional<Anchor> ReadAnchor(const uint256&) const override { return std::nullopt; }
};

Registry MakeMultisigRegistry()
{
    Registry r = qsave_registered_test::MakeRegistry(PS, CUTOFF);
    r.entries[0].source_profiles = {0x01, SOURCE_PROFILE_MULTISIG_SIGNER};
    r.hash = RegistryHash(EncodeRegistry(r));
    return r;
}

CBlock BlockWithRecords(const std::vector<Bytes>& records)
{
    CBlock b;
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vout.emplace_back(50, CScript() << OP_TRUE);
    for (const Bytes& r : records) cb.vout.emplace_back(0, qsave_registered_test::RecordScript(r));
    b.vtx.push_back(MakeTransactionRef(cb));
    return b;
}

//! TEST STAND-IN for the exact-transaction digest: no scriptSig, no witness.
uint256 TestTransactionMessage(const CMutableTransaction& tx, unsigned int input_index)
{
    CMutableTransaction bare{tx};
    for (CTxIn& in : bare.vin) {
        in.scriptSig.clear();
        in.scriptWitness.SetNull();
    }
    HashWriter hw = TaggedHash("QSAVE/test/transaction-message");
    hw << TX_NO_WITNESS(bare) << input_index;
    return hw.GetSHA256();
}

Bytes PolicyScript(uint8_t m, const std::vector<Bytes>& keys)
{
    CScript s;
    s << CScript::EncodeOP_N(m);
    for (const Bytes& k : keys) s << k;
    s << CScript::EncodeOP_N(static_cast<int>(keys.size())) << OP_CHECKMULTISIG;
    return Bytes(s.begin(), s.end());
}

struct Signer {
    Bytes seed;
    SignerKey key;
    CKey ckey;
};

Signer MakeSigner(const char* seed_hex, uint8_t family, uint32_t index = 0)
{
    Signer s;
    s.seed = ParseHex(seed_hex);
    BOOST_REQUIRE(DeriveSignerKey(s.seed, /*network=*/3, family, /*account=*/0, /*change=*/0, index, s.key));
    s.ckey.Set(s.key.private_key.begin(), s.key.private_key.end(), true);
    BOOST_REQUIRE(s.ckey.IsValid());
    return s;
}

Bytes PubBytes(const Signer& s) { return Bytes(s.key.public_key.begin(), s.key.public_key.end()); }

Bytes ClassicalSig(const CKey& key, const Bytes& policy_script, const CMutableTransaction& tx, unsigned int n_in,
                   SigVersion sv, int hash_type = SIGHASH_ALL)
{
    const CScript code(policy_script.begin(), policy_script.end());
    const uint256 h = SignatureHash(code, tx, n_in, hash_type, SPENT_AMOUNT, sv);
    Bytes sig;
    BOOST_REQUIRE(key.Sign(h, sig));
    sig.push_back(static_cast<unsigned char>(hash_type));
    return sig;
}

//! Put the satisfaction of a family on input `n_in`.
void Satisfy(CMutableTransaction& tx, unsigned int n_in, uint8_t family, const Bytes& policy_script, const std::vector<Bytes>& sigs)
{
    if (family == FAMILY_P2WSH_MULTISIG) {
        tx.vin[n_in].scriptWitness.stack.clear();
        tx.vin[n_in].scriptWitness.stack.emplace_back();
        for (const Bytes& s : sigs) tx.vin[n_in].scriptWitness.stack.push_back(s);
        tx.vin[n_in].scriptWitness.stack.push_back(policy_script);
        return;
    }
    CScript ss;
    ss << OP_0;
    for (const Bytes& s : sigs) ss << s;
    if (family == FAMILY_P2SH_MULTISIG) ss << policy_script;
    tx.vin[n_in].scriptSig = ss;
}

bool ScriptAccepts(const CMutableTransaction& mtx, unsigned int n_in, const std::vector<CTxOut>& spent)
{
    const CTransaction tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, true);
    ScriptError err;
    return VerifyScript(tx.vin[n_in].scriptSig, spent[n_in].scriptPubKey, &tx.vin[n_in].scriptWitness,
                        SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_NULLDUMMY,
                        GenericTransactionSignatureChecker<CTransaction>(&tx, n_in, spent[n_in].nValue, txdata, MissingDataBehavior::FAIL), &err);
}

Bytes PqSign(const RegistryEntry& e, const Registration& r, const uint256& txmsg)
{
    const Hash32 am = AuthorizationMessage(e.factor_id, e.factor_version, std::span<const unsigned char>{txmsg.begin(), 32});
    Bytes sig;
    BOOST_REQUIRE(SignAuthorization(static_cast<slhdsa::ParamSet>(e.parameter_set), r.key.sk, am, {}, sig));
    return sig;
}

MultisigFactorEntry Entry(uint8_t position, const Registration& r, const Bytes& pq_sig)
{
    return MultisigFactorEntry{position, EncodeFactor(r.record, r.commitment_blind, r.bip322_full_signature, r.key.pk, pq_sig)};
}

MultisigSignerRequest Req(uint8_t family, uint8_t position, uint8_t format_id = 0x41, uint32_t index = 0)
{
    return MultisigSignerRequest{PS, PROFILE_S_SUGGESTED_AUTHORITY_PROFILE, format_id, /*network=*/3, family, /*account=*/0, /*change=*/0, index, position};
}

const char* FamilyName(uint8_t f)
{
    return f == FAMILY_BARE_MULTISIG ? "bare" : f == FAMILY_P2SH_MULTISIG ? "P2SH" : f == FAMILY_P2WSH_MULTISIG ? "P2WSH" : "?";
}

void ExpectAbsent(const MultisigVerdict& v, int step, const char* reason, const std::string& what)
{
    BOOST_CHECK_MESSAGE(v.status == FactorStatus::ABSENT && v.step == step && std::string{v.reason} == reason,
                        what << ": got status " << static_cast<int>(v.status) << " step " << v.step << " reason " << v.reason
                             << ", expected ABSENT step " << step << " reason " << reason);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_multisig_factor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(policy_script_shapes)
{
    const Signer a = MakeSigner(SIGNER_SEED_HEX[0], FAMILY_P2WSH_MULTISIG);
    const Signer b = MakeSigner(SIGNER_SEED_HEX[1], FAMILY_P2WSH_MULTISIG);
    const Signer c = MakeSigner(SIGNER_SEED_HEX[2], FAMILY_P2WSH_MULTISIG);
    const std::vector<Bytes> keys{PubBytes(a), PubBytes(b), PubBytes(c)};
    MultisigPolicy p;
    for (uint8_t m = 1; m <= 3; ++m) {
        BOOST_REQUIRE(ParseMultisigPolicyScript(PolicyScript(m, keys), p));
        BOOST_CHECK_EQUAL(p.threshold, m);
        BOOST_CHECK_EQUAL(p.keys.size(), 3U);
    }
    // 16 keys is the limit of this profile.
    std::vector<Bytes> many(16, keys[0]);
    BOOST_CHECK(ParseMultisigPolicyScript(PolicyScript(16, many), p));

    const Bytes good = PolicyScript(2, keys);
    int refused = 0, tried = 0;
    const auto refuse = [&](Bytes s, const char* what) {
        ++tried;
        const bool ok = ParseMultisigPolicyScript(s, p);
        BOOST_CHECK_MESSAGE(!ok, what);
        if (!ok) ++refused;
    };
    { Bytes s = good; s[0] = OP_0; refuse(s, "threshold 0"); }
    { Bytes s = PolicyScript(3, keys); s[0] = OP_4; refuse(s, "threshold above the key count"); }
    { Bytes s = good; s.back() = OP_CHECKMULTISIGVERIFY; refuse(s, "OP_CHECKMULTISIGVERIFY"); }
    { Bytes s = good; s.push_back(OP_NOP); refuse(s, "an opcode after OP_CHECKMULTISIG"); }
    { Bytes s = good; s[s.size() - 2] = OP_2; refuse(s, "OP_n that is not the key count"); }
    { Bytes s = good; s[2] = 0x06; refuse(s, "a hybrid key prefix"); }
    { Bytes s = good; s[2] = 0x04; refuse(s, "a 33-byte key with prefix 04"); }
    { Bytes s = good; for (int i = 3; i < 35; ++i) s[i] = 0xff; refuse(s, "a key that is not a curve point"); }
    { Bytes s = good; s.pop_back(); refuse(s, "truncated"); }
    { Bytes s(good.begin() + 1, good.end()); refuse(s, "no threshold"); }
    {   // a time lock in front: <500000> OP_CHECKLOCKTIMEVERIFY OP_DROP <2-of-3>
        CScript t;
        t << 500000 << OP_CHECKLOCKTIMEVERIFY << OP_DROP;
        Bytes s(t.begin(), t.end());
        s.insert(s.end(), good.begin(), good.end());
        refuse(s, "a time-locked multisignature script");
    }
    {   // a Lightning-style branch: OP_IF <2-of-3> OP_ELSE ... is not this shape
        Bytes s{OP_IF};
        s.insert(s.end(), good.begin(), good.end());
        s.push_back(OP_ENDIF);
        refuse(s, "a script with a branch");
    }
    {   // 17 keys needs a pushed number, which this profile does not take
        std::vector<Bytes> seventeen(17, keys[0]);
        CScript t;
        t << OP_1;
        for (const Bytes& k : seventeen) t << k;
        t << 17 << OP_CHECKMULTISIG;
        refuse(Bytes(t.begin(), t.end()), "17 keys");
    }
    refuse(Bytes{}, "empty");
    BOOST_TEST_MESSAGE("policy script shapes: " << tried << " refused shapes tried, " << refused << " refused");
    BOOST_CHECK_EQUAL(tried, refused);
}

//! The whole rule for one family.
static void RunFamily(uint8_t family)
{
    BOOST_TEST_MESSAGE("family " << FamilyName(family));
    const Registry reg = MakeMultisigRegistry();
    const RegistryEntry& entry = reg.entries[0];
    MemoryStore store;
    AnchorIndex anchors{store};

    // Three signers, three seeds, one 2-of-3 script.
    std::vector<Signer> signers;
    for (int i = 0; i < 3; ++i) signers.push_back(MakeSigner(SIGNER_SEED_HEX[i], family));
    const std::vector<Bytes> keys{PubBytes(signers[0]), PubBytes(signers[1]), PubBytes(signers[2])};
    const Bytes policy = PolicyScript(2, keys);
    const Bytes spk = MultisigScriptPubKey(family, policy);
    const SigVersion sv = family == FAMILY_P2WSH_MULTISIG ? SigVersion::WITNESS_V0 : SigVersion::BASE;

    // One record per signer, each made with that signer's seed alone.
    std::vector<Registration> regs(3);
    for (uint8_t i = 0; i < 3; ++i) {
        BOOST_REQUIRE(BuildMultisigSignerRegistration(signers[i].seed, Req(family, i, i == 1 ? 0x43 : 0x41), policy, regs[i]));
        BOOST_CHECK_EQUAL(regs[i].record.size(), i == 1 ? 80U : 68U);
        BOOST_CHECK(regs[i].script_pub_key == spk);
    }
    // A seed cannot register for a position it does not hold.
    {
        Registration bad;
        BOOST_CHECK(!BuildMultisigSignerRegistration(signers[0].seed, Req(family, 1), policy, bad));
    }
    // Signers 0 and 1 are mined before advance registration ends. Signer 2 is too
    // for `anchors`, and one block late for `anchors_late`.
    BOOST_CHECK_EQUAL(anchors.ConnectBlock(BlockWithRecords({regs[0].record, regs[1].record}), 5, reg), 2U);
    BOOST_CHECK_EQUAL(anchors.ConnectBlock(BlockWithRecords({regs[2].record}), CUTOFF, reg), 1U);
    MemoryStore store_late;
    AnchorIndex anchors_late{store_late};
    anchors_late.ConnectBlock(BlockWithRecords({regs[0].record, regs[1].record}), 5, reg);
    BOOST_CHECK_EQUAL(anchors_late.ConnectBlock(BlockWithRecords({regs[2].record}), CUTOFF + 1, reg), 0U);

    // The spend: two inputs (the multisignature coin is input 1), one output.
    const auto make_tx = [&](uint8_t salt) {
        CMutableTransaction m;
        m.version = 2;
        m.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{salt}), 7});
        m.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(salt + 1)}), 0});
        m.vout.emplace_back(SPENT_AMOUNT - 500, CScript() << OP_0 << Bytes(20, 0x11));
        return m;
    };
    const std::vector<CTxOut> spent{CTxOut{1234, CScript() << OP_TRUE}, CTxOut{SPENT_AMOUNT, CScript(spk.begin(), spk.end())}};
    const unsigned int N = 1;

    // What is signed, and in what order, under this stand-in message (which,
    // like the OP_RETURN carrier's message, leaves out the scriptSig): Profile
    // S first, over the message; the ordinary signatures last. Under the
    // paired carrier the message binds the txid
    // and a P2SH input must be signed the other way round: see the
    // case below.
    CMutableTransaction tx = make_tx(0x40);
    const uint256 msg = TestTransactionMessage(tx, N);
    const Bytes pq0 = PqSign(entry, regs[0], msg);
    const Bytes pq1 = PqSign(entry, regs[1], msg);
    const Bytes pq2 = PqSign(entry, regs[2], msg);
    const auto sign_classical = [&](CMutableTransaction& t, const std::vector<int>& who) {
        std::vector<Bytes> sigs;
        for (int i : who) sigs.push_back(ClassicalSig(signers[i].ckey, policy, t, N, sv));
        Satisfy(t, N, family, policy, sigs);
    };
    sign_classical(tx, {0, 2});
    BOOST_REQUIRE(ScriptAccepts(tx, N, spent));
    BOOST_CHECK(TestTransactionMessage(tx, N) == msg); // the ordinary signatures do not move the message

    const auto verify = [&](const CMutableTransaction& t, const Bytes& factor, const AnchorIndex* idx = nullptr) {
        return VerifyMultisigFactor(reg, idx == nullptr ? anchors : *idx, CTransaction{t}, N, spent, TestTransactionMessage(t, N), SPEND_HEIGHT, factor);
    };

    // ---- Positive: signers 0 and 2.
    const Bytes good = EncodeMultisigFactor(family, {Entry(0, regs[0], pq0), Entry(2, regs[2], pq2)});
    {
        const MultisigVerdict v = verify(tx, good);
        BOOST_REQUIRE_MESSAGE(v.status == FactorStatus::PRESENT, "honest factor: step " << v.step << " " << v.reason);
        BOOST_CHECK(v.signers == (std::vector<uint8_t>{0, 2}));
        BOOST_CHECK_EQUAL(v.cost, 2 * entry.verify_cost);
        BOOST_TEST_MESSAGE("  honest 2-of-3 factor: " << good.size() << " bytes, cost charged " << v.cost);
    }
    // ---- Positive: every pair of signers.
    for (const auto& pair : std::vector<std::pair<int, int>>{{0, 1}, {1, 2}}) {
        CMutableTransaction t = make_tx(0x40);
        sign_classical(t, {pair.first, pair.second});
        const Bytes f = EncodeMultisigFactor(family, {Entry(pair.first, regs[pair.first], pair.first == 0 ? pq0 : pq1),
                                                      Entry(pair.second, regs[pair.second], pair.second == 1 ? pq1 : pq2)});
        BOOST_CHECK(verify(t, f).status == FactorStatus::PRESENT);
    }

    // ---- Under the paired carrier the message
    // binds the spend's txid. For a legacy (P2SH) multisignature input the
    // ordinary signatures are in the scriptSig, which is in the txid, so they
    // must be made BEFORE the Profile S signatures. This multisignature path is
    // not wired into validation; the stand-in below is the test
    // message with the txid added, as the consensus message adds it
    // (message.cpp; qsave_message_tests/bound_txid_scriptsig_change_invalidates).
    if (family == FAMILY_P2SH_MULTISIG) {
        const auto bound_message = [&](const CMutableTransaction& t) {
            HashWriter hw = TaggedHash("QSAVE/test/transaction-message-txid-bound");
            hw << TestTransactionMessage(t, N) << CTransaction{t}.GetHash();
            return hw.GetSHA256();
        };
        const auto verify_bound = [&](const CMutableTransaction& t, const Bytes& factor) {
            return VerifyMultisigFactor(reg, anchors, CTransaction{t}, N, spent, bound_message(t), SPEND_HEIGHT, factor);
        };
        // Right order: ordinary signatures, then Profile S over the finished spend.
        CMutableTransaction right = make_tx(0x40);
        sign_classical(right, {0, 2});
        const uint256 right_msg = bound_message(right);
        const Bytes right_factor = EncodeMultisigFactor(family, {Entry(0, regs[0], PqSign(entry, regs[0], right_msg)),
                                                                 Entry(2, regs[2], PqSign(entry, regs[2], right_msg))});
        const MultisigVerdict ok = verify_bound(right, right_factor);
        BOOST_CHECK_MESSAGE(ok.status == FactorStatus::PRESENT, "signed in the right order: step " << ok.step << " " << ok.reason);
        // Wrong order (the pool build's order): Profile S over the spend before
        // its scriptSig exists; the scriptSig then changes the txid.
        CMutableTransaction wrong = make_tx(0x40);
        const uint256 early_msg = bound_message(wrong);
        const Bytes early_factor = EncodeMultisigFactor(family, {Entry(0, regs[0], PqSign(entry, regs[0], early_msg)),
                                                                 Entry(2, regs[2], PqSign(entry, regs[2], early_msg))});
        sign_classical(wrong, {0, 2});
        BOOST_CHECK(bound_message(wrong) != early_msg);
        const MultisigVerdict bad = verify_bound(wrong, early_factor);
        BOOST_CHECK_MESSAGE(bad.status != FactorStatus::PRESENT, "a factor made before the scriptSig was accepted");
        BOOST_TEST_MESSAGE("  p2sh multisig, txid bound: right order accepted; factor made before the scriptSig refused at step " << bad.step << " (" << bad.reason << ")");
    }

    int negatives = 0;
    const auto absent = [&](const MultisigVerdict& v, int step, const char* reason, const char* what) {
        ++negatives;
        ExpectAbsent(v, step, reason, std::string{FamilyName(family)} + ": " + what);
    };

    // ---- Below the threshold: one Profile S signature for a 2-of-3 spend.
    absent(verify(tx, EncodeMultisigFactor(family, {Entry(0, regs[0], pq0)})), 2, "factor-count-below-threshold", "below threshold");
    // More than the threshold.
    absent(verify(tx, EncodeMultisigFactor(family, {Entry(0, regs[0], pq0), Entry(1, regs[1], pq1), Entry(2, regs[2], pq2)})), 2,
           "factor-count-above-threshold", "above threshold");

    // ---- The right count from the wrong keys.
    // (a) signer 1's record, key and signature offered under position 2.
    absent(verify(tx, EncodeMultisigFactor(family, {Entry(0, regs[0], pq0), Entry(2, regs[1], pq1)})), 3, "commitment-does-not-open",
           "signer 1's factor under position 2");
    // (b) two complete, valid factors of ANOTHER script (other seeds), signed over this transaction.
    {
        std::vector<Signer> others{MakeSigner(OTHER_SEED_HEX[0], family), MakeSigner(OTHER_SEED_HEX[1], family), MakeSigner(SIGNER_SEED_HEX[1], family, 9)};
        const Bytes other_policy = PolicyScript(2, {PubBytes(others[0]), PubBytes(others[1]), PubBytes(others[2])});
        Registration o0, o2;
        BOOST_REQUIRE(BuildMultisigSignerRegistration(others[0].seed, Req(family, 0), other_policy, o0));
        MultisigSignerRequest r2 = Req(family, 2);
        r2.address_index = 9;
        BOOST_REQUIRE(BuildMultisigSignerRegistration(others[2].seed, r2, other_policy, o2));
        MemoryStore st;
        AnchorIndex idx{st};
        idx.ConnectBlock(BlockWithRecords({regs[0].record, regs[1].record, regs[2].record, o0.record, o2.record}), 5, reg);
        const Bytes f = EncodeMultisigFactor(family, {Entry(0, o0, PqSign(entry, o0, msg)), Entry(2, o2, PqSign(entry, o2, msg))});
        absent(verify(tx, f, &idx), 3, "commitment-does-not-open", "two valid factors of another script");
    }

    // ---- One signer's factor counted twice.
    absent(verify(tx, EncodeMultisigFactor(family, {Entry(0, regs[0], pq0), Entry(0, regs[0], pq0)})), 2, "factor-position-order",
           "one signer's factor twice");
    absent(verify(tx, EncodeMultisigFactor(family, {Entry(2, regs[2], pq2), Entry(0, regs[0], pq0)})), 2, "factor-position-order",
           "positions out of order");
    absent(verify(tx, EncodeMultisigFactor(family, {Entry(0, regs[0], pq0), Entry(3, regs[2], pq2)})), 2, "factor-position-out-of-range",
           "a position the script does not have");

    // ---- A factor for another transaction.
    {
        CMutableTransaction other = make_tx(0x60);
        sign_classical(other, {0, 2});
        BOOST_REQUIRE(ScriptAccepts(other, N, spent));
        absent(verify(other, good), 6, "signature", "the whole factor of another transaction");
        // one output amount changed after the Profile S signatures were made
        CMutableTransaction moved = make_tx(0x40);
        moved.vout[0].nValue -= 1;
        sign_classical(moved, {0, 2});
        absent(verify(moved, good), 6, "signature", "an output changed after signing");
        // the right signatures for input 1 offered for input 0 of the same transaction
        ++negatives;
        const MultisigVerdict v0 = VerifyMultisigFactor(reg, anchors, CTransaction{tx}, 0, spent, TestTransactionMessage(tx, 0), SPEND_HEIGHT, good);
        BOOST_CHECK(v0.status == FactorStatus::ABSENT);
    }

    // ---- A factor from a signer whose ordinary signature is absent: the
    // ordinary signatures are by 0 and 2, the Profile S signatures by 0 and 1.
    absent(verify(tx, EncodeMultisigFactor(family, {Entry(0, regs[0], pq0), Entry(1, regs[1], pq1)})), 2,
           "factor-signer-not-classical-signer", "a Profile S signer with no ordinary signature");

    // ---- A record for a different policy over the same keys.
    for (uint8_t other_m : {uint8_t{1}, uint8_t{3}}) {
        const Bytes other_policy = PolicyScript(other_m, keys);
        Registration p0, p2;
        BOOST_REQUIRE(BuildMultisigSignerRegistration(signers[0].seed, Req(family, 0), other_policy, p0));
        BOOST_REQUIRE(BuildMultisigSignerRegistration(signers[2].seed, Req(family, 2), other_policy, p2));
        MemoryStore st;
        AnchorIndex idx{st};
        idx.ConnectBlock(BlockWithRecords({p0.record, p2.record}), 5, reg);
        const Bytes f = EncodeMultisigFactor(family, {Entry(0, p0, PqSign(entry, p0, msg)), Entry(2, p2, PqSign(entry, p2, msg))});
        absent(verify(tx, f, &idx), 3, "commitment-does-not-open", other_m == 1 ? "records for 1-of-3 over the same keys" : "records for 3-of-3 over the same keys");
    }
    {   // the same keys in another order: signer 0's key is at position 1
        const Bytes reordered = PolicyScript(2, {keys[1], keys[0], keys[2]});
        Registration p0, p2;
        BOOST_REQUIRE(BuildMultisigSignerRegistration(signers[0].seed, Req(family, 1), reordered, p0));
        BOOST_REQUIRE(BuildMultisigSignerRegistration(signers[2].seed, Req(family, 2), reordered, p2));
        MemoryStore st;
        AnchorIndex idx{st};
        idx.ConnectBlock(BlockWithRecords({p0.record, p2.record}), 5, reg);
        const Bytes f = EncodeMultisigFactor(family, {Entry(0, p0, PqSign(entry, p0, msg)), Entry(2, p2, PqSign(entry, p2, msg))});
        absent(verify(tx, f, &idx), 3, "commitment-does-not-open", "records for the same keys in another order");
    }
    {   // the same policy script under another script type
        const uint8_t other_family = family == FAMILY_P2WSH_MULTISIG ? FAMILY_P2SH_MULTISIG : FAMILY_P2WSH_MULTISIG;
        const Bytes f = EncodeMultisigFactor(other_family, {Entry(0, regs[0], pq0), Entry(2, regs[2], pq2)});
        ++negatives;
        const MultisigVerdict v = verify(tx, f);
        BOOST_CHECK_MESSAGE(v.status == FactorStatus::ABSENT, "factor stated under another family");
    }

    // ---- A key registered after advance registration ends.
    absent(verify(tx, good, &anchors_late), 5, "record-not-anchored", "signer 2's record mined after advance registration ends");
    {   // a spend in the record's own block
        ++negatives;
        const MultisigVerdict v = VerifyMultisigFactor(reg, anchors, CTransaction{tx}, N, spent, msg, CUTOFF, good);
        ExpectAbsent(v, 5, "anchor-not-before-spend", "spend at the record's height");
    }

    // ---- A source proof by another signer's classical key: the record opens
    // (the leaf commits to the wrong proof) and the proof does not verify.
    {
        Registration forged = regs[0];
        uint256 sighash;
        BOOST_REQUIRE(MultisigSignerProofSighash(family, spk, policy, forged.registration_message, sighash));
        Bytes sig;
        BOOST_REQUIRE(signers[1].ckey.Sign(sighash, sig, false));
        sig.push_back(0x01);
        forged.bip322_full_signature = sig;
        forged.source_control_proof_hash = MultisigSourceProofHash(sig);
        Bytes body(forged.header_core.begin(), forged.header_core.end());
        body.insert(body.end(), 4, 0);
        for (const Hash32* h : {&forged.asset_hash, &forged.authority_hash, &forged.claim_context_hash, &forged.source_control_proof_hash}) body.insert(body.end(), h->begin(), h->end());
        const Hash32 leaf_body = recon::TaggedHash("QD4/v1/leaf-body", body);
        Bytes leaf(forged.commitment_blind.begin(), forged.commitment_blind.end());
        leaf.insert(leaf.end(), leaf_body.begin(), leaf_body.end());
        forged.leaf_hash = recon::TaggedHash("QD4/v1/leaf", leaf);
        FinishRecordForRoot(signers[0].seed, forged.header_core, forged.leaf_hash, spk, forged.scan_tag, forged.checksum, forged.record);
        MemoryStore st;
        AnchorIndex idx{st};
        idx.ConnectBlock(BlockWithRecords({forged.record, regs[2].record}), 5, reg);
        const Bytes f = EncodeMultisigFactor(family, {Entry(0, forged, pq0), Entry(2, regs[2], pq2)});
        absent(verify(tx, f, &idx), 4, "source-proof", "a source proof made with another signer's key");
    }

    // ---- The cracked-key case: every ordinary signature valid, nothing else.
    {
        TestDoubleFactorCarrier carrier;
        const CTransaction ctx{tx};
        ++negatives;
        MultisigVerdict v = CheckMultisigInput(reg, anchors, carrier, ctx, N, spent, msg, SPEND_HEIGHT, ENFORCEMENT);
        ExpectAbsent(v, 0, "no-factor-carried", "ordinary signatures only");
        carrier.Set(ctx.GetHash(), N, good);
        BOOST_CHECK(CheckMultisigInput(reg, anchors, carrier, ctx, N, spent, msg, SPEND_HEIGHT, ENFORCEMENT).status == FactorStatus::PRESENT);
        BOOST_CHECK(CheckMultisigInput(reg, anchors, carrier, ctx, N, spent, msg, ENFORCEMENT - 1, ENFORCEMENT).status == FactorStatus::RULE_NOT_ACTIVE);
    }

    // ---- An ordinary signature that does not verify.
    {
        CMutableTransaction broken = make_tx(0x40);
        std::vector<Bytes> sigs{ClassicalSig(signers[0].ckey, policy, broken, N, sv), ClassicalSig(signers[1].ckey, policy, broken, 0, sv)};
        Satisfy(broken, N, family, policy, sigs); // the second signature is for another input
        BOOST_CHECK(!ScriptAccepts(broken, N, spent));
        absent(verify(broken, good), 2, "classical-signature", "an ordinary signature that does not verify");
    }
    // ---- A satisfaction of another shape.
    {
        CMutableTransaction shaped{tx};
        if (family == FAMILY_P2WSH_MULTISIG) {
            shaped.vin[N].scriptWitness.stack.insert(shaped.vin[N].scriptWitness.stack.begin() + 1, Bytes{});
        } else {
            CScript ss;
            ss << OP_0 << OP_0;
            ss.insert(ss.end(), tx.vin[N].scriptSig.begin() + 1, tx.vin[N].scriptSig.end());
            shaped.vin[N].scriptSig = ss;
        }
        absent(verify(shaped, good), 0, "satisfaction-shape", "an extra element in the satisfaction");
    }

    // ---- Framing: truncations and bit flips. Every truncation; one flipped
    // bit in every byte outside the two signatures, and in every 97th byte of
    // each signature.
    {
        int trunc = 0, trunc_absent = 0, flips = 0, flips_absent = 0;
        for (size_t len = 0; len < good.size(); len += (len < 700 ? 1 : 211)) {
            ++trunc;
            if (verify(tx, Bytes(good.begin(), good.begin() + len)).status == FactorStatus::ABSENT) ++trunc_absent;
        }
        const size_t sig_bytes = entry.signature_bytes;
        const size_t entry0_len = 5 + EncodeFactor(regs[0].record, regs[0].commitment_blind, regs[0].bip322_full_signature, regs[0].key.pk, pq0).size();
        const auto in_signature = [&](size_t i) {
            const size_t e0_end = 3 + entry0_len;
            return (i >= e0_end - sig_bytes && i < e0_end) || i >= good.size() - sig_bytes;
        };
        for (size_t i = 0; i < good.size(); ++i) {
            if (in_signature(i) && i % 97 != 0) continue;
            Bytes f = good;
            f[i] ^= 0x04;
            ++flips;
            if (verify(tx, f).status == FactorStatus::ABSENT) ++flips_absent;
        }
        BOOST_TEST_MESSAGE("  truncations tried/absent " << trunc << "/" << trunc_absent << ", bit flips tried/absent " << flips << "/" << flips_absent);
        BOOST_CHECK_EQUAL(trunc, trunc_absent);
        BOOST_CHECK_EQUAL(flips, flips_absent);
        Bytes extra = good;
        extra.push_back(0);
        absent(verify(tx, extra), 0, "factor-trailing-bytes", "one byte too many");
    }
    BOOST_TEST_MESSAGE("  " << negatives << " named negatives, all ABSENT");
}

BOOST_AUTO_TEST_CASE(bare_multisig) { RunFamily(FAMILY_BARE_MULTISIG); }
BOOST_AUTO_TEST_CASE(p2sh_multisig) { RunFamily(FAMILY_P2SH_MULTISIG); }
BOOST_AUTO_TEST_CASE(p2wsh_multisig) { RunFamily(FAMILY_P2WSH_MULTISIG); }

// A registry whose entry does not list source profile 0x02 neither indexes nor
// accepts a signer record: the factor is enabled by registry data alone.
BOOST_AUTO_TEST_CASE(source_profile_must_be_listed)
{
    const Registry with = MakeMultisigRegistry();
    const Registry without = qsave_registered_test::MakeRegistry(PS, CUTOFF);
    std::vector<Signer> signers;
    for (int i = 0; i < 3; ++i) signers.push_back(MakeSigner(SIGNER_SEED_HEX[i], FAMILY_P2WSH_MULTISIG));
    const Bytes policy = PolicyScript(2, {PubBytes(signers[0]), PubBytes(signers[1]), PubBytes(signers[2])});
    Registration r;
    BOOST_REQUIRE(BuildMultisigSignerRegistration(signers[0].seed, Req(FAMILY_P2WSH_MULTISIG, 0), policy, r));
    MemoryStore s1, s2;
    AnchorIndex a1{s1}, a2{s2};
    BOOST_CHECK_EQUAL(a1.ConnectBlock(BlockWithRecords({r.record}), 5, with), 1U);
    BOOST_CHECK_EQUAL(a2.ConnectBlock(BlockWithRecords({r.record}), 5, without), 0U);
    RecordView view;
    BOOST_CHECK(CheckRecordStructure(r.record, with, view));
    BOOST_CHECK_EQUAL(view.source_profile_id, SOURCE_PROFILE_MULTISIG_SIGNER);
    BOOST_CHECK(!CheckRecordStructure(r.record, without, view));
}

// A single-key record (source profile 0x01) is never a multisignature factor,
// and a signer record is never a single-key factor.
BOOST_AUTO_TEST_CASE(single_key_and_signer_records_do_not_cross)
{
    const Registry reg = MakeMultisigRegistry();
    const RegistryEntry& entry = reg.entries[0];
    std::vector<Signer> signers;
    for (int i = 0; i < 2; ++i) signers.push_back(MakeSigner(SIGNER_SEED_HEX[i], FAMILY_P2WSH_MULTISIG));
    const Bytes policy = PolicyScript(1, {PubBytes(signers[0]), PubBytes(signers[1])});
    const Bytes spk = MultisigScriptPubKey(FAMILY_P2WSH_MULTISIG, policy);
    Registration signer_rec, single_rec;
    BOOST_REQUIRE(BuildMultisigSignerRegistration(signers[0].seed, Req(FAMILY_P2WSH_MULTISIG, 0), policy, signer_rec));
    BOOST_REQUIRE(BuildRegistration(signers[0].seed, RegistrationRequest{PS, PROFILE_S_SUGGESTED_AUTHORITY_PROFILE, 0x41, 3, 0x02, 0, 0, 0, 0}, single_rec));
    MemoryStore st;
    AnchorIndex idx{st};
    idx.ConnectBlock(BlockWithRecords({signer_rec.record, single_rec.record}), 5, reg);

    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{0x33}), 0});
    tx.vout.emplace_back(SPENT_AMOUNT - 500, CScript() << OP_0 << Bytes(20, 0x22));
    const std::vector<CTxOut> spent{CTxOut{SPENT_AMOUNT, CScript(spk.begin(), spk.end())}};
    const uint256 msg = TestTransactionMessage(tx, 0);
    Satisfy(tx, 0, FAMILY_P2WSH_MULTISIG, policy, {ClassicalSig(signers[0].ckey, policy, tx, 0, SigVersion::WITNESS_V0)});
    BOOST_REQUIRE(ScriptAccepts(tx, 0, spent));

    // the signer record works for the 1-of-2
    const Bytes good = EncodeMultisigFactor(FAMILY_P2WSH_MULTISIG, {Entry(0, signer_rec, PqSign(entry, signer_rec, msg))});
    BOOST_CHECK(VerifyMultisigFactor(reg, idx, CTransaction{tx}, 0, spent, msg, SPEND_HEIGHT, good).status == FactorStatus::PRESENT);
    // a single-key record in its place
    const Bytes cross = EncodeMultisigFactor(FAMILY_P2WSH_MULTISIG, {Entry(0, single_rec, PqSign(entry, single_rec, msg))});
    ExpectAbsent(VerifyMultisigFactor(reg, idx, CTransaction{tx}, 0, spent, msg, SPEND_HEIGHT, cross), 0, "record-source-profile", "a single-key record as a signer factor");
    // the signer record offered to the single-key verifier, against the multisignature script
    const Bytes as_single = EncodeFactor(signer_rec.record, signer_rec.commitment_blind, signer_rec.bip322_full_signature, signer_rec.key.pk, PqSign(entry, signer_rec, msg));
    const FactorVerdict v = VerifyRegisteredFactor(reg, idx, spk, msg, SPEND_HEIGHT, as_single);
    BOOST_CHECK(v.status == FactorStatus::ABSENT);
    BOOST_TEST_MESSAGE("signer record offered to the single-key verifier: step " << v.step << " reason " << v.reason);
}

// A script that names one key twice: each position needs its own record.
BOOST_AUTO_TEST_CASE(repeated_key_positions_are_separate)
{
    const Registry reg = MakeMultisigRegistry();
    const RegistryEntry& entry = reg.entries[0];
    const Signer s = MakeSigner(SIGNER_SEED_HEX[0], FAMILY_P2WSH_MULTISIG);
    const Bytes policy = PolicyScript(2, {PubBytes(s), PubBytes(s)});
    const Bytes spk = MultisigScriptPubKey(FAMILY_P2WSH_MULTISIG, policy);
    Registration r0, r1;
    BOOST_REQUIRE(BuildMultisigSignerRegistration(s.seed, Req(FAMILY_P2WSH_MULTISIG, 0), policy, r0));
    BOOST_REQUIRE(BuildMultisigSignerRegistration(s.seed, Req(FAMILY_P2WSH_MULTISIG, 1), policy, r1));
    BOOST_CHECK(r0.key.pk != r1.key.pk); // the position is in the leaf context, so the keys differ
    MemoryStore st;
    AnchorIndex idx{st};
    idx.ConnectBlock(BlockWithRecords({r0.record, r1.record}), 5, reg);
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{0x35}), 0});
    tx.vout.emplace_back(SPENT_AMOUNT - 500, CScript() << OP_0 << Bytes(20, 0x22));
    const std::vector<CTxOut> spent{CTxOut{SPENT_AMOUNT, CScript(spk.begin(), spk.end())}};
    const uint256 msg = TestTransactionMessage(tx, 0);
    const Bytes sig = ClassicalSig(s.ckey, policy, tx, 0, SigVersion::WITNESS_V0);
    Satisfy(tx, 0, FAMILY_P2WSH_MULTISIG, policy, {sig, sig});
    BOOST_REQUIRE(ScriptAccepts(tx, 0, spent));
    const Bytes pq0 = PqSign(entry, r0, msg), pq1 = PqSign(entry, r1, msg);
    BOOST_CHECK(VerifyMultisigFactor(reg, idx, CTransaction{tx}, 0, spent, msg, SPEND_HEIGHT,
                                     EncodeMultisigFactor(FAMILY_P2WSH_MULTISIG, {Entry(0, r0, pq0), Entry(1, r1, pq1)})).status == FactorStatus::PRESENT);
    // position 0's record offered for both positions
    ExpectAbsent(VerifyMultisigFactor(reg, idx, CTransaction{tx}, 0, spent, msg, SPEND_HEIGHT,
                                      EncodeMultisigFactor(FAMILY_P2WSH_MULTISIG, {Entry(0, r0, pq0), Entry(1, r0, pq0)})),
                 3, "commitment-does-not-open", "one record for two positions of a repeated key");
}

BOOST_AUTO_TEST_SUITE_END()
