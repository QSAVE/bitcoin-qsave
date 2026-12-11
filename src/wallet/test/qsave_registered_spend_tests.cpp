// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the consensus verifier for a registered spend (QD5 section 5.5),
// driven end to end by the wallet-side code: a registration built from a seed,
// its record put in the anchor index, a factor signed over a transaction
// message, and the six steps checked. One or more negatives per step.
//
// The transaction message used here is a TEST STAND-IN (a hash of the
// transaction without witness and the input index). The exact-transaction
// digest is not part of this code; the verifier takes it as an input.

#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/bip322.h>
#include <consensus/qsave/registered/factor_carrier.h>
#include <test/util/qsave_factor_carrier_double.h>
#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/registered/spend_verifier.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/statement.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace QSAVE::registered;
using namespace wallet::qsave::qd5;
namespace recon = QSAVE::seedproof::qd4recon;

namespace {
using Bytes = std::vector<unsigned char>;

// BIP39 test vector: 24 words "abandon" x23 + "art", passphrase "TREZOR". Published; not a real wallet.
const char* const TEST_WALLET_SEED_HEX =
    "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971"
    "70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8";

constexpr int CUTOFF = 10;
constexpr int ENFORCEMENT = 16;
constexpr int SPEND_HEIGHT = 20;

struct MemoryStore final : AnchorStore {
    std::optional<Anchor> ReadAnchor(const uint256&) const override { return std::nullopt; }
};

//! TEST STAND-IN for the exact-transaction digest.
uint256 TestTransactionMessage(const CTransaction& tx, unsigned int input_index)
{
    HashWriter hw = TaggedHash("QSAVE/test/transaction-message");
    hw << TX_NO_WITNESS(tx) << input_index;
    return hw.GetSHA256();
}

CTransaction SpendTx(uint8_t prevout_salt, uint32_t n_inputs = 1)
{
    CMutableTransaction m;
    m.version = 2;
    for (uint32_t i = 0; i < n_inputs; ++i) m.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{prevout_salt}), i});
    m.vout.emplace_back(1000, CScript() << OP_TRUE);
    return CTransaction{m};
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

RegistrationRequest Req(slhdsa::ParamSet ps, uint8_t format_id = 0x41, uint32_t index = 0, uint8_t source_family = 0x02)
{
    return RegistrationRequest{ps, PROFILE_S_SUGGESTED_AUTHORITY_PROFILE, format_id, /*network=*/3, source_family,
                               /*account=*/0, /*change=*/0, index, /*revision=*/0};
}

const char* FamilyName(uint8_t f)
{
    static const char* const names[] = {"P2PKH", "P2SH-P2WPKH", "P2WPKH", "P2TR"};
    return f < 4 ? names[f] : "?";
}

Bytes SignFor(const RegistryEntry& e, const Registration& r, const uint256& txmsg)
{
    // The wallet's own construction of the message, not the registry's.
    const Hash32 am = AuthorizationMessage(e.factor_id, e.factor_version, std::span<const unsigned char>{txmsg.begin(), 32});
    uint256 from_registry;
    BOOST_REQUIRE(QSAVE::registered::AuthorizationMessage(e, txmsg, from_registry));
    BOOST_REQUIRE(std::equal(am.begin(), am.end(), from_registry.begin())); // wallet and node agree on the message
    Bytes sig;
    BOOST_REQUIRE(SignAuthorization(static_cast<slhdsa::ParamSet>(e.parameter_set), r.key.sk, am, {}, sig));
    return sig;
}

Bytes Factor(const Registration& r, const Bytes& sig)
{
    return EncodeFactor(r.record, r.commitment_blind, r.bip322_full_signature, r.key.pk, sig);
}

//! A registration re-committed around a different source proof: the leaf, the
//! commitment root and the checksum are recomputed so that the record is
//! structurally valid and OPENS (step 3 passes) while the proof itself is not a
//! valid BIP322 proof of the registration message (step 4 must fail).
Registration WithCommittedProof(Registration r, const Bytes& proof)
{
    r.bip322_full_signature = proof;
    recon::CborMap m;
    m.AddUintKeyUint(0, 1);
    m.AddUintKeyBytes(1, proof);
    r.source_control_proof_cbor = m.Finalize();
    r.source_control_proof_hash = recon::TaggedHash("QD4/v1/source-control-proof", r.source_control_proof_cbor);
    Bytes body(r.header_core.begin(), r.header_core.end());
    body.insert(body.end(), 4, 0);
    for (const Hash32* h : {&r.asset_hash, &r.authority_hash, &r.claim_context_hash, &r.source_control_proof_hash}) body.insert(body.end(), h->begin(), h->end());
    r.leaf_body_hash = recon::TaggedHash("QD4/v1/leaf-body", body);
    Bytes leaf(r.commitment_blind.begin(), r.commitment_blind.end());
    leaf.insert(leaf.end(), r.leaf_body_hash.begin(), r.leaf_body_hash.end());
    r.leaf_hash = recon::TaggedHash("QD4/v1/leaf", leaf);
    std::copy(r.leaf_hash.begin(), r.leaf_hash.end(), r.record.begin() + 16);
    const Hash32 c = recon::TaggedHash("QD4/v1/checksum", std::span<const unsigned char>{r.record}.first(64));
    std::copy(c.begin(), c.begin() + 4, r.record.begin() + 64);
    return r;
}

//! The Bitcoin private key a registration's locator names (test only).
Bytes PrivateKeyOf(const Bytes& seed, const Registration& r)
{
    std::vector<uint32_t> raw;
    BOOST_REQUIRE(recon::HeaderCoreToBip32Path(r.header_core, raw));
    std::vector<QSAVE::seedproof::PathElement> path;
    for (uint32_t e : raw) path.push_back(QSAVE::seedproof::PathElement{e & 0x7fffffffU, (e & 0x80000000U) != 0});
    QSAVE::seedproof::Bip32Node node;
    BOOST_REQUIRE(QSAVE::seedproof::DeriveBip32Path(seed, path, node));
    return Bytes(node.private_key, node.private_key + 32);
}

struct Expect {
    int tried{0}, as_expected{0};
    std::map<int, int> by_step;
    void Absent(const FactorVerdict& v, int step, const std::string& reason, const std::string& what)
    {
        ++tried;
        const bool ok = v.status == FactorStatus::ABSENT && v.step == step && reason == v.reason;
        BOOST_CHECK_MESSAGE(ok, what + ": status " + std::to_string(static_cast<int>(v.status)) + " step " + std::to_string(v.step) + " reason " + v.reason +
                                    "; wanted ABSENT step " + std::to_string(step) + " " + reason);
        if (ok) {
            ++as_expected;
            ++by_step[step];
        }
    }
};
} // namespace

//! The honest spend and one or more negatives for each of the six steps, for
//! one parameter set and one source family.
static void RunSixSteps(const int b, const uint8_t family)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    {
        const auto ps = static_cast<slhdsa::ParamSet>(b);
        const Registry reg = qsave_registered_test::MakeRegistry(ps, CUTOFF);
        const RegistryEntry& entry = reg.entries[0];
        std::string err;
        BOOST_REQUIRE(ValidateForChain(reg, 3, ENFORCEMENT, err));

        Registration r0, r1;
        BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, 0, family), r0));
        BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, 1, family), r1));
        BOOST_REQUIRE(ScriptMatchesFamily(family, r0.script_pub_key));
        const std::span<const unsigned char> script0{r0.script_pub_key}, script1{r1.script_pub_key};

        MemoryStore store;
        AnchorIndex anchors{store};
        BOOST_REQUIRE_EQUAL(anchors.ConnectBlock(BlockWithRecords({r0.record}), 5, reg), 1U);

        const CTransaction tx_a = SpendTx(0xa1), tx_b = SpendTx(0xb2);
        const uint256 msg_a = TestTransactionMessage(tx_a, 0), msg_b = TestTransactionMessage(tx_b, 0);
        const Bytes sig_a = SignFor(entry, r0, msg_a);
        const Bytes factor_a = Factor(r0, sig_a);
        const auto verify = [&](const Bytes& factor, std::span<const unsigned char> script, const uint256& msg, int height = SPEND_HEIGHT) {
            return VerifyRegisteredFactor(reg, anchors, script, msg, height, factor);
        };

        // The honest spend.
        const FactorVerdict good = verify(factor_a, script0, msg_a);
        BOOST_REQUIRE_MESSAGE(good.status == FactorStatus::PRESENT, std::string("honest spend: step ") + std::to_string(good.step) + " " + good.reason);
        BOOST_CHECK_EQUAL(good.cost, entry.verify_cost);

        Expect x;
        // Step 1: a wrong-length key or signature.
        x.Absent(verify(EncodeFactor(r0.record, r0.commitment_blind, r0.bip322_full_signature, Bytes(r0.key.pk.begin(), r0.key.pk.end() - 1), sig_a), script0, msg_a),
                 1, "public-key-length", "key one byte short");
        {
            Bytes pk = r0.key.pk;
            pk.push_back(0);
            x.Absent(verify(EncodeFactor(r0.record, r0.commitment_blind, r0.bip322_full_signature, pk, sig_a), script0, msg_a), 1, "public-key-length", "key one byte long");
            Bytes sig = sig_a;
            sig.push_back(0);
            x.Absent(verify(Factor(r0, sig), script0, msg_a), 1, "signature-length", "signature one byte long");
            sig.resize(sig_a.size() - 1);
            x.Absent(verify(Factor(r0, sig), script0, msg_a), 1, "signature-length", "signature one byte short");
            x.Absent(verify(Factor(r0, {}), script0, msg_a), 1, "signature-length", "empty signature");
        }
        // Steps 2 and 3: a key that does not open the record (another address's key, with its own valid signature).
        {
            const Hash32 am = AuthorizationMessage(entry.factor_id, entry.factor_version, std::span<const unsigned char>{msg_a.begin(), 32});
            Bytes sig1;
            BOOST_REQUIRE(SignAuthorization(ps, r1.key.sk, am, {}, sig1));
            x.Absent(verify(EncodeFactor(r0.record, r0.commitment_blind, r0.bip322_full_signature, r1.key.pk, sig1), script0, msg_a), 3,
                     "commitment-does-not-open", "a key that does not open the record");
        }
        // Step 3: a record for another script; a wrong blind.
        x.Absent(verify(factor_a, script1, msg_a), 3, "commitment-does-not-open", "a record for another script");
        {
            Bytes blind(r0.commitment_blind.begin(), r0.commitment_blind.end());
            blind[31] ^= 1;
            x.Absent(verify(EncodeFactor(r0.record, blind, r0.bip322_full_signature, r0.key.pk, sig_a), script0, msg_a), 3, "commitment-does-not-open", "wrong blind");
            // A script of another family's shape, for each of the other three shapes.
            const Bytes shapes[4] = {ParseHex("76a914000000000000000000000000000000000000000088ac"), ParseHex("a914000000000000000000000000000000000000000087"),
                                     ParseHex("00140000000000000000000000000000000000000000"),
                                     ParseHex("51200000000000000000000000000000000000000000000000000000000000000001")};
            for (uint8_t f = 0; f < 4; ++f) {
                if (f == family) continue;
                x.Absent(verify(factor_a, shapes[f], msg_a), 3, "source-family-script-mismatch", "a script of another family's shape");
            }
            // The same key's script under another family (for example the P2WPKH script of a P2PKH registration).
            for (uint8_t f = 0; f < 4; ++f) {
                if (f == family) continue;
                Registration other_family;
                BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, 0, f), other_family));
                x.Absent(verify(factor_a, other_family.script_pub_key, msg_a), 3, "source-family-script-mismatch", "this wallet's script of another family");
                // And the record of the other family, with this family's script: the locator's family rules.
                x.Absent(verify(Factor(other_family, SignFor(entry, other_family, msg_a)), script0, msg_a), 3, "source-family-script-mismatch",
                         "a record whose locator names another family");
            }
            // A locator with a family value outside the four.
            {
                Registration unknown = r0;
                unknown.header_core[8] = 0x04;
                std::copy(unknown.header_core.begin(), unknown.header_core.end(), unknown.record.begin());
                const Hash32 c = recon::TaggedHash("QD4/v1/checksum", std::span<const unsigned char>{unknown.record}.first(64));
                std::copy(c.begin(), c.begin() + 4, unknown.record.begin() + 64);
                x.Absent(verify(Factor(unknown, sig_a), script0, msg_a), 3, "source-family-not-supported", "family 0x04");
                unknown.header_core[8] = 0xff;
                std::copy(unknown.header_core.begin(), unknown.header_core.end(), unknown.record.begin());
                const Hash32 c2 = recon::TaggedHash("QD4/v1/checksum", std::span<const unsigned char>{unknown.record}.first(64));
                std::copy(c2.begin(), c2.begin() + 4, unknown.record.begin() + 64);
                x.Absent(verify(Factor(unknown, sig_a), script0, msg_a), 3, "source-family-not-supported", "family 0xff");
            }
        }
        // Step 4: a failed source proof. The record commits to, and opens with, a BIP322 proof
        // made by the right key over the WRONG message; and one that is not a transaction at all.
        {
            Hash32 other_message = r0.registration_message;
            other_message[0] ^= 1;
            Bytes bad_proof;
            const Bytes key = PrivateKeyOf(seed, r0);
            BOOST_REQUIRE(SignBip322Full(family, key.data(), r0.script_pub_key, other_message, Bytes(32, 0x11), bad_proof));
            for (const Bytes& proof : {bad_proof, Bytes(100, 0x55)}) {
                const Registration bad = WithCommittedProof(r0, proof);
                MemoryStore s2;
                AnchorIndex a2{s2};
                BOOST_REQUIRE_EQUAL(a2.ConnectBlock(BlockWithRecords({bad.record}), 5, reg), 1U);
                x.Absent(VerifyRegisteredFactor(reg, a2, script0, msg_a, SPEND_HEIGHT, Factor(bad, sig_a)), 4, "source-proof", "a failed source proof");
            }
        }
        // Step 5: a record anchored after advance registration ends; never mined; mined at the spend height;
        // at the height at which advance registration ends, under the exclusive rule.
        {
            MemoryStore s2;
            AnchorIndex late{s2}, never{s2}, same{s2}, excl{s2};
            BOOST_CHECK_EQUAL(late.ConnectBlock(BlockWithRecords({r0.record}), CUTOFF + 1, reg), 0U);
            x.Absent(VerifyRegisteredFactor(reg, late, script0, msg_a, SPEND_HEIGHT, factor_a), 5, "record-not-anchored", "a record anchored after advance registration ends");
            x.Absent(VerifyRegisteredFactor(reg, never, script0, msg_a, SPEND_HEIGHT, factor_a), 5, "record-not-anchored", "a record never mined");
            BOOST_CHECK_EQUAL(same.ConnectBlock(BlockWithRecords({r0.record}), CUTOFF, reg), 1U);
            BOOST_CHECK(VerifyRegisteredFactor(reg, same, script0, msg_a, CUTOFF + 1, factor_a).status == FactorStatus::PRESENT);
            x.Absent(VerifyRegisteredFactor(reg, same, script0, msg_a, CUTOFF, factor_a), 5, "anchor-not-before-spend", "a spend in the record's own block");
            Registry reg_excl = reg;
            reg_excl.cutoff_rule = CutoffRule::EXCLUSIVE;
            BOOST_CHECK_EQUAL(excl.ConnectBlock(BlockWithRecords({r0.record}), CUTOFF, reg_excl), 0U);
            x.Absent(VerifyRegisteredFactor(reg_excl, excl, script0, msg_a, SPEND_HEIGHT, factor_a), 5, "record-not-anchored", "at the height at which advance registration ends, under the exclusive rule");
            // An index entry that should not exist (written under the inclusive rule) is still refused under the exclusive one.
            x.Absent(VerifyRegisteredFactor(reg_excl, same, script0, msg_a, SPEND_HEIGHT, factor_a), 5, "anchor-after-cutoff", "an anchor after the registry's advance registration ends");
        }
        // Step 6: a signature over another transaction; a replayed signature.
        x.Absent(verify(Factor(r0, SignFor(entry, r0, msg_b)), script0, msg_a), 6, "signature", "a signature over another transaction");
        x.Absent(verify(factor_a, script0, msg_b), 6, "signature", "a replayed factor: valid for transaction A, offered for transaction B");
        {
            const CTransaction tx_two = SpendTx(0xa1, 2); // the same first outpoint and a second input
            x.Absent(verify(factor_a, script0, TestTransactionMessage(tx_two, 0)), 6, "signature", "replayed into a transaction with one more input");
            x.Absent(verify(Factor(r0, SignFor(entry, r0, TestTransactionMessage(tx_two, 0))), script0, TestTransactionMessage(tx_two, 1)), 6, "signature",
                     "a signature for input 0 offered for input 1");
            // A registry that pins another factor version, or another factor id: the message differs.
            Registry reg2 = reg;
            reg2.entries[0].factor_version = 2;
            x.Absent(VerifyRegisteredFactor(reg2, anchors, script0, msg_a, SPEND_HEIGHT, factor_a), 6, "signature", "another factor version");
            reg2 = reg;
            reg2.entries[0].factor_id.back() ^= 1;
            x.Absent(VerifyRegisteredFactor(reg2, anchors, script0, msg_a, SPEND_HEIGHT, factor_a), 6, "signature", "another factor id");
        }
        // Before the steps: framing.
        {
            Bytes f = factor_a;
            f.push_back(0);
            x.Absent(verify(f, script0, msg_a), 0, "factor-trailing-bytes", "one byte too many");
            x.Absent(verify({}, script0, msg_a), 0, "factor-truncated", "empty factor");
            f = factor_a;
            f[0] = 69;
            x.Absent(verify(f, script0, msg_a), 0, "factor-bad-record-length", "record length 69");
            f = factor_a;
            f[1 + 6] = 0x09; // the record's authority profile byte: no registry entry
            x.Absent(verify(f, script0, msg_a), 0, "record-structure", "a profile byte with no registry entry");
        }
        // Another parameter set's registry: the same factor is absent (step 1, unless the lengths happen to be equal).
        {
            const auto other_ps = static_cast<slhdsa::ParamSet>(b == 25 ? 20 : b + 1);
            const Registry other = qsave_registered_test::MakeRegistry(other_ps, CUTOFF);
            const FactorVerdict v = VerifyRegisteredFactor(other, anchors, script0, msg_a, SPEND_HEIGHT, factor_a);
            ++x.tried;
            BOOST_CHECK(v.status == FactorStatus::ABSENT && v.step == 1);
            if (v.status == FactorStatus::ABSENT && v.step == 1) {
                ++x.as_expected;
                ++x.by_step[1];
            }
        }
        BOOST_CHECK_EQUAL(x.tried, x.as_expected);
        BOOST_TEST_MESSAGE(slhdsa::GetParams(ps)->name << " " << FamilyName(family) << " STEP NEGATIVES tried=" << x.tried << " as-expected=" << x.as_expected << " by step: 0=" << x.by_step[0]
                                                        << " 1=" << x.by_step[1] << " 3=" << x.by_step[3] << " 4=" << x.by_step[4] << " 5=" << x.by_step[5]
                                                        << " 6=" << x.by_step[6]);

        // Through the carrier interface, and the enforcement height.
        TestDoubleFactorCarrier carrier;
        const CTxOut spent{5000, CScript(r0.script_pub_key.begin(), r0.script_pub_key.end())};
        FactorVerdict v = CheckRegisteredInput(reg, anchors, carrier, tx_a, 0, spent, msg_a, SPEND_HEIGHT, ENFORCEMENT);
        BOOST_CHECK(v.status == FactorStatus::ABSENT && v.step == 0 && std::string(v.reason) == "no-factor-carried");
        carrier.Set(tx_a.GetHash(), 0, factor_a);
        BOOST_CHECK(CheckRegisteredInput(reg, anchors, carrier, tx_a, 0, spent, msg_a, SPEND_HEIGHT, ENFORCEMENT).status == FactorStatus::PRESENT);
        BOOST_CHECK(CheckRegisteredInput(reg, anchors, carrier, tx_a, 0, spent, msg_a, ENFORCEMENT, ENFORCEMENT).status == FactorStatus::PRESENT);
        v = CheckRegisteredInput(reg, anchors, carrier, tx_a, 0, spent, msg_a, ENFORCEMENT - 1, ENFORCEMENT);
        BOOST_CHECK(v.status == FactorStatus::RULE_NOT_ACTIVE && v.cost == 0);
        v = CheckRegisteredInput(reg, anchors, carrier, tx_a, 1, spent, msg_a, SPEND_HEIGHT, ENFORCEMENT);
        BOOST_CHECK(v.status == FactorStatus::ABSENT && std::string(v.reason) == "no-such-input");
        v = CheckRegisteredInput(reg, anchors, carrier, tx_b, 0, spent, msg_b, SPEND_HEIGHT, ENFORCEMENT);
        BOOST_CHECK(v.status == FactorStatus::ABSENT && std::string(v.reason) == "no-factor-carried");
        carrier.Set(tx_b.GetHash(), 0, factor_a); // the factor of A carried by B
        v = CheckRegisteredInput(reg, anchors, carrier, tx_b, 0, spent, msg_b, SPEND_HEIGHT, ENFORCEMENT);
        BOOST_CHECK(v.status == FactorStatus::ABSENT && v.step == 6);
    }
}

BOOST_FIXTURE_TEST_SUITE(qsave_registered_spend_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(six_steps_every_parameter_set)
{
    for (int b = 20; b <= 25; ++b) RunSixSteps(b, 0x02);
}

// The same honest spend and the same negatives for P2PKH, P2SH-P2WPKH and P2TR.
BOOST_AUTO_TEST_CASE(six_steps_every_source_family)
{
    for (const uint8_t family : {uint8_t{0x00}, uint8_t{0x01}, uint8_t{0x03}}) {
        RunSixSteps(20, family); // SLH-DSA-SHA2-128s
        RunSixSteps(21, family); // SLH-DSA-SHA2-128f
    }
}

// Every truncation and one flipped bit in every byte of an honest factor: all
// absent. For the three parameter sets named for measurement.
BOOST_AUTO_TEST_CASE(truncations_and_bit_flips)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    using Case = std::pair<slhdsa::ParamSet, uint8_t>;
    for (const auto& [ps, family] : {Case{slhdsa::ParamSet::SHA2_128S, 0x02}, Case{slhdsa::ParamSet::SHA2_128F, 0x02}, Case{slhdsa::ParamSet::SHA2_192S, 0x02},
                                     Case{slhdsa::ParamSet::SHA2_128S, 0x00}, Case{slhdsa::ParamSet::SHA2_128S, 0x01}, Case{slhdsa::ParamSet::SHA2_128S, 0x03}}) {
        const Registry reg = qsave_registered_test::MakeRegistry(ps, CUTOFF);
        Registration r;
        BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x43, 2, family), r));
        MemoryStore store;
        AnchorIndex anchors{store};
        BOOST_REQUIRE_EQUAL(anchors.ConnectBlock(BlockWithRecords({r.record}), 5, reg), 1U);
        const uint256 msg = TestTransactionMessage(SpendTx(0x77), 0);
        const Bytes factor = Factor(r, SignFor(reg.entries[0], r, msg));
        BOOST_REQUIRE(VerifyRegisteredFactor(reg, anchors, r.script_pub_key, msg, SPEND_HEIGHT, factor).status == FactorStatus::PRESENT);

        size_t trunc_tried = 0, trunc_absent = 0, flip_tried = 0, flip_absent = 0;
        std::map<int, size_t> flip_by_step;
        for (size_t n = 0; n < factor.size(); ++n) {
            ++trunc_tried;
            if (VerifyRegisteredFactor(reg, anchors, r.script_pub_key, msg, SPEND_HEIGHT, std::span<const unsigned char>{factor}.first(n)).status == FactorStatus::ABSENT) ++trunc_absent;
        }
        Bytes f = factor;
        for (size_t i = 0; i < f.size(); ++i) {
            f[i] ^= static_cast<unsigned char>(1u << (i % 8));
            const FactorVerdict v = VerifyRegisteredFactor(reg, anchors, r.script_pub_key, msg, SPEND_HEIGHT, f);
            ++flip_tried;
            if (v.status == FactorStatus::ABSENT) {
                ++flip_absent;
                ++flip_by_step[v.step];
            } else {
                BOOST_ERROR("accepted with a flipped bit in byte " + std::to_string(i));
            }
            f[i] = factor[i];
        }
        BOOST_CHECK_EQUAL(trunc_tried, trunc_absent);
        BOOST_CHECK_EQUAL(flip_tried, flip_absent);
        BOOST_TEST_MESSAGE(slhdsa::GetParams(ps)->name << " " << FamilyName(family) << " factor bytes=" << factor.size() << " source proof bytes=" << r.bip322_full_signature.size() << " TRUNCATIONS tried=" << trunc_tried << " absent=" << trunc_absent
                                                        << " BIT FLIPS tried=" << flip_tried << " absent=" << flip_absent << " by step: 0=" << flip_by_step[0]
                                                        << " 1=" << flip_by_step[1] << " 3=" << flip_by_step[3] << " 4=" << flip_by_step[4] << " 5="
                                                        << flip_by_step[5] << " 6=" << flip_by_step[6]);
    }
}

// Two valid records for one script (the default built to: each is accepted).
// The same address registered under format 0x41 and under format 0x43 gives
// two different records, each with its own key.
BOOST_AUTO_TEST_CASE(two_records_for_one_script_each_accepted)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    const slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128F;
    const Registry reg = qsave_registered_test::MakeRegistry(ps, CUTOFF);
    BOOST_CHECK(reg.duplicate_rule == DuplicateRule::EACH_ACCEPTED);
    Registration ra, rb;
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, 3), ra));
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x43, 3), rb));
    BOOST_REQUIRE(ra.script_pub_key == rb.script_pub_key);
    BOOST_REQUIRE(ra.record != rb.record);
    BOOST_REQUIRE(ra.key.pk != rb.key.pk);
    MemoryStore store;
    AnchorIndex anchors{store};
    BOOST_REQUIRE_EQUAL(anchors.ConnectBlock(BlockWithRecords({ra.record}), 4, reg), 1U);
    BOOST_REQUIRE_EQUAL(anchors.ConnectBlock(BlockWithRecords({rb.record}), 7, reg), 1U);
    const uint256 msg = TestTransactionMessage(SpendTx(0x31), 0);
    const Bytes fa = Factor(ra, SignFor(reg.entries[0], ra, msg)), fb = Factor(rb, SignFor(reg.entries[0], rb, msg));
    BOOST_CHECK(VerifyRegisteredFactor(reg, anchors, ra.script_pub_key, msg, SPEND_HEIGHT, fa).status == FactorStatus::PRESENT);
    BOOST_CHECK(VerifyRegisteredFactor(reg, anchors, ra.script_pub_key, msg, SPEND_HEIGHT, fb).status == FactorStatus::PRESENT);
    // The later record alone, or the earlier alone, also stands.
    MemoryStore s2;
    AnchorIndex only_b{s2};
    BOOST_REQUIRE_EQUAL(only_b.ConnectBlock(BlockWithRecords({rb.record}), 7, reg), 1U);
    BOOST_CHECK(VerifyRegisteredFactor(reg, only_b, ra.script_pub_key, msg, SPEND_HEIGHT, fb).status == FactorStatus::PRESENT);
    BOOST_CHECK(VerifyRegisteredFactor(reg, only_b, ra.script_pub_key, msg, SPEND_HEIGHT, fa).status == FactorStatus::ABSENT);
    // Mixing the two (the key and signature of one with the record of the other) is absent.
    BOOST_CHECK(VerifyRegisteredFactor(reg, anchors, ra.script_pub_key, msg, SPEND_HEIGHT,
                                       EncodeFactor(ra.record, ra.commitment_blind, ra.bip322_full_signature, rb.key.pk, SignFor(reg.entries[0], rb, msg)))
                    .status == FactorStatus::ABSENT);
}

// The address tag of a checkable record is recomputed from the network and
// the spent script (QD4 section 16 step 5). The tag is outside the checksum
// and outside the leaf, so without this check a record with any twelve bytes
// there, once anchored, would open and verify like the honest one.
BOOST_AUTO_TEST_CASE(checkable_record_tag_is_recomputed)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    const slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128F;
    const Registry reg = qsave_registered_test::MakeRegistry(ps, CUTOFF);
    Registration r, other;
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x43, 3), r));
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x43, 4), other));
    BOOST_REQUIRE_EQUAL(r.record.size(), 80U);
    BOOST_REQUIRE(r.script_pub_key != other.script_pub_key);
    // The tag in an honest record is the tag of its script.
    const AddressTag tag = ComputeAddressTag(3, r.script_pub_key), other_tag = ComputeAddressTag(3, other.script_pub_key);
    BOOST_CHECK(std::equal(tag.begin(), tag.end(), r.record.begin() + 68));
    BOOST_CHECK(tag != other_tag);

    // The same record with the tag of another address, and with one tag bit changed.
    Bytes with_other_tag = r.record, with_flipped_bit = r.record;
    std::copy(other_tag.begin(), other_tag.end(), with_other_tag.begin() + 68);
    with_flipped_bit[79] ^= 0x01;
    MemoryStore store;
    AnchorIndex anchors{store};
    BOOST_REQUIRE_EQUAL(anchors.ConnectBlock(BlockWithRecords({r.record, with_other_tag, with_flipped_bit}), 5, reg), 3U);

    const uint256 msg = TestTransactionMessage(SpendTx(0x52), 0);
    const Bytes sig = SignFor(reg.entries[0], r, msg);
    // Control: the honest record.
    BOOST_CHECK(VerifyRegisteredFactor(reg, anchors, r.script_pub_key, msg, SPEND_HEIGHT, Factor(r, sig)).status == FactorStatus::PRESENT);
    for (const Bytes& altered : {with_other_tag, with_flipped_bit}) {
        const Bytes factor = EncodeFactor(altered, r.commitment_blind, r.bip322_full_signature, r.key.pk, sig);
        const FactorVerdict v = VerifyRegisteredFactor(reg, anchors, r.script_pub_key, msg, SPEND_HEIGHT, factor);
        BOOST_CHECK(v.status == FactorStatus::ABSENT);
        BOOST_CHECK_EQUAL(v.step, 3);
        BOOST_CHECK_EQUAL(std::string{v.reason}, "address-tag-mismatch");
        // Nor does the altered record serve the address whose tag it carries.
        BOOST_CHECK(VerifyRegisteredFactor(reg, anchors, other.script_pub_key, msg, SPEND_HEIGHT, factor).status == FactorStatus::ABSENT);
    }
}

// The single-key verifier implements one source
// profile, 0x01 (QD4-BIP322-FULL-v1). A record under another source profile is
// refused there even when the registry admits the value (0x02 is the
// multisignature signer's, which has its own verifier) and the record is
// anchored and in every other respect opens and verifies: the header, the
// registration message, the BIP322 proof, the leaf, the root and the checksum
// are all made again around source profile 0x02.
BOOST_AUTO_TEST_CASE(single_key_factor_takes_source_profile_01_only)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    const slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128F;
    Registry reg = qsave_registered_test::MakeRegistry(ps, CUTOFF);
    reg.entries[0].source_profiles = {0x01, 0x02};
    reg.hash = RegistryHash(EncodeRegistry(reg));
    std::string err;
    BOOST_REQUIRE_MESSAGE(ValidateForChain(reg, 3, ENFORCEMENT, err), err);
    const RegistryEntry& entry = reg.entries[0];

    Registration r01;
    BOOST_REQUIRE(BuildRegistration(seed, Req(ps), r01));
    BOOST_REQUIRE_EQUAL(r01.header_core[7], 0x01);
    Registration r02 = r01;
    r02.header_core[7] = 0x02;
    std::copy(r02.header_core.begin(), r02.header_core.end(), r02.record.begin());
    r02.registration_message = recon::ComputeRegistrationMessage(r02.header_core, 0, r02.asset_hash, r02.authority_hash, r02.claim_context_hash);
    BOOST_REQUIRE(r02.registration_message != r01.registration_message);
    {
        const Bytes key = PrivateKeyOf(seed, r01);
        Bytes proof;
        BOOST_REQUIRE(SignBip322Full(/*source_family=*/0x02, key.data(), r02.script_pub_key, r02.registration_message, Bytes(32, 0x11), proof));
        r02 = WithCommittedProof(r02, proof);
    }
    RecordView view;
    BOOST_REQUIRE(CheckRecordStructure(r02.record, reg, view)); // the registry admits 0x02
    BOOST_CHECK_EQUAL(view.source_profile_id, 0x02);

    MemoryStore store;
    AnchorIndex anchors{store};
    BOOST_REQUIRE_EQUAL(anchors.ConnectBlock(BlockWithRecords({r01.record, r02.record}), 5, reg), 2U);
    const uint256 msg = TestTransactionMessage(SpendTx(0x51), 0);
    const Bytes sig = SignFor(entry, r01, msg); // one key for both records

    // Source profile 0x01 under the same registry: accepted.
    const FactorVerdict good = VerifyRegisteredFactor(reg, anchors, r01.script_pub_key, msg, SPEND_HEIGHT, Factor(r01, sig));
    BOOST_CHECK_MESSAGE(good.status == FactorStatus::PRESENT, std::string("source profile 0x01: step ") + std::to_string(good.step) + " " + good.reason);
    // Source profile 0x02 presented as a single-key factor: refused.
    Expect x;
    x.Absent(VerifyRegisteredFactor(reg, anchors, r02.script_pub_key, msg, SPEND_HEIGHT, Factor(r02, sig)), 3, "source-profile-not-supported",
             "a single-key factor under source profile 0x02");
    BOOST_CHECK_EQUAL(x.as_expected, 1);
}

// Batch records (QD4 format 0x42): one 68-byte record for 64 addresses, opened
// with a leaf index and a six-step Merkle path.
BOOST_AUTO_TEST_CASE(batch_records)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    const uint8_t ALL_FORMATS = FORMAT_BIT_SINGLE | FORMAT_BIT_BATCH | FORMAT_BIT_CHECKABLE;
    using Case = std::pair<slhdsa::ParamSet, uint8_t>;
    for (const auto& [ps, family] : {Case{slhdsa::ParamSet::SHA2_128F, 0x02}, Case{slhdsa::ParamSet::SHA2_128S, 0x03}, Case{slhdsa::ParamSet::SHA2_128F, 0x00}}) {
        const Registry reg = qsave_registered_test::MakeRegistry(ps, CUTOFF, CutoffRule::INCLUSIVE, ALL_FORMATS);
        const RegistryEntry& entry = reg.entries[0];
        const uint32_t BATCH = 3;
        BatchRegistration batch, other;
        BOOST_REQUIRE(BuildBatchRegistration(seed, Req(ps, 0x42, BATCH, family), batch));
        BOOST_REQUIRE(BuildBatchRegistration(seed, Req(ps, 0x42, BATCH + 1, family), other));
        BOOST_REQUIRE_EQUAL(batch.record.size(), 68U);
        BOOST_REQUIRE_EQUAL(batch.leaves.size(), 64U);
        BOOST_REQUIRE_EQUAL(batch.levels.size(), 7U);

        // Leaf i protects address index BATCH * 64 + i: its script is the script the
        // single-record builder derives for that address index; and the 64 are distinct.
        std::set<Bytes> scripts, keys, blinds;
        for (uint32_t i = 0; i < 64; ++i) {
            scripts.insert(batch.leaves[i].script_pub_key);
            keys.insert(batch.leaves[i].key.pk);
            blinds.insert(Bytes(batch.leaves[i].commitment_blind.begin(), batch.leaves[i].commitment_blind.end()));
        }
        BOOST_CHECK_EQUAL(scripts.size(), 64U);
        BOOST_CHECK_EQUAL(keys.size(), 64U);
        BOOST_CHECK_EQUAL(blinds.size(), 64U);
        for (const uint32_t i : {0U, 1U, 37U, 63U}) {
            Registration single;
            BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, BATCH * 64 + i, family), single));
            BOOST_CHECK(single.script_pub_key == batch.leaves[i].script_pub_key);
            BOOST_CHECK(single.key.pk != batch.leaves[i].key.pk); // another record, another key
        }
        // Leaf 0 of the next batch follows leaf 63 of this one.
        {
            Registration next;
            BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, (BATCH + 1) * 64, family), next));
            BOOST_CHECK(next.script_pub_key == other.leaves[0].script_pub_key);
        }

        MemoryStore store;
        AnchorIndex anchors{store};
        BOOST_REQUIRE_EQUAL(anchors.ConnectBlock(BlockWithRecords({batch.record}), 5, reg), 1U);
        const uint256 msg = TestTransactionMessage(SpendTx(0xc3), 0);
        const auto factor_for = [&](const BatchRegistration& b, uint32_t i, uint32_t claimed_index, const Bytes& path) {
            const Registration& leaf = b.leaves[i];
            return EncodeBatchFactor(b.record, static_cast<uint8_t>(claimed_index), path, leaf.commitment_blind, leaf.bip322_full_signature, leaf.key.pk,
                                     SignFor(entry, leaf, msg));
        };
        const auto verify = [&](const Bytes& factor, const Bytes& script) { return VerifyRegisteredFactor(reg, anchors, script, msg, SPEND_HEIGHT, factor); };

        // Positive: every one of the 64 leaves opens the record for its own script.
        for (uint32_t i = 0; i < 64; ++i) {
            if (ps == slhdsa::ParamSet::SHA2_128S && i % 9 != 0) continue; // 128s signing is slow; 8 leaves
            const FactorVerdict v = verify(factor_for(batch, i, i, batch.MerklePath(i)), batch.leaves[i].script_pub_key);
            BOOST_CHECK_MESSAGE(v.status == FactorStatus::PRESENT, "leaf " + std::to_string(i) + ": step " + std::to_string(v.step) + " " + v.reason);
        }

        Expect x;
        const uint32_t L = 37;
        const Bytes path = batch.MerklePath(L);
        const Bytes& script = batch.leaves[L].script_pub_key;
        const Bytes good = factor_for(batch, L, L, path);
        BOOST_REQUIRE(verify(good, script).status == FactorStatus::PRESENT);
        BOOST_TEST_MESSAGE(slhdsa::GetParams(ps)->name << " " << FamilyName(family) << " batch factor bytes=" << good.size());

        // Wrong leaf: the right leaf's material under another leaf index, for every other index.
        for (uint32_t i = 0; i < 64; ++i) {
            if (i == L) continue;
            x.Absent(verify(factor_for(batch, L, i, path), script), 3, "commitment-does-not-open", "leaf " + std::to_string(L) + " claimed as index " + std::to_string(i));
        }
        // Another leaf's material with this leaf's index and path; this leaf's material with another leaf's path.
        x.Absent(verify(factor_for(batch, L + 1, L, path), script), 3, "commitment-does-not-open", "another leaf's key and proof");
        x.Absent(verify(factor_for(batch, L, L, batch.MerklePath(L + 1)), script), 3, "commitment-does-not-open", "another leaf's path");
        // The right leaf, offered for another leaf's script.
        x.Absent(verify(good, batch.leaves[L + 1].script_pub_key), 3, "commitment-does-not-open", "a leaf offered for its neighbour's script");
        // A leaf of another batch under this record, and this leaf under the other batch's record (not anchored, but step 3 comes first).
        x.Absent(verify(EncodeBatchFactor(batch.record, L, path, other.leaves[L].commitment_blind, other.leaves[L].bip322_full_signature, other.leaves[L].key.pk,
                                          SignFor(entry, other.leaves[L], msg)), other.leaves[L].script_pub_key),
                 3, "commitment-does-not-open", "a leaf of another batch");
        x.Absent(verify(factor_for(other, L, L, other.MerklePath(L)), other.leaves[L].script_pub_key), 5, "record-not-anchored", "a batch that was never mined");
        // Wrong path element: each of the six, and each of them replaced by the node's own value.
        for (size_t step = 0; step < 6; ++step) {
            Bytes p = path;
            p[step * 32 + 7] ^= 0x10;
            x.Absent(verify(factor_for(batch, L, L, p), script), 3, "commitment-does-not-open", "path element " + std::to_string(step) + " changed");
        }
        {
            // The path in reverse order, and the siblings of the mirror-image leaf.
            Bytes rev;
            for (int step = 5; step >= 0; --step) rev.insert(rev.end(), path.begin() + step * 32, path.begin() + step * 32 + 32);
            x.Absent(verify(factor_for(batch, L, L, rev), script), 3, "commitment-does-not-open", "path in reverse order");
            x.Absent(verify(factor_for(batch, L, L, batch.MerklePath(63 - L)), script), 3, "commitment-does-not-open", "the mirror leaf's path");
        }
        // Path too short or too long.
        for (const size_t n : {size_t{0}, size_t{1}, size_t{5}, size_t{7}, size_t{8}}) {
            Bytes p(n * 32, 0x33);
            std::copy(path.begin(), path.begin() + std::min(p.size(), path.size()), p.begin());
            x.Absent(verify(factor_for(batch, L, L, p), script), 0, "factor-bad-merkle-path-length", "path of " + std::to_string(n) + " steps");
        }
        // Leaf index out of range.
        for (const uint32_t i : {64U, 65U, 127U, 128U, 255U}) {
            x.Absent(verify(factor_for(batch, L, i, path), script), 0, "factor-bad-leaf-index", "leaf index " + std::to_string(i));
        }
        // A batch factor without the batch fields, and a single record's factor with them.
        // (the bytes after the record are then read as leaf index and path count; whatever they are, the factor is absent)
        {
            const FactorVerdict v0 = verify(EncodeFactor(batch.record, batch.leaves[L].commitment_blind, batch.leaves[L].bip322_full_signature, batch.leaves[L].key.pk,
                                                        SignFor(entry, batch.leaves[L], msg)), script);
            ++x.tried;
            BOOST_CHECK(v0.status == FactorStatus::ABSENT);
            if (v0.status == FactorStatus::ABSENT) { ++x.as_expected; ++x.by_step[v0.step]; }
        }
        {
            Registration single;
            BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, 9, family), single));
            MemoryStore s2;
            AnchorIndex a2{s2};
            BOOST_REQUIRE_EQUAL(a2.ConnectBlock(BlockWithRecords({single.record}), 5, reg), 1U);
            const Bytes with_path = EncodeBatchFactor(single.record, 0, path, single.commitment_blind, single.bip322_full_signature, single.key.pk, SignFor(entry, single, msg));
            const FactorVerdict v = VerifyRegisteredFactor(reg, a2, single.script_pub_key, msg, SPEND_HEIGHT, with_path);
            ++x.tried;
            BOOST_CHECK(v.status == FactorStatus::ABSENT);
            if (v.status == FactorStatus::ABSENT) { ++x.as_expected; ++x.by_step[v.step]; }
            // A single record relabelled as a batch (format byte and checksum changed) does not open as one.
            Registration fake = single;
            fake.record[4] = 0x42;
            const Hash32 c = recon::TaggedHash("QD4/v1/checksum", std::span<const unsigned char>{fake.record}.first(64));
            std::copy(c.begin(), c.begin() + 4, fake.record.begin() + 64);
            for (uint8_t claimed = 0; claimed < 64; ++claimed) {
                const Bytes f = EncodeBatchFactor(fake.record, claimed, path, single.commitment_blind, single.bip322_full_signature, single.key.pk, SignFor(entry, single, msg));
                const FactorVerdict v2 = VerifyRegisteredFactor(reg, a2, single.script_pub_key, msg, SPEND_HEIGHT, f);
                ++x.tried;
                BOOST_CHECK(v2.status == FactorStatus::ABSENT);
                if (v2.status == FactorStatus::ABSENT) { ++x.as_expected; ++x.by_step[v2.step]; }
            }
        }
        // A registry that does not take batch records.
        {
            const Registry no_batch = qsave_registered_test::MakeRegistry(ps, CUTOFF);
            MemoryStore s2;
            AnchorIndex a2{s2};
            BOOST_CHECK_EQUAL(a2.ConnectBlock(BlockWithRecords({batch.record}), 5, no_batch), 0U); // not indexed either
            x.Absent(VerifyRegisteredFactor(no_batch, anchors, script, msg, SPEND_HEIGHT, good), 0, "record-structure", "a registry without the batch format");
        }
        // The batch index bound. The wallet refuses to build at or above 2^25 ...
        for (const uint32_t item : {uint32_t{1} << 25, (uint32_t{1} << 25) + 1, uint32_t{1} << 26, (uint32_t{1} << 26) + BATCH, 0x7fffffffU}) {
            BatchRegistration none;
            BOOST_CHECK(!BuildBatchRegistration(seed, Req(ps, 0x42, item, family), none));
            BOOST_CHECK(none.record.empty());
            // ... and the verifier refuses a record with such a locator before it derives anything from it.
            // The record is this batch's, with the item index and the checksum replaced.
            Bytes rec = batch.record;
            const uint64_t locator = (uint64_t{family} << 56) | (uint64_t{item} << 8);
            for (int i = 0; i < 8; ++i) rec[8 + i] = static_cast<unsigned char>(locator >> (56 - 8 * i));
            const Hash32 c = recon::TaggedHash("QD4/v1/checksum", std::span<const unsigned char>{rec}.first(64));
            std::copy(c.begin(), c.begin() + 4, rec.begin() + 64);
            const Registration& leaf = batch.leaves[L];
            x.Absent(verify(EncodeBatchFactor(rec, L, path, leaf.commitment_blind, leaf.bip322_full_signature, leaf.key.pk, SignFor(entry, leaf, msg)), script), 3,
                     "batch-item-index-out-of-range", "batch index " + std::to_string(item));
        }
        BOOST_CHECK_EQUAL(x.tried, x.as_expected);
        BOOST_TEST_MESSAGE(slhdsa::GetParams(ps)->name << " " << FamilyName(family) << " BATCH NEGATIVES tried=" << x.tried << " absent=" << x.as_expected
                                                        << " by step: 0=" << x.by_step[0] << " 1=" << x.by_step[1] << " 3=" << x.by_step[3] << " 5=" << x.by_step[5]);

        // The largest batch index allowed, 2^25 - 1: its last leaf has address index 2^31 - 1, and it verifies.
        if (ps == slhdsa::ParamSet::SHA2_128F && family == 0x02) {
            BatchRegistration last;
            BOOST_REQUIRE(BuildBatchRegistration(seed, Req(ps, 0x42, (uint32_t{1} << 25) - 1, family), last));
            Registration single;
            BOOST_REQUIRE(BuildRegistration(seed, Req(ps, 0x41, 0x7fffffffU, family), single));
            BOOST_CHECK(single.script_pub_key == last.leaves[63].script_pub_key);
            MemoryStore s2;
            AnchorIndex a2{s2};
            BOOST_REQUIRE_EQUAL(a2.ConnectBlock(BlockWithRecords({last.record}), 5, reg), 1U);
            const Registration& leaf = last.leaves[63];
            const Bytes f = EncodeBatchFactor(last.record, 63, last.MerklePath(63), leaf.commitment_blind, leaf.bip322_full_signature, leaf.key.pk, SignFor(entry, leaf, msg));
            BOOST_CHECK(VerifyRegisteredFactor(reg, a2, leaf.script_pub_key, msg, SPEND_HEIGHT, f).status == FactorStatus::PRESENT);
        }

        // Every truncation and one flipped bit per byte of a batch factor (128f P2WPKH only: 17 thousand bytes).
        if (ps == slhdsa::ParamSet::SHA2_128F && family == 0x02) {
            size_t trunc = 0, trunc_absent = 0, flips = 0, flips_absent = 0;
            for (size_t n = 0; n < good.size(); ++n) {
                ++trunc;
                if (VerifyRegisteredFactor(reg, anchors, script, msg, SPEND_HEIGHT, std::span<const unsigned char>{good}.first(n)).status == FactorStatus::ABSENT) ++trunc_absent;
            }
            Bytes f = good;
            for (size_t i = 0; i < f.size(); ++i) {
                f[i] ^= static_cast<unsigned char>(1u << (i % 8));
                if (verify(f, script).status == FactorStatus::ABSENT) ++flips_absent; else BOOST_ERROR("batch factor accepted with a flipped bit in byte " + std::to_string(i));
                ++flips;
                f[i] = good[i];
            }
            BOOST_CHECK_EQUAL(trunc, trunc_absent);
            BOOST_CHECK_EQUAL(flips, flips_absent);
            BOOST_TEST_MESSAGE("batch factor TRUNCATIONS tried=" << trunc << " absent=" << trunc_absent << " BIT FLIPS tried=" << flips << " absent=" << flips_absent);
        }
    }
    // The wallet refuses a batch request that is not format 0x42, and a single request that is.
    BatchRegistration b;
    Registration r;
    BOOST_CHECK(!BuildBatchRegistration(seed, Req(slhdsa::ParamSet::SHA2_128F, 0x41, 0), b));
    BOOST_CHECK(!BuildBatchRegistration(seed, Req(slhdsa::ParamSet::SHA2_128F, 0x43, 0), b));
    BOOST_CHECK(!BuildRegistration(seed, Req(slhdsa::ParamSet::SHA2_128F, 0x42, 0), r));
}

BOOST_AUTO_TEST_SUITE_END()
