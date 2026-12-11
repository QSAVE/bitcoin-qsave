// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: fee-only inputs in a transfer to recovery.
//
// A lock of the StarkWare "QSB" kind holds signatures made with SIGHASH_SINGLE
// over the digest Bitcoin gives when the input's index is not below the number
// of outputs (the value one). Its input must therefore sit at an index at or
// above the output count. A transfer to recovery with no fee-only input has more
// outputs than any input's index, so such a coin could neither enter recovery nor
// be spent. The fee-only rule lets the transfer hold inputs that carry a second factor of
// their own and pay only the fee; they have no recovery output, so the lock's
// input can be placed after enough of them.
//
// The lock here is a stand-in with the one property that matters to the rule:
// two rounds, each a hash preimage check and a 1-of-1 OP_CHECKMULTISIG over a
// signature fixed in the script with SIGHASH_SINGLE over the digest one. The
// "pre-fix" shape ends both rounds in OP_CHECKMULTISIG (the first result is
// left on the stack, as in the lock mined in May and July 2026); the "fixed"
// shape ends round one in OP_CHECKMULTISIGVERIFY. It has no pinning stage (the
// real lock's signature with SIGHASH_ALL and its 2^46 search): see the cases
// at the end of this file for what that stage and the lock's size mean for
// recovery. The fee-only rule does not change either; the rules tested by the
// cases at the end of this file do.
//
// These cases call CheckProtectiveRedirection directly, which takes the set of
// fee-only inputs from its caller. That a fee-only input must carry a valid
// factor is the caller's rule (verify.cpp), exercised with real factors on a
// node by test/functional/feature_qsave_fee_only_recovery.py.

#include <coins.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/pair.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/redirect.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/qsave/recovery/template.h>
#include <consensus/qsave/scripttype.h>
#include <consensus/validation.h>
#include <hash.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <set>
#include <vector>

using namespace QSAVE;
using namespace QSAVE::recovery;

namespace {

struct FeeOnlySetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    FeeOnlySetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

//! The unit-test recovery profile under the paired proof transaction.
const QSAVEProductionProfile& PairProfile()
{
    static const QSAVEProductionProfile profile = [] {
        std::optional<QSAVEProductionProfile> p = qsave_test::BuildRecoveryProfile(1, 100);
        BOOST_REQUIRE(p.has_value() && p->recovery.has_value());
        if (!p->pair.has_value()) ApplyPairCarrier(*p, PairPlacement::IMMEDIATELY_AFTER);
        BOOST_REQUIRE(FinalizePairCarrierProfile(*p->pair, p->spend_magic));
        return *p;
    }();
    return profile;
}

CKey MakeDeterministicKey(uint8_t tag)
{
    std::array<unsigned char, 32> secret{};
    secret.fill(tag);
    secret[0] = static_cast<unsigned char>(tag ^ 0x5a);
    secret[31] = static_cast<unsigned char>(tag + 1);
    CKey key;
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

std::vector<unsigned char> PubKeyBytes(const CKey& key)
{
    const CPubKey pk = key.GetPubKey();
    return {pk.begin(), pk.end()};
}

struct QsbLock {
    CScript lock;       //!< the bare scriptPubKey
    CScript script_sig; //!< what spends it
};

//! Stack for the scriptSig  OP_0 <pk2> <pre2> OP_0 <pk1> <pre1>:
//!   round 1: HASH160 <c1> EQUALVERIFY <sig1> 1 ROT 1 CHECKMULTISIG[VERIFY]
//!   pre-fix: the result R1 stays: [0 pk2 pre2 R1]; SWAP brings pre2 up, and
//!            two ROTs put R1 at the bottom before round 2's multisig.
//!   fixed:   [0 pk2 pre2], round 2 follows directly.
QsbLock MakeQsbLock(bool fixed)
{
    const CKey k1 = MakeDeterministicKey(88), k2 = MakeDeterministicKey(89);
    std::vector<unsigned char> sig1, sig2;
    BOOST_REQUIRE(k1.Sign(uint256::ONE, sig1));
    BOOST_REQUIRE(k2.Sign(uint256::ONE, sig2));
    sig1.push_back(static_cast<unsigned char>(SIGHASH_SINGLE));
    sig2.push_back(static_cast<unsigned char>(SIGHASH_SINGLE));
    const std::vector<unsigned char> pre1(20, 0x42), pre2(20, 0x43);
    const uint160 c1 = Hash160(pre1), c2 = Hash160(pre2);

    QsbLock q;
    q.lock << OP_HASH160 << ToByteVector(c1) << OP_EQUALVERIFY << sig1 << OP_1 << OP_ROT << OP_1;
    if (fixed) {
        q.lock << OP_CHECKMULTISIGVERIFY
               << OP_HASH160 << ToByteVector(c2) << OP_EQUALVERIFY << sig2 << OP_1 << OP_ROT << OP_1 << OP_CHECKMULTISIG;
    } else {
        q.lock << OP_CHECKMULTISIG
               << OP_SWAP << OP_HASH160 << ToByteVector(c2) << OP_EQUALVERIFY << OP_ROT << OP_ROT
               << sig2 << OP_1 << OP_ROT << OP_1 << OP_CHECKMULTISIG;
    }
    q.script_sig << OP_0 << PubKeyBytes(k2) << pre2 << OP_0 << PubKeyBytes(k1) << pre1;
    return q;
}

//! The script rules a block is held to.
bool RunsInABlock(const CMutableTransaction& tx, unsigned n_in, const CTxOut& spent)
{
    MutableTransactionSignatureChecker checker{&tx, n_in, spent.nValue, MissingDataBehavior::ASSERT_FAIL};
    ScriptError serror = SCRIPT_ERR_OK;
    return VerifyScript(tx.vin[n_in].scriptSig, spent.scriptPubKey, nullptr,
                        SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_NULLDUMMY |
                            SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY |
                            SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT,
                        checker, &serror);
}

CScript P2PKHScript(unsigned char tag)
{
    return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, tag) << OP_EQUALVERIFY << OP_CHECKSIG;
}

struct In {
    CTxOut coin;
    bool fee_only{false};
    CScript script_sig{};
    //! What a factorless input pays as fee (its value less its output).
    int64_t fee{0};
};

struct Built {
    CMutableTransaction mtx;
    RecoveryRecord record;
    std::vector<uint32_t> carrier_vouts;
    std::vector<uint32_t> fee_only;
    std::vector<SourceDescriptor> sources;
};

//! A redirection over `ins`: one recovery output for each factorless input,
//! in input order; the record's carriers; the pair's carrier output if asked.
//! `reshape` changes the recovery outputs before the record's outputs hash is
//! taken over them.
Built BuildRedirection(CCoinsViewCache& view, const std::vector<In>& ins, bool pair_carrier,
                       const std::function<void(std::vector<CTxOut>&)>& reshape = {})
{
    const QSAVEProductionProfile& profile = PairProfile();
    const QSAVERecoveryProfile& rec = *profile.recovery;
    Built b;
    b.mtx.version = 2;
    for (size_t i = 0; i < ins.size(); ++i) {
        CTxIn in;
        in.prevout = COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(0x40 + i)}), static_cast<uint32_t>(i)};
        in.scriptSig = ins[i].script_sig;
        b.mtx.vin.push_back(in);
        view.AddCoin(in.prevout, Coin{ins[i].coin, /*nHeight=*/1, /*coinbase=*/false}, false);
        b.sources.push_back(BuildSourceDescriptor(rec, static_cast<uint32_t>(i), in, ins[i].coin, false));
        if (ins[i].fee_only) b.fee_only.push_back(static_cast<uint32_t>(i));
    }
    RecoveryRecord& record = b.record;
    record.network_id = profile.network_id;
    record.activation_id = profile.activation_id;
    record.conditional_profile_hash = rec.conditional_profile_hash;
    record.automatic_factor_registry_hash = rec.automatic_factor_registry_hash;
    record.post_quantum_native_registry_hash = rec.post_quantum_native_registry_hash;
    record.recovery_profile_id = rec.recovery_profile_id;
    record.recovery_profile_hash = rec.recovery_profile_hash;
    record.recovery_policy_id = rec.recovery_policy_id;
    record.recovery_nonce = uint256{55};
    record.source_set_hash = SourceSetHash(b.sources);
    record.source_classification_hash = SourceClassificationHash(b.sources);
    record.recovery_id = ComputeRecoveryId(record);

    std::vector<CTxOut> outs;
    for (size_t i = 0; i < ins.size(); ++i) {
        if (ins[i].fee_only) continue;
        const RecoveryRecord one = ins.size() == 1 ? record : EntryRecordForSource(record, b.sources[i]);
        outs.emplace_back(ins[i].coin.nValue - ins[i].fee,
                          RecoveryScriptPubKey(BuildRecoveryWitnessScript(EntryMetadataFromRecord(one), rec)));
    }
    if (reshape) reshape(outs);
    b.mtx.vout = outs;
    std::vector<uint32_t> recovery_vouts;
    for (uint32_t v = 0; v < b.mtx.vout.size(); ++v) recovery_vouts.push_back(v);
    record.recovery_outputs_hash = RecoveryOutputsHash(CTransaction{b.mtx}, recovery_vouts);
    record.record_hash = ComputeRecordHash(record);
    for (const auto& cs : BuildRecoveryCarrierScripts(rec.recovery_magic, RecordKind::ENTRY, EncodeEntryRecord(record),
                                                      RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES)) {
        b.carrier_vouts.push_back(static_cast<uint32_t>(b.mtx.vout.size()));
        b.mtx.vout.emplace_back(0, CScript(cs.begin(), cs.end()));
    }
    BOOST_REQUIRE(!b.carrier_vouts.empty());
    if (pair_carrier) b.mtx.vout.emplace_back(0, profile.pair->carrier_script);
    return b;
}

//! "" when the redirection check accepts, else its reason.
std::string Check(const Built& b, const CCoinsViewCache& view, const std::vector<uint32_t>& fee_only, bool pair_carrier)
{
    TxValidationState state;
    int64_t cost = 0;
    if (CheckProtectiveRedirection(CTransaction{b.mtx}, view, PairProfile(), b.record, b.carrier_vouts, state, cost,
                                   fee_only, pair_carrier)) {
        return "";
    }
    return state.GetRejectReason();
}

//! The two caps of the whole transaction, and one input's share.
int64_t FeeCap(const Built& b)
{
    const QSAVERecoveryProfile& rec = *PairProfile().recovery;
    const int64_t weight = GetTransactionWeight(CTransaction{b.mtx});
    return std::min<int64_t>(rec.maximum_recovery_absolute_fee, (weight * rec.maximum_recovery_fee_rate + 999) / 1000);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_fee_only_recovery_tests, FeeOnlySetup)

// Without fee-only inputs: the lock's
// input runs only at an index at or above the output count, and a transfer to
// recovery has more outputs than inputs.
BOOST_AUTO_TEST_CASE(qsb_lock_cannot_enter_recovery_without_fee_only_inputs)
{
    for (bool fixed : {false, true}) {
        const QsbLock q = MakeQsbLock(fixed);
        const CTxOut qsb_out{50'000, q.lock};
        CTxIn probe;
        probe.scriptSig = q.script_sig;
        BOOST_CHECK(ClassifyPrevout(qsb_out, probe) == PrevoutScriptType::UNKNOWN_NONSTANDARD);

        // An ordinary spend as the lock is meant to be spent: two inputs, one
        // output, the lock at index 1.
        {
            CMutableTransaction tx;
            tx.version = 2;
            tx.vin.resize(2);
            tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
            tx.vin[1].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 1};
            tx.vin[1].scriptSig = q.script_sig;
            tx.vout.emplace_back(45'000, CScript() << OP_TRUE);
            BOOST_CHECK(RunsInABlock(tx, 1, qsb_out));
            // With a second output the index is below the output count.
            tx.vout.emplace_back(1'000, CScript() << OP_TRUE);
            BOOST_CHECK(!RunsInABlock(tx, 1, qsb_out));
        }
        // No fee-only input, two factorless inputs (two coins at the lock, one
        // script, as a transfer requires): the redirection is well formed and the lock's
        // script fails in it.
        {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            const Built b = BuildRedirection(view, {In{qsb_out, false, q.script_sig, 500},
                                                    In{qsb_out, false, q.script_sig, 500}}, /*pair_carrier=*/false);
            BOOST_CHECK_EQUAL(Check(b, view, {}, false), "");
            BOOST_CHECK_GT(b.mtx.vout.size(), b.mtx.vin.size());
            BOOST_CHECK(!RunsInABlock(b.mtx, 1, qsb_out));
        }
        // One output, so that the script runs: not a redirection of two inputs.
        {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            Built b = BuildRedirection(view, {In{qsb_out, false, q.script_sig, 500},
                                              In{qsb_out, false, q.script_sig, 500}}, false);
            b.mtx.vout.resize(1);
            BOOST_CHECK(RunsInABlock(b.mtx, 1, qsb_out));
            BOOST_CHECK_EQUAL(Check(b, view, {}, false), errors::QSAVE_RECOVERY_ENTRY_OUTPUT_COUNT);
        }
    }
}

// The fee-only rule. Layout, with c the number of carriers of the entry record:
//   inputs   0 .. p-1   fee-only (each carries a factor)
//            p          the lock (factorless)
//   outputs  0          the lock's recovery output
//            1 .. c     the entry record's carriers
//            c + 1      the pair's carrier output
// The lock's script runs when p >= c + 2, the number of outputs.
BOOST_AUTO_TEST_CASE(fee_only_inputs_let_a_qsb_lock_enter_recovery)
{
    for (bool fixed : {false, true}) {
        const QsbLock q = MakeQsbLock(fixed);
        const CTxOut qsb_out{50'000, q.lock};
        size_t smallest_p = 0, outputs = 0, carriers = 0;
        for (size_t p = 1; p <= 12 && smallest_p == 0; ++p) {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            std::vector<In> ins;
            for (size_t i = 0; i < p; ++i) ins.push_back(In{CTxOut{600, P2PKHScript(static_cast<unsigned char>(0x20 + i))}, true});
            ins.push_back(In{qsb_out, false, q.script_sig, 300});
            const Built b = BuildRedirection(view, ins, /*pair_carrier=*/true);
            BOOST_REQUIRE_LE(static_cast<int64_t>(600 * p + 300), FeeCap(b));
            // The redirection is well formed for every p; the lock's own
            // script decides from which p on the transaction is valid.
            BOOST_CHECK_EQUAL(Check(b, view, b.fee_only, true), "");
            carriers = b.carrier_vouts.size();
            outputs = b.mtx.vout.size();
            BOOST_CHECK_EQUAL(outputs, 1 + carriers + 1);
            const bool runs = RunsInABlock(b.mtx, static_cast<unsigned>(p), qsb_out);
            BOOST_CHECK_EQUAL(runs, p >= outputs);
            if (runs) smallest_p = p;
        }
        BOOST_CHECK_EQUAL(smallest_p, carriers + 2);
        BOOST_TEST_MESSAGE("QSB shape=" << (fixed ? "fixed" : "pre-fix") << " entry_record_carriers=" << carriers
                           << " outputs=" << outputs << " smallest_fee_only_inputs=" << smallest_p
                           << " lock_input_index=" << smallest_p);
    }
}

BOOST_AUTO_TEST_CASE(fee_only_shape_rules)
{
    const CTxOut v0{40'000, P2PKHScript(0x11)}, v1{30'000, P2PKHScript(0x11)}; // one address
    const CTxOut f0{700, P2PKHScript(0x21)}, f1{800, P2PKHScript(0x22)};
    // victim 0, fee-only, victim 1, fee-only: output 0 is victim 0's and output 1 victim 1's.
    const std::vector<In> ins{In{v0, false, {}, 200}, In{f0, true}, In{v1, false, {}, 100}, In{f1, true}};
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins, true);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), "");
        BOOST_CHECK_EQUAL(b.mtx.vout[0].nValue, 39'800);
        BOOST_CHECK_EQUAL(b.mtx.vout[1].nValue, 29'900);
        BOOST_CHECK(b.mtx.vout[0].scriptPubKey != b.mtx.vout[1].scriptPubKey);
        // The same transaction with the fee-only inputs not named (no factor
        // bundle claims them): they are factorless inputs. They spend another
        // script than the victims' coins, which the one-script rule refuses before the
        // output count is looked at (they also have no output).
        BOOST_CHECK_EQUAL(Check(b, view, {}, true), errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
        // One of the two not named.
        BOOST_CHECK_EQUAL(Check(b, view, {1}, true), errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
        BOOST_CHECK_EQUAL(Check(b, view, {3}, true), errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
        // An unnamed input of the victims' own script: one output too few.
        {
            CCoinsViewCache view_same{&CoinsViewEmpty::Get()};
            std::vector<In> same = ins;
            same[1].coin.scriptPubKey = v0.scriptPubKey;
            same[3].coin.scriptPubKey = v0.scriptPubKey;
            const Built bs = BuildRedirection(view_same, same, true);
            BOOST_CHECK_EQUAL(Check(bs, view_same, {}, true), errors::QSAVE_RECOVERY_ENTRY_OUTPUT_COUNT);
        }
        // A factorless input named as fee-only: its output is then no one's.
        BOOST_CHECK_EQUAL(Check(b, view, {0, 1, 3}, true), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 2, 3}, true), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
        // Every input fee-only: nothing is redirected.
        BOOST_CHECK_EQUAL(Check(b, view, {0, 1, 2, 3}, true), errors::QSAVE_RECOVERY_BUNDLE_INVALID);
        // A malformed set.
        BOOST_CHECK_EQUAL(Check(b, view, {3, 1}, true), errors::QSAVE_RECOVERY_BUNDLE_INVALID);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 1}, true), errors::QSAVE_RECOVERY_BUNDLE_INVALID);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 4}, true), errors::QSAVE_RECOVERY_BUNDLE_INVALID);
        // Fee-only inputs exist only with the pair's carrier output.
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, false), errors::QSAVE_RECOVERY_BUNDLE_INVALID);
    }
    {
        // Without the pair's carrier output, and told there is one.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins, false);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    {
        // The pair's carrier output on a redirection that has no factor
        // bundle (a transfer with no fee-only input): refused.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, {In{v0, false, {}, 200}, In{v1, false, {}, 100}}, true);
        BOOST_CHECK_EQUAL(Check(b, view, {}, false), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    {
        // The outputs in the other order.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins, true, [](std::vector<CTxOut>& o) { std::swap(o[0], o[1]); });
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), errors::QSAVE_RECOVERY_ENTRY_OUTPUT_ORDER);
    }
    {
        // Value moved from victim 0's output into victim 1's.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins, true, [](std::vector<CTxOut>& o) { o[0].nValue -= 5'000; o[1].nValue += 5'000; });
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), errors::QSAVE_RECOVERY_ENTRY_VALUE_MOVED);
    }
    {
        // A fee-only input's value put into a victim's output.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins, true, [](std::vector<CTxOut>& o) { o[0].nValue += 400; });
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), errors::QSAVE_RECOVERY_ENTRY_VALUE_MOVED);
    }
    {
        // An output for a fee-only input as well.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins, true, [](std::vector<CTxOut>& o) { o.emplace_back(600, P2PKHScript(0x77)); });
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    {
        // An output after the pair's carrier output.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        Built b = BuildRedirection(view, ins, true);
        b.mtx.vout.emplace_back(0, PairProfile().pair->carrier_script);
        BOOST_CHECK(Check(b, view, {1, 3}, true) != "");
    }
}

BOOST_AUTO_TEST_CASE(fee_only_fee_rules)
{
    const CTxOut v0{40'000, P2PKHScript(0x11)}, v1{30'000, P2PKHScript(0x11)}; // one address
    const CTxOut f0{700, P2PKHScript(0x21)}, f1{800, P2PKHScript(0x22)};
    auto ins_with = [&](int64_t fee0, int64_t fee1, int64_t f0_value) {
        return std::vector<In>{In{v0, false, {}, fee0}, In{CTxOut{f0_value, f0.scriptPubKey}, true}, In{v1, false, {}, fee1}, In{f1, true}};
    };
    int64_t cap = 0;
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        cap = FeeCap(BuildRedirection(view, ins_with(0, 0, 700), true));
    }
    // A legacy transaction's weight does not depend on the values, so the cap
    // is the same for every transaction below.
    const int64_t share = cap / 4; // four inputs, the fee-only ones counted
    BOOST_REQUIRE_GT(share, 0);
    BOOST_REQUIRE_LE(700 + 800 + 2 * share, cap);
    {
        // Each victim at exactly its share: accepted.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins_with(share, share, 700), true);
        BOOST_REQUIRE_EQUAL(FeeCap(b), cap);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), "");
    }
    for (int who : {0, 1}) {
        // One satoshi above its share, the total within the caps.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins_with(who == 0 ? share + 1 : 0, who == 1 ? share + 1 : 0, 700), true);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), errors::QSAVE_RECOVERY_ENTRY_FEE_SHARE_EXCEEDED);
    }
    {
        // The share is of every input: with the same two victims and no
        // fee-only input, a victim may pay half the cap of that transaction.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built two = BuildRedirection(view, {In{v0, false, {}, 0}, In{v1, false, {}, 0}}, false);
        const int64_t share_of_two = FeeCap(two) / 2;
        BOOST_CHECK_GT(share_of_two, share);
        BOOST_TEST_MESSAGE("FEE_SHARE cap_with_two_fee_only=" << cap << " share=" << share
                           << " cap_of_the_two_victims_alone=" << FeeCap(two) << " share=" << share_of_two);
    }
    {
        // A fee-only input that holds the whole cap and one satoshi: the caps
        // of the transaction are not relaxed for it.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins_with(0, 0, cap - 800 + 1), true);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    {
        // And exactly at the cap: accepted.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins_with(0, 0, cap - 800), true);
        BOOST_CHECK_EQUAL(Check(b, view, {1, 3}, true), "");
    }
}

// The source descriptor of a bare script that matches no template does not
// hold the input's scriptSig (source.cpp, OpaquePath). The entry record commits
// to the descriptor, the record is in the transaction's outputs, and the recovery
// output's script commits to it as well. If the descriptor held the scriptSig, a
// signature with SIGHASH_ALL in that scriptSig, or anything else there that is
// computed from the transaction's digest (the real QSB lock's recovered keys
// are), would have to be made over a digest that depended on itself, and such a
// coin could not enter recovery. A bare script has the marker path, as P2PK,
// P2PKH and bare multisig have: the descriptor does not hold the scriptSig, and
// the digest does not move when the scriptSig does.
BOOST_AUTO_TEST_CASE(bare_script_descriptor_does_not_hold_the_scriptsig)
{
    const QsbLock q = MakeQsbLock(true);
    const CTxOut qsb_out{50'000, q.lock};
    auto digest_all = [&](const CTxOut& spent, const CScript& script_sig, SourceDescriptor* sd = nullptr) {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        std::vector<In> ins;
        for (size_t i = 0; i < 4; ++i) ins.push_back(In{CTxOut{600, P2PKHScript(static_cast<unsigned char>(0x20 + i))}, true});
        ins.push_back(In{spent, false, script_sig, 300});
        const Built b = BuildRedirection(view, ins, true);
        BOOST_CHECK_EQUAL(Check(b, view, b.fee_only, true), "");
        if (sd != nullptr) *sd = b.sources[4];
        return SignatureHash(spent.scriptPubKey, b.mtx, 4, SIGHASH_ALL, spent.nValue, SigVersion::BASE);
    };
    // The lock: feed the digest back into the scriptSig, as a pinned spend
    // must. The digest is the same every time.
    std::set<uint256> seen;
    CScript script_sig = q.script_sig;
    SourceDescriptor sd;
    for (int round = 0; round < 6; ++round) {
        const uint256 h = digest_all(qsb_out, script_sig, &sd);
        seen.insert(h);
        BOOST_CHECK(sd.base_type == PrevoutScriptType::UNKNOWN_NONSTANDARD);
        BOOST_CHECK(sd.executed_path_kind == ExecutedPathKind::MARKER);
        BOOST_CHECK(sd.executed_path.empty());
        script_sig = CScript() << std::vector<unsigned char>(h.begin(), h.end());
        script_sig.insert(script_sig.end(), q.script_sig.begin(), q.script_sig.end());
    }
    BOOST_CHECK_EQUAL(seen.size(), 1U);
    // P2PKH, as before: the descriptor is the script alone.
    const CTxOut pkh{50'000, P2PKHScript(0x55)};
    const uint256 a = digest_all(pkh, CScript() << std::vector<unsigned char>(71, 0x30) << std::vector<unsigned char>(33, 0x02), &sd);
    const uint256 b2 = digest_all(pkh, CScript() << std::vector<unsigned char>(72, 0x31) << std::vector<unsigned char>(33, 0x03));
    BOOST_CHECK(sd.executed_path.empty());
    BOOST_CHECK(a == b2);
}

// The same rule, end to end at the unit level: a bare script of 9,987 bytes
// (the size of the PQSB-legacy lock mined in December 2026) whose scriptSig
// is a signature with SIGHASH_ALL. The transfer to recovery is built, the
// signature is made over it and put in the scriptSig, and the same record is
// still the record of the finished transaction: the redirection check accepts
// it and the script runs under the rules of a block.
BOOST_AUTO_TEST_CASE(bare_script_with_a_sighash_all_signature_enters_recovery)
{
    const CKey key = MakeDeterministicKey(0x61);
    CScript lock;
    lock << PubKeyBytes(key) << OP_CHECKSIGVERIFY;
    // Filler to the size: pushes of 520 bytes, each dropped; then OP_1.
    while (lock.size() + 524 + 1 <= 9'987 - 1) lock << std::vector<unsigned char>(520, 0x51) << OP_DROP;
    const size_t left = 9'987 - 1 - lock.size();
    BOOST_REQUIRE(left > 4 && left < 524);
    lock << std::vector<unsigned char>(left - 4, 0x52) << OP_DROP; // PUSHDATA2 header (3) + drop (1)
    lock << OP_1;
    BOOST_REQUIRE_EQUAL(lock.size(), 9'987U);
    const CTxOut coin{66'428, lock};
    {
        CTxIn probe;
        BOOST_CHECK(ClassifyPrevout(coin, probe) == PrevoutScriptType::UNKNOWN_NONSTANDARD);
    }

    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    // The plain form: one input, one recovery output, the record's carriers.
    Built b = BuildRedirection(view, {In{coin, false, {}, 2'000}}, /*pair_carrier=*/false);
    BOOST_CHECK_EQUAL(Check(b, view, {}, false), "");
    BOOST_CHECK(!RunsInABlock(b.mtx, 0, coin)); // no signature yet

    const uint256 digest = SignatureHash(lock, b.mtx, 0, SIGHASH_ALL, coin.nValue, SigVersion::BASE);
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(key.Sign(digest, sig));
    sig.push_back(static_cast<unsigned char>(SIGHASH_ALL));
    b.mtx.vin[0].scriptSig = CScript() << sig;

    // The outputs did not change, so the signature is over this transaction.
    BOOST_CHECK(RunsInABlock(b.mtx, 0, coin));
    // And the record in those outputs is still this transaction's record.
    BOOST_CHECK_EQUAL(Check(b, view, {}, false), "");
    const SourceDescriptor after = BuildSourceDescriptor(*PairProfile().recovery, 0, b.mtx.vin[0], coin, false);
    BOOST_CHECK(EncodeSourceDescriptor(after) == EncodeSourceDescriptor(b.sources[0]));
    BOOST_CHECK(after.executed_path_kind == ExecutedPathKind::MARKER);

    // A signature over other outputs does not run.
    CMutableTransaction other = b.mtx;
    other.vout[0].nValue -= 1;
    BOOST_CHECK(!RunsInABlock(other, 0, coin));

    // What the descriptor still tells apart: two coins with this one script.
    CTxIn second = b.mtx.vin[0];
    second.prevout = COutPoint{Txid::FromUint256(uint256{0x77}), 0};
    const SourceDescriptor twin = BuildSourceDescriptor(*PairProfile().recovery, 0, second, coin, false);
    BOOST_CHECK(SourceSetHash({twin}) != SourceSetHash({after}));
}

// The first-satoshi rule. The helpers below apply first-in,
// first-out satoshi ordering to a transaction: where the first satoshi of an
// input lands. They read the transaction and the spent values and nothing of
// the node's rule.
namespace {
//! The index of the output that receives the first satoshi of input `i`, or
//! -1 when it is fee.
int FirstSatoshiOutput(const Built& b, const std::vector<In>& ins, size_t i)
{
    int64_t number = 0; // the satoshi's number among all input satoshis
    for (size_t j = 0; j < i; ++j) number += ins[j].coin.nValue;
    int64_t taken = 0;
    for (size_t v = 0; v < b.mtx.vout.size(); ++v) {
        if (number < taken + b.mtx.vout[v].nValue) return static_cast<int>(v);
        taken += b.mtx.vout[v].nValue;
    }
    return -1;
}
//! For every factorless input, in order: the output its first satoshi lands in.
std::vector<int> FirstSatoshis(const Built& b, const std::vector<In>& ins)
{
    std::vector<int> out;
    for (size_t i = 0; i < ins.size(); ++i) {
        if (!ins[i].fee_only) out.push_back(FirstSatoshiOutput(b, ins, i));
    }
    return out;
}
} // namespace

BOOST_AUTO_TEST_CASE(first_satoshi_rule)
{
    const QSAVERecoveryProfile& rec = *PairProfile().recovery;
    const std::string refused = errors::QSAVE_RECOVERY_ENTRY_FIRST_SATOSHI;
    const CScript owner = P2PKHScript(0x11);
    auto run = [&](const std::vector<In>& ins, bool pair, std::vector<int>* landing = nullptr) {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins, pair);
        if (landing != nullptr) *landing = FirstSatoshis(b, ins);
        return Check(b, view, b.fee_only, pair);
    };
    std::vector<int> landing;

    // One coin: the fee is the coin's own last satoshis, up to the caps; the
    // first satoshi is in output 0 for every fee that leaves one satoshi.
    for (const int64_t fee : {int64_t{0}, int64_t{1}, int64_t{999}}) {
        BOOST_CHECK_EQUAL(run({In{CTxOut{1'000, owner}, false, {}, fee}}, false, &landing), "");
        BOOST_CHECK((landing == std::vector<int>{0}));
    }
    // The whole coin as fee: a recovery output of zero. The
    // fee is inside both caps, so nothing else refuses it.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const std::vector<In> ins{In{CTxOut{1'000, owner}, false, {}, 1'000}};
        const Built b = BuildRedirection(view, ins, false);
        BOOST_REQUIRE_EQUAL(b.mtx.vout[0].nValue, 0);
        BOOST_REQUIRE_LE(1'000, FeeCap(b));
        BOOST_CHECK_EQUAL(Check(b, view, {}, false), refused);
        BOOST_CHECK((FirstSatoshis(b, ins) == std::vector<int>{-1})); // it would have been fee
    }

    // Three coins of one address, each paying a fee: every first
    // satoshi is in its own output. Coin k's first satoshi sits (fees of the
    // coins in front) deep in output k.
    {
        const std::vector<In> ins{In{CTxOut{40'000, owner}, false, {}, 700}, In{CTxOut{30'000, owner}, false, {}, 600},
                                  In{CTxOut{5'000, owner}, false, {}, 0}};
        BOOST_CHECK_EQUAL(run(ins, false, &landing), "");
        BOOST_CHECK((landing == std::vector<int>{0, 1, 2}));
    }
    // The same with a last coin smaller than the fees in front of it: its
    // first satoshi would land in output 1's tail... it has no room in its
    // own output. 700 + 600 = 1,300 in front; its output holds 1,300: refused
    // (P - Q = o). With 1,301 it is accepted.
    {
        const std::vector<In> at{In{CTxOut{40'000, owner}, false, {}, 700}, In{CTxOut{30'000, owner}, false, {}, 600},
                                 In{CTxOut{1'300, owner}, false, {}, 0}};
        BOOST_CHECK_EQUAL(run(at, false, &landing), refused);
        BOOST_CHECK((landing == std::vector<int>{0, 1, -1}));
        std::vector<In> above = at;
        above[2].coin.nValue = 1'301;
        BOOST_CHECK_EQUAL(run(above, false, &landing), "");
        BOOST_CHECK((landing == std::vector<int>{0, 1, 2}));
    }

    // A fee-only input IN FRONT of a victim's coin. Its whole
    // value is fee, so it shifts the victim's first satoshi by that value.
    // Below the victim's recovery output: accepted. At it, or above: refused.
    {
        const int64_t victim_value = 1'500;
        for (const int64_t front : {int64_t{1}, victim_value - 1, victim_value, victim_value + 1}) {
            const std::vector<In> ins{In{CTxOut{front, P2PKHScript(0x21)}, true}, In{CTxOut{victim_value, owner}, false, {}, 0}};
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            const Built b = BuildRedirection(view, ins, true);
            BOOST_REQUIRE_LE(front, FeeCap(b)); // the caps do not decide here
            const bool ok = front < victim_value;
            BOOST_CHECK_EQUAL(Check(b, view, {0}, true), ok ? "" : refused);
            BOOST_CHECK((FirstSatoshis(b, ins) == std::vector<int>{ok ? 0 : -1}));
        }
        // The victim's coin also pays a fee: the room is its OUTPUT, not its value.
        const std::vector<In> ins{In{CTxOut{1'200, P2PKHScript(0x21)}, true}, In{CTxOut{victim_value, owner}, false, {}, 300}};
        BOOST_CHECK_EQUAL(run(ins, true, &landing), refused); // 1,200 in front, the output holds 1,200
        std::vector<In> less = ins;
        less[0].coin.nValue = 1'199;
        BOOST_CHECK_EQUAL(run(less, true, &landing), "");
        BOOST_CHECK((landing == std::vector<int>{0}));
    }
    // A fee-only input AFTER the coin moves nothing: the coin keeps every
    // satoshi at its offset (the form for a coin that may carry an asset).
    {
        const std::vector<In> ins{In{CTxOut{546, owner}, false, {}, 0}, In{CTxOut{2'000, P2PKHScript(0x21)}, true}};
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, ins, true);
        BOOST_CHECK_EQUAL(Check(b, view, {1}, true), "");
        BOOST_CHECK_EQUAL(b.mtx.vout[0].nValue, 546);
        BOOST_CHECK((FirstSatoshis(b, ins) == std::vector<int>{0}));
    }

    // The QSB layout: four fee-only inputs in front of the lock. They
    // must together be smaller than the lock's recovery output.
    {
        const QsbLock q = MakeQsbLock(true);
        auto qsb = [&](int64_t lock_value, int64_t each, int64_t lock_fee) {
            std::vector<In> ins;
            for (size_t i = 0; i < 4; ++i) ins.push_back(In{CTxOut{each, P2PKHScript(static_cast<unsigned char>(0x20 + i))}, true});
            ins.push_back(In{CTxOut{lock_value, q.lock}, false, q.script_sig, lock_fee});
            return ins;
        };
        // The mined lock held 10,000 satoshis; four fee coins of 600: 2,400 in
        // front of an output of 9,700.
        BOOST_CHECK_EQUAL(run(qsb(10'000, 600, 300), true, &landing), "");
        BOOST_CHECK((landing == std::vector<int>{0}));
        // A lock of 2,700 satoshis behind the same four: 2,400 in front of an
        // output of 2,400. Refused; with fee coins of 599 (2,396) accepted.
        BOOST_CHECK_EQUAL(run(qsb(2'700, 600, 300), true, &landing), refused);
        BOOST_CHECK((landing == std::vector<int>{-1}));
        BOOST_CHECK_EQUAL(run(qsb(2'700, 599, 300), true, &landing), "");
        BOOST_CHECK((landing == std::vector<int>{0}));
        BOOST_TEST_MESSAGE("QSB four fee-only inputs of 600 in front (2,400): a lock of 10,000 with fee 300 has an output of 9,700, accepted;"
                           " a lock of 2,700 has an output of 2,400, refused");
    }
    (void)rec;
}

// A pay-to-anchor input is outside the second-factor scope, and
// it may not stand in a transfer to recovery, in any position: neither as an
// input with a recovery output of its own, nor named fee-only, nor beside
// real fee-only inputs. A transfer may not have a pay-to-anchor output.
BOOST_AUTO_TEST_CASE(pay_to_anchor_has_no_place_in_a_transfer_to_recovery)
{
    const CScript p2a = CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x73};
    const In victim{CTxOut{50'000, P2PKHScript(0x11)}, false, {}, 300};
    const In fee_coin{CTxOut{600, P2PKHScript(0x21)}, true};
    {
        // As a second factorless input (it would get a recovery output).
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, {victim, In{CTxOut{240, p2a}, false, {}, 0}}, false);
        BOOST_CHECK_EQUAL(Check(b, view, {}, false), errors::QSAVE_RECOVERY_ENTRY_ANCHOR_INPUT);
    }
    {
        // Named fee-only by the caller.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, {victim, In{CTxOut{240, p2a}, true}}, true);
        BOOST_CHECK_EQUAL(Check(b, view, {1}, true), errors::QSAVE_RECOVERY_ENTRY_ANCHOR_INPUT);
    }
    {
        // Beside a real fee-only input, and alone.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const Built b = BuildRedirection(view, {fee_coin, victim, In{CTxOut{240, p2a}, false, {}, 0}}, true);
        BOOST_CHECK_EQUAL(Check(b, view, {0}, true), errors::QSAVE_RECOVERY_ENTRY_ANCHOR_INPUT);
        CCoinsViewCache view2{&CoinsViewEmpty::Get()};
        const Built alone = BuildRedirection(view2, {In{CTxOut{240, p2a}, false, {}, 0}}, false);
        BOOST_CHECK_EQUAL(Check(alone, view2, {}, false), errors::QSAVE_RECOVERY_ENTRY_ANCHOR_INPUT);
    }
    {
        // A pay-to-anchor OUTPUT in a transfer: not a recovery output, not a carrier.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        Built b = BuildRedirection(view, {victim}, false);
        BOOST_REQUIRE_EQUAL(Check(b, view, {}, false), "");
        b.mtx.vout.insert(b.mtx.vout.begin() + 1, CTxOut{240, p2a});
        for (uint32_t& v : b.carrier_vouts) ++v;
        BOOST_CHECK_EQUAL(Check(b, view, {}, false), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    {
        // A look-alike is an ordinary factorless input: it has its recovery output.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const CScript lookalike = CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x74};
        const Built b = BuildRedirection(view, {In{CTxOut{5'000, lookalike}, false, {}, 100}}, false);
        BOOST_CHECK_EQUAL(Check(b, view, {}, false), "");
    }
}

// What the fee-only rule does not reach. A release record
// (owner routes) and a claim certificate (the pool route) each hold the source
// descriptor of the output they release, and the descriptor holds the whole
// scriptPubKey. In OP_RETURN carriers, at most eight of 400 bytes, neither
// fits for a source of about 3 kB or more; the mined lock's scriptPubKey is
// 9,923 bytes. This case keeps the measurement. Such a record now travels in
// the witness of the paired proof transaction: qsave_witness_record_tests.
BOOST_AUTO_TEST_CASE(release_records_of_a_large_source_do_not_fit_their_carriers)
{
    const QSAVERecoveryProfile& rec = *PairProfile().recovery;
    auto fits = [&](size_t spk_bytes, RecordKind kind) {
        SourceDescriptor sd;
        sd.input_index = 4;
        sd.outpoint = COutPoint{Txid::FromUint256(uint256{9}), 0};
        sd.amount = 50'000;
        sd.base_type = PrevoutScriptType::UNKNOWN_NONSTANDARD;
        sd.classification = RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED;
        sd.executed_path_kind = ExecutedPathKind::MARKER; // the smallest a descriptor of this script can be
        sd.script_pub_key.assign(spk_bytes, 0x51);
        std::vector<unsigned char> payload;
        if (kind == RecordKind::RELEASE) {
            ReleaseRecord r;
            r.route_number = 1;
            ReleaseItem item;
            item.recovery_nonce = uint256{55};
            item.sources = {sd};
            r.items.push_back(item);
            payload = EncodeReleaseRecord(r);
        } else {
            ClaimCertificate c;
            c.recovery_nonce = uint256{55};
            c.sources = {sd};
            payload = EncodeClaimCertificate(c);
        }
        return !BuildRecoveryCarrierScripts(rec.recovery_magic, kind, payload, RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES).empty();
    };
    for (RecordKind kind : {RecordKind::RELEASE, RecordKind::CLAIM_CERT}) {
        BOOST_CHECK(fits(25, kind));
        BOOST_CHECK(fits(520, kind));
        BOOST_CHECK(!fits(9'923, kind));
        size_t largest = 0;
        for (size_t n = 25; n <= 10'000; n += 1) {
            if (fits(n, kind)) largest = n; else break;
        }
        BOOST_CHECK_LT(largest, 3'200U);
        BOOST_TEST_MESSAGE("RELEASE_CARRIER kind=" << (kind == RecordKind::RELEASE ? "release" : "claim certificate")
                           << " largest_scriptPubKey_bytes_whose_record_fits=" << largest << " mined_qsb_lock_bytes=9923");
    }
}

BOOST_AUTO_TEST_SUITE_END()
