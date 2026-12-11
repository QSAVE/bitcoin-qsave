// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: fee-only inputs in a release.
//
// A release from recovery, by the owner or by the pool, may hold inputs after
// its recovery inputs that carry a second factor of their own and pay only
// the fee. It is needed because the first-satoshi rule lets a recovery
// output be as small as one satoshi, and a release weighs thousands of
// virtual bytes.
//
// These cases call the two release checks directly, which take the NUMBER of
// fee-only inputs from their caller, and then Phase B for the release. That a
// fee-only input must carry a valid factor of its own, that the bundle must
// claim exactly the inputs after the recovery inputs, and that a veto or a
// completion takes none, are the caller's rules (verify.cpp), exercised with
// real factors on a node by test/functional/feature_qsave_release_fee_inputs.py.
//
// Also here, as arithmetic on the transactions these builders make: which
// output of each kind of release receives the recovery coin's first satoshi,
// and which is the first output that is not OP_RETURN (where Runes and
// similar assets fall when a transaction has no runestone).

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

using namespace qsave_pool_test;

namespace {

struct ReleaseFeeOnlySetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    ReleaseFeeOnlySetup() : BasicTestingSetup(ChainType::REGTEST) { ResetPoolState(); }
};

constexpr int R = 150 + 18;

TestPool Pool()
{
    TestPool pool = PrimaryBackup(2, 3, 6, 20, 3);
    pool.control.veto_fix = VetoFix::LAPSE_UNLESS_CONFIRMED;
    pool.control.veto_confirm_blocks = 10;
    pool.control.owner_beats_pending = 1;
    return pool;
}

using FeeInput = std::pair<COutPoint, CTxOut>;
FeeInput FeeCoin(uint8_t tag, CAmount value)
{
    return {COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(0xE0 ^ tag)}), 0},
            CTxOut{value, CScript() << OP_0 << Bytes(20, tag)}};
}

//! The two release checks as verify.cpp calls them once it has held the last
//! `n_fee_only` inputs to the rules of an ordinary spend, then Phase B for
//! the release. `coins`: every input's coin, in input order.
std::string RunRelease(const QSAVEProductionProfile& profile, const CMutableTransaction& mtx, const std::vector<SpentCoin>& coins,
                       int height, size_t n_fee_only, std::string* debug = nullptr)
{
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    for (const SpentCoin& c : coins) view.AddCoin(c.outpoint, Coin{c.txout, static_cast<int>(c.height), false}, false);
    const CTransaction tx{mtx};
    std::optional<CTransaction> proof;
    const auto it = PairProofs().find(tx.GetHash());
    if (it != PairProofs().end()) proof.emplace(it->second);
    CarriedRecords carried;
    const char* reason = nullptr;
    if (!ReadCarriedRecords(tx, proof ? &*proof : nullptr, profile, carried, reason)) return reason;
    // The recovery inputs, as verify.cpp finds them: the inputs that spend a
    // template output (here: the coins whose script is a P2WSH).
    std::vector<uint32_t> release_inputs;
    for (uint32_t i = 0; i < tx.vin.size(); ++i) {
        if (coins[i].txout.scriptPubKey.IsPayToWitnessScriptHash()) release_inputs.push_back(i);
    }
    TxValidationState state;
    std::optional<PendingRecovery> pending;
    int64_t cost = 0;
    const bool owner = std::any_of(carried.records.begin(), carried.records.end(),
                                   [](const RecoveryCarrierPayload& p) { return p.kind == RecordKind::RELEASE; });
    const bool ok = owner
        ? CheckRecoveryReleaseStructure(tx, view, height, profile, release_inputs, carried.records, carried.record_vouts, state, pending, cost,
                                        proof ? &*proof : nullptr, nullptr, n_fee_only)
        : CheckRecoveryGovernanceRelease(tx, view, height, profile, release_inputs, carried.records, carried.record_vouts, state, pending, cost,
                                         proof ? &*proof : nullptr, &TestPoolState(), n_fee_only);
    if (!ok) {
        if (debug) *debug = state.GetDebugMessage();
        return state.GetRejectReason();
    }
    PendingVerify job;
    for (const SpentCoin& c : coins) job.spent_by_input.push_back(c.txout);
    job.recovery_items = std::move(pending);
    job.has_normal_qsave_job = false;
    TxValidationState b_state;
    if (!VerifyQSAVEProofs(job, tx, profile, GetGlobalQSAVEVerifierRegistry(), b_state)) {
        if (debug) *debug = b_state.GetDebugMessage();
        return b_state.GetRejectReason();
    }
    return "";
}

SpentCoin AsSpent(const FeeInput& f) { return SpentCoin{f.first, f.second, 100}; }

//! Whether input 0's script (the classical lock of the recovery output) is
//! satisfied under the flags of a block. `coins`: every input's coin.
bool RecoveryInputScriptAccepts(const CMutableTransaction& mtx, const std::vector<SpentCoin>& coins)
{
    const CTransaction tx{mtx};
    std::vector<CTxOut> spent;
    for (const SpentCoin& c : coins) spent.push_back(c.txout);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, true);
    ScriptError err;
    return VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, &tx.vin[0].scriptWitness,
                        SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_NULLDUMMY |
                            SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_TAPROOT,
                        GenericTransactionSignatureChecker<CTransaction>(&tx, 0, spent[0].nValue, txdata, MissingDataBehavior::FAIL), &err);
}

//! First in, first out: the output that receives the satoshi at `offset` of
//! input 0, or -1 when it is fee.
int OutputOfSatoshi(const CMutableTransaction& tx, CAmount offset)
{
    CAmount taken = 0;
    for (size_t v = 0; v < tx.vout.size(); ++v) {
        if (offset < taken + tx.vout[v].nValue) return static_cast<int>(v);
        taken += tx.vout[v].nValue;
    }
    return -1;
}
//! The first output that is not OP_RETURN (where an asset with no explicit
//! destination falls), or -1.
int FirstNonOpReturn(const CMutableTransaction& tx)
{
    for (size_t v = 0; v < tx.vout.size(); ++v) {
        if (tx.vout[v].scriptPubKey.empty() || tx.vout[v].scriptPubKey[0] != OP_RETURN) return static_cast<int>(v);
    }
    return -1;
}

int64_t FeeCap(const QSAVERecoveryProfile& rec, const CMutableTransaction& tx)
{
    const auto it = PairProofs().find(tx.GetHash());
    const int64_t weight = GetTransactionWeight(CTransaction{tx}) + (it != PairProofs().end() ? GetTransactionWeight(CTransaction{it->second}) : 0);
    return std::min<int64_t>(rec.maximum_recovery_absolute_fee, (weight * rec.maximum_recovery_fee_rate + 999) / 1000);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_release_fee_only_tests, ReleaseFeeOnlySetup)

// The owner's route: a recovery output of ONE satoshi (the smallest the first-satoshi rule
// allows) leaves whole, and a fee-only input pays the fee.
BOOST_AUTO_TEST_CASE(owner_release_of_one_satoshi_with_a_fee_only_input)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const CScript destination = CScript() << OP_0 << Bytes(20, 0x99);
    const int height = 150 + static_cast<int>(rec.rapid_recovery_delay_blocks);
    const HeldCoin coin = MakeHeldCoin(profile, 1, /*amount=*/1);
    const FeeInput fee_coin = FeeCoin(1, 3'000);

    const CMutableTransaction tx = BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, destination, /*fee=*/0, false, {fee_coin});
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 2U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, 1);
    BOOST_REQUIRE_LE(3'000, FeeCap(rec, tx));
    std::string debug;
    BOOST_CHECK_MESSAGE(RunRelease(profile, tx, {Spent(coin), AsSpent(fee_coin)}, height, 1, &debug) == "", debug);
    // The satoshi is in the destination, which is the first output that is not OP_RETURN.
    BOOST_CHECK_EQUAL(OutputOfSatoshi(tx, 0), 0);
    BOOST_CHECK_EQUAL(FirstNonOpReturn(tx), 0);

    // The same transaction with its second input not counted as fee-only
    // (no factor claims it): a release has recovery inputs only.
    BOOST_CHECK_EQUAL(RunRelease(profile, tx, {Spent(coin), AsSpent(fee_coin)}, height, 0), errors::MALFORMED_QSAVE_RELEASE_WITNESS);
    // Without the fee-only input the release is what it was.
    const CMutableTransaction plain = BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, destination, 0);
    BOOST_CHECK_EQUAL(RunRelease(profile, plain, {Spent(coin)}, height, 0), "");
    BOOST_CHECK_EQUAL(RunPool(profile, plain, {Spent(coin)}, height), "");

    // The owner's factor signs the fee-only input: another coin in its place
    // (same value, same script) changes the exact-transaction digest.
    {
        CMutableTransaction swapped = tx;
        const FeeInput other = FeeCoin(2, 3'000);
        swapped.vin[1].prevout = other.first;
        PairProofs()[swapped.GetHash()] = MakePairProof(profile, swapped, {});
        PairProofs()[swapped.GetHash()].vin[0].scriptWitness.stack = PairProofs().at(tx.GetHash()).vin[0].scriptWitness.stack;
        BOOST_CHECK_EQUAL(RunRelease(profile, swapped, {Spent(coin), AsSpent(other)}, height, 1), errors::QSAVE_RELEASE_PROOF_INVALID);
    }
    // The fee of the whole transaction is inside the caps: a fee-only coin
    // one satoshi above the cap is refused, one at the cap accepted.
    {
        const int64_t cap = FeeCap(rec, tx);
        for (const int64_t value : {cap, cap + 1}) {
            const FeeInput big = FeeCoin(3, value);
            const CMutableTransaction t = BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, destination, 0, false, {big});
            BOOST_REQUIRE_EQUAL(FeeCap(rec, t), cap); // same weight
            BOOST_CHECK_EQUAL(RunRelease(profile, t, {Spent(coin), AsSpent(big)}, height, 1), value <= cap ? "" : errors::QSAVE_RECOVERY_FEE_EXCEEDED);
        }
    }
    // No value of a fee-only input reaches an output: the destination holds
    // at most the recovery coin.
    {
        CMutableTransaction more = tx;
        more.vout[0].nValue = 2;
        PairProofs()[more.GetHash()] = PairProofs().at(tx.GetHash());
        PairProofs()[more.GetHash()].vin[0].prevout = COutPoint{more.GetHash(), static_cast<uint32_t>(more.vout.size() - 1)};
        BOOST_CHECK_EQUAL(RunRelease(profile, more, {Spent(coin), AsSpent(fee_coin)}, height, 1), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    // The caps on what the RECOVERY coin pays are what they were: a coin of
    // 300,000 that keeps 100,000 pays 200,000, above the absolute cap, with
    // or without a fee-only input beside it.
    {
        const HeldCoin rich = MakeHeldCoin(profile, 4, 300'000);
        const CMutableTransaction leak = BuildOwnerRelease(profile, rich, {rich.source}, rich.nonce, destination, /*fee=*/200'000, false, {fee_coin});
        BOOST_CHECK_EQUAL(RunRelease(profile, leak, {Spent(rich), AsSpent(fee_coin)}, height, 1), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
        const CMutableTransaction alone = BuildOwnerRelease(profile, rich, {rich.source}, rich.nonce, destination, 200'000);
        BOOST_CHECK_EQUAL(RunRelease(profile, alone, {Spent(rich)}, height, 0), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
}

// The pool's route, with real SLH-DSA-SHA2-128s signatures.
BOOST_AUTO_TEST_CASE(pool_release_with_a_fee_only_input)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const FeeInput fee_coin = FeeCoin(1, 20'000);
    std::string debug;

    // Two satoshis, the smallest output of which a claimant can be paid one
    // at evidence class 3 (90% provisional, rounded down): the claimant one,
    // the reserve one, nothing of the coin as fee.
    const HeldCoin two = MakeHeldCoin(profile, 1, 2);
    ReleaseSpec spec;
    spec.claimant_amount = 1;
    spec.destination_amount = 1; // the completion pays no fee
    spec.reserve_amount = 1;
    spec.fee_only = {fee_coin};
    const BuiltRelease release = BuildRelease(profile, pool, two, spec);
    BOOST_REQUIRE_EQUAL(release.tx.vin.size(), 2U);
    BOOST_REQUIRE_LE(20'000, FeeCap(rec, release.tx));
    BOOST_CHECK_MESSAGE(RunRelease(profile, release.tx, {Spent(two), AsSpent(fee_coin)}, R, 1, &debug) == "", debug);
    BOOST_CHECK(RecoveryInputScriptAccepts(release.tx, {Spent(two), AsSpent(fee_coin)})); // the classical lock of input 0
    BOOST_CHECK_EQUAL(release.tx.vout[0].nValue, 2);      // the pending output holds both satoshis
    // Not counted as fee-only: refused. Without it: the release as it was.
    BOOST_CHECK_EQUAL(RunRelease(profile, release.tx, {Spent(two), AsSpent(fee_coin)}, R, 0), errors::QSAVE_CLAIM_CERTIFICATE_INVALID);
    ReleaseSpec plain_spec = spec;
    plain_spec.fee_only.clear();
    const BuiltRelease plain = BuildRelease(profile, pool, two, plain_spec);
    BOOST_CHECK_EQUAL(RunPool(profile, plain.tx, {Spent(two)}, R), "");
    BOOST_CHECK_EQUAL(RunRelease(profile, plain.tx, {Spent(two)}, R, 0), "");
    // The completion, by anyone: the claimant's satoshi first, then the reserve's.
    const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
    const CMutableTransaction done = BuildCompletion(profile, {pending}, {spec.destination});
    BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(pending)}, R + 6), "");
    BOOST_CHECK_EQUAL(done.vout[0].nValue, 1);
    BOOST_CHECK_EQUAL(done.vout[1].nValue, 1);
    BOOST_CHECK_EQUAL(OutputOfSatoshi(done, 0), 0);
    BOOST_CHECK_EQUAL(FirstNonOpReturn(done), 0);

    // The keyholders sign the fee-only input: another coin in its place,
    // classical signatures made again, the old Profile S signatures.
    {
        ReleaseSpec forged = spec;
        forged.fee_only = {FeeCoin(2, 20'000)};
        forged.reuse_auth = release.auth;
        const BuiltRelease f = BuildRelease(profile, pool, two, forged);
        BOOST_CHECK(RecoveryInputScriptAccepts(f.tx, {Spent(two), AsSpent(forged.fee_only[0])}));
        BOOST_CHECK_EQUAL(RunRelease(profile, f.tx, {Spent(two), AsSpent(forged.fee_only[0])}, R, 1), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
    }
    // The whole fee inside the caps.
    {
        const int64_t cap = FeeCap(rec, release.tx);
        ReleaseSpec big = spec;
        big.fee_only = {FeeCoin(3, cap + 1)};
        const BuiltRelease b = BuildRelease(profile, pool, two, big);
        BOOST_CHECK_EQUAL(RunRelease(profile, b.tx, {Spent(two), AsSpent(big.fee_only[0])}, R, 1), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    // Several claimants and a fee-only input.
    {
        const HeldCoin coin = MakeHeldCoin(profile, 5, 10'000'000);
        ReleaseSpec list;
        list.reserve_amount = 1'000'000;
        list.claimant_amount = 9'000'000;
        list.destinations = {{5'000'000, CScript() << OP_0 << Bytes(20, 0xA1)}, {4'000'000, CScript() << OP_0 << Bytes(20, 0xB2)}};
        list.fee_only = {fee_coin};
        const BuiltRelease r = BuildRelease(profile, pool, coin, list);
        BOOST_CHECK_MESSAGE(RunRelease(profile, r.tx, {Spent(coin), AsSpent(fee_coin)}, R, 1, &debug) == "", debug);
        BOOST_CHECK_EQUAL(r.tx.vout[0].nValue, 10'000'000); // nothing of the coin is fee
    }
    // A fee-only input BEFORE the recovery input is no release at all: the
    // recovery input is then not input 0.
    {
        CMutableTransaction swapped = release.tx;
        std::swap(swapped.vin[0], swapped.vin[1]);
        PairProofs()[swapped.GetHash()] = MakePairProof(profile, swapped, {});
        PairProofs()[swapped.GetHash()].vin[0].scriptWitness.stack = PairProofs().at(release.tx.GetHash()).vin[0].scriptWitness.stack;
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        view.AddCoin(two.outpoint, Coin{two.txout, 150, false}, false);
        view.AddCoin(fee_coin.first, Coin{fee_coin.second, 100, false}, false);
        const CTransaction tx{swapped};
        const CTransaction proof{PairProofs().at(swapped.GetHash())};
        CarriedRecords carried;
        const char* reason = nullptr;
        BOOST_REQUIRE(ReadCarriedRecords(tx, &proof, profile, carried, reason));
        TxValidationState state;
        std::optional<PendingRecovery> pending_out;
        int64_t cost = 0;
        BOOST_CHECK(!CheckRecoveryGovernanceRelease(tx, view, R, profile, {1}, carried.records, carried.record_vouts, state, pending_out, cost,
                                                    &proof, &TestPoolState(), 1));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), errors::MALFORMED_QSAVE_RELEASE_WITNESS);
    }
}

// The record reader, with what may follow the records. Found by the PSBT
// completion gate's test: a reader that only asks "does this witness read as
// a release's?" must not be told yes for a witness of other bytes.
BOOST_AUTO_TEST_CASE(what_follows_the_records_is_a_canonical_bundle_or_nothing)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const HeldCoin coin = MakeHeldCoin(profile, 1, 100'000);
    const BuiltRelease release = BuildRelease(profile, pool, coin);
    const CTransaction tx{release.tx};
    const CMutableTransaction good = PairProofs().at(release.tx.GetHash());
    const std::vector<Bytes> records = good.vin[0].scriptWitness.stack;
    auto reads = [&](std::vector<Bytes> stack, std::string* why = nullptr) {
        CMutableTransaction proof = good;
        proof.vin[0].scriptWitness.stack = std::move(stack);
        CarriedRecords carried;
        const char* reason = nullptr;
        const CTransaction proof_tx{proof};
        const bool ok = ReadCarriedRecords(tx, &proof_tx, profile, carried, reason);
        if (why != nullptr) *why = ok ? "" : reason;
        return ok;
    };
    BOOST_CHECK(reads(records));
    std::string why;
    // Bytes that are neither a record nor a chunk: alone, and after the records.
    BOOST_CHECK(!reads({Bytes(40, 0x5a)}, &why));
    BOOST_CHECK(!reads({records[0], Bytes(40, 0x5a)}, &why));
    BOOST_CHECK(!reads({records[0], Bytes{}}, &why));
    // A record after a non-record item is not a record item.
    BOOST_CHECK(!reads({Bytes(40, 0x5a), records[0]}, &why));
    // A chunk-shaped item that is not a whole canonical bundle run (its index is not 0).
    {
        qsave_spend_chunk chunk;
        chunk.magic = profile.spend_magic;
        chunk.chunk_index = 1;
        chunk.chunk_role = ChunkRole::BINDING_DATA;
        chunk.chunk_count = 2;
        chunk.chunk_payload.assign(10, 0x01);
        chunk.chunk_payload_length = 10;
        Bytes item;
        VectorWriter w{item, 0};
        w << chunk;
        BOOST_CHECK(!reads({records[0], item}, &why));
        BOOST_CHECK_EQUAL(why, errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
    }
    (void)rec;
}

// Where the first satoshi and the default of an asset go, in each release
// the builders make. Arithmetic on the transactions; no indexer.
BOOST_AUTO_TEST_CASE(first_satoshi_and_first_output_of_each_release)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const CScript destination = CScript() << OP_0 << Bytes(20, 0x99);
    const HeldCoin coin = MakeHeldCoin(profile, 1, 100'000);

    // Owner release: output 0 is the destination.
    {
        const CMutableTransaction tx = BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, destination);
        BOOST_CHECK(tx.vout[0].scriptPubKey == destination);
        BOOST_CHECK_EQUAL(OutputOfSatoshi(tx, 0), 0);
        BOOST_CHECK_EQUAL(FirstNonOpReturn(tx), 0);
        BOOST_CHECK_EQUAL(OutputOfSatoshi(tx, 100'000 - 1), -1); // the last satoshis are the fee
    }
    // Pool release at a level that pays at once (the draft structure): the
    // destination first, then the reserve.
    {
        const TestPool draft = DraftStructure();
        const QSAVEProductionProfile p = ProfileFor(draft, 1, 100, true);
        const HeldCoin c = MakeHeldCoin(p, 2, 100'000);
        const BuiltRelease r = BuildRelease(p, draft, c);
        BOOST_REQUIRE_EQUAL(RunPool(p, r.tx, {Spent(c)}, R), "");
        BOOST_CHECK(r.tx.vout[0].scriptPubKey == ReleaseSpec{}.destination);
        BOOST_CHECK(r.tx.vout[1].scriptPubKey == RecoveryScriptPubKey(BuildRecoveryWitnessScript(r.reserve_meta, *p.recovery)));
        BOOST_CHECK_EQUAL(OutputOfSatoshi(r.tx, 0), 0);          // the destination
        BOOST_CHECK_EQUAL(FirstNonOpReturn(r.tx), 0);
        BOOST_CHECK_EQUAL(OutputOfSatoshi(r.tx, 89'000), 1);     // the reserve holds satoshis 89,000 to 98,999
        // Several claimants, paid at once: the FIRST-listed claimant has the
        // first satoshi and is the first output; the reserve is last.
        ReleaseSpec list;
        list.destinations = {{50'000, CScript() << OP_0 << Bytes(20, 0xA1)}, {39'000, CScript() << OP_0 << Bytes(20, 0xB2)}};
        const HeldCoin c2 = MakeHeldCoin(p, 3, 100'000);
        const BuiltRelease rl = BuildRelease(p, draft, c2, list);
        BOOST_REQUIRE_EQUAL(RunPool(p, rl.tx, {Spent(c2)}, R), "");
        BOOST_CHECK(rl.tx.vout[0].scriptPubKey == list.destinations[0].second);
        BOOST_CHECK_EQUAL(OutputOfSatoshi(rl.tx, 0), 0);
        BOOST_CHECK_EQUAL(FirstNonOpReturn(rl.tx), 0);
        BOOST_CHECK_EQUAL(OutputOfSatoshi(rl.tx, 50'000), 1);    // the second claimant
        BOOST_CHECK_EQUAL(OutputOfSatoshi(rl.tx, 89'000), 2);    // the reserve
    }
    // Pool release at a level with a delay: the pending output holds every
    // satoshi; the completion pays the destination first, then the reserve.
    {
        const BuiltRelease r = BuildRelease(profile, pool, coin);
        BOOST_REQUIRE_EQUAL(RunPool(profile, r.tx, {Spent(coin)}, R), "");
        BOOST_CHECK_EQUAL(OutputOfSatoshi(r.tx, 0), 0);
        BOOST_CHECK_EQUAL(FirstNonOpReturn(r.tx), 0);
        BOOST_CHECK(r.tx.vout[0].scriptPubKey == RecoveryScriptPubKey(BuildRecoveryWitnessScript(r.first_output_meta, rec)));
        const TemplateCoin pending = CoinFromOutput(profile, r.tx, 0, r.first_output_meta, R);
        const CMutableTransaction done = BuildCompletion(profile, {pending}, {ReleaseSpec{}.destination});
        BOOST_REQUIRE_EQUAL(RunPool(profile, done, {Spent(pending)}, R + 6), "");
        BOOST_CHECK(done.vout[0].scriptPubKey == ReleaseSpec{}.destination);
        BOOST_CHECK_EQUAL(OutputOfSatoshi(done, 0), 0);
        BOOST_CHECK_EQUAL(FirstNonOpReturn(done), 0);
    }
    // An edge case, recorded as arithmetic: a recovery output so small that the
    // provisional share rounds to zero. One satoshi at evidence class 3: the
    // claimant's amount is 0 and the reserve takes the satoshi. The release
    // is valid; the first satoshi is in the RESERVE (the pending output, then
    // the reserve output of the completion), while the first output that is
    // not OP_RETURN is still the destination, with value zero.
    {
        const TestPool draft = DraftStructure();
        const QSAVEProductionProfile p = ProfileFor(draft, 1, 100, true);
        const HeldCoin one = MakeHeldCoin(p, 4, 1);
        ReleaseSpec spec;
        spec.claimant_amount = 0;
        spec.destination_amount = 0;
        spec.reserve_amount = 1;
        const BuiltRelease r = BuildRelease(p, draft, one, spec);
        const std::string result = RunPool(p, r.tx, {Spent(one)}, R);
        BOOST_TEST_MESSAGE("R68_FINDING one-satoshi output, pool release at once, claimant 0 reserve 1: \"" << result << "\"; first satoshi in output "
                           << OutputOfSatoshi(r.tx, 0) << ", first non-OP_RETURN output " << FirstNonOpReturn(r.tx));
        BOOST_CHECK_EQUAL(result, "");
        BOOST_CHECK_EQUAL(OutputOfSatoshi(r.tx, 0), 1);
        BOOST_CHECK_EQUAL(FirstNonOpReturn(r.tx), 0);
        // A claimant amount of one is above the provisional share of one satoshi.
        ReleaseSpec want;
        want.claimant_amount = 1;
        want.destination_amount = 1;
        want.reserve_amount = 0;
        const BuiltRelease w = BuildRelease(p, draft, one, want);
        BOOST_CHECK_EQUAL(RunPool(p, w.tx, {Spent(one)}, R), errors::QSAVE_CLAIM_CERTIFICATE_INVALID);
    }
}

// Our OP_RETURN outputs against other protocols' markers (the design note
// NO_TOKEN_LOST_DESIGN.md, section 4), read from the bytes the node makes.
BOOST_AUTO_TEST_CASE(carriers_do_not_begin_with_another_protocols_marker)
{
    const TestPool pool = Pool();
    for (const bool pair : {false, true}) {
        const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, pair);
        const QSAVERecoveryProfile& rec = *profile.recovery;
        std::vector<CScript> ours;
        // Record carriers of every kind, at several sizes (one chunk, a full
        // chunk, several chunks).
        for (uint8_t kind = 1; kind <= 8; ++kind) {
            for (const size_t bytes : {size_t{1}, size_t{50}, size_t{58}, size_t{400}, size_t{401}, size_t{3'200}}) {
                for (const auto& s : BuildRecoveryCarrierScripts(rec.recovery_magic, static_cast<RecordKind>(kind), Bytes(bytes, 0x5d),
                                                                 RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES)) {
                    ours.emplace_back(s.begin(), s.end());
                }
            }
        }
        if (pair) ours.push_back(profile.pair->proof_output_script);
        BOOST_REQUIRE(!ours.empty());
        const Bytes counterparty{'C', 'N', 'T', 'R', 'P', 'R', 'T', 'Y'};
        const Bytes omni{0x6f, 0x6d, 0x6e, 0x69};
        const Bytes stamp{'s', 't', 'a', 'm', 'p', ':'};
        for (const CScript& spk : ours) {
            BOOST_REQUIRE(spk.size() >= 2 && spk[0] == OP_RETURN);
            // A runestone begins OP_RETURN OP_13. Ours continue with a data
            // push opcode (a direct push, or OP_PUSHDATA1/2), never OP_13.
            BOOST_CHECK(spk[1] != OP_13);
            BOOST_CHECK(spk[1] <= OP_PUSHDATA2 && spk[1] != OP_0);
            // The pushed data: one push, to the end of the script.
            CScript::const_iterator it = spk.begin() + 1;
            opcodetype op;
            Bytes data;
            BOOST_REQUIRE(spk.GetOp(it, op, data));
            BOOST_CHECK(it == spk.end());
            const auto begins = [&](const Bytes& prefix) {
                return data.size() >= prefix.size() && std::equal(prefix.begin(), prefix.end(), data.begin());
            };
            BOOST_CHECK(!begins(counterparty)); // the plaintext form (from block 902000)
            BOOST_CHECK(!begins(omni));
            BOOST_CHECK(!begins(stamp));
            // RGB's Opret is exactly OP_RETURN and a push of 32 bytes (34 bytes).
            BOOST_CHECK(!(spk.size() == 34 && spk[1] == 0x20));
        }
        // The proof transaction's output: a push of four bytes. Too short to
        // hold "CNTRPRTY", and an Omni payload needs four bytes after "omni".
        if (pair) {
            CScript::const_iterator it = profile.pair->proof_output_script.begin() + 1;
            opcodetype op;
            Bytes data;
            BOOST_REQUIRE(profile.pair->proof_output_script.GetOp(it, op, data));
            BOOST_CHECK_EQUAL(data.size(), 4U);
            BOOST_CHECK(data != omni);
        }
        // The magics themselves, which begin every record carrier's data.
        BOOST_CHECK(!std::equal(omni.begin(), omni.end(), rec.recovery_magic.begin()));
        BOOST_CHECK(!std::equal(counterparty.begin(), counterparty.end(), rec.recovery_magic.begin()));
        BOOST_CHECK(!std::equal(stamp.begin(), stamp.end(), rec.recovery_magic.begin()));
        BOOST_CHECK(!(profile.spend_magic.size() >= 4 && std::equal(omni.begin(), omni.end(), profile.spend_magic.begin())));
    }
}

BOOST_AUTO_TEST_SUITE_END()
