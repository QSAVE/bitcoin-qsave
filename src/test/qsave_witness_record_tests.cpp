// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: a release record or a claim certificate too
// large for its OP_RETURN carriers travels in the witness of the paired proof
// transaction.
//
// Both records hold the source descriptor of the output they release, and the
// descriptor holds the whole scriptPubKey and executed script of the source.
// Eight carriers of 400 bytes hold a record of at most 3,200 bytes, so a
// source of about 3 kB or more had no release route. The mined QSB lock is
// 9,923 bytes.
//
// What is checked here, with real SLH-DSA-SHA2-128s signatures on the pool
// route and the unit-test route double on the owner route:
//   - the size decides where a record travels, so a release has one encoding;
//   - a release that fits its carriers is what it was;
//   - a record in the witness is bound exactly as one in the outputs: every
//     one-bit change of it is refused, a record made for another output is
//     refused, and a release without it is refused;
//   - the ceiling, and the cost charged for the bytes.

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <map>

using namespace qsave_pool_test;

namespace {

struct WitnessRecordSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    WitnessRecordSetup() : BasicTestingSetup(ChainType::REGTEST) { ResetPoolState(); }
};

constexpr int R = 150 + 18; // entry height 150, class-3 challenge period 18
constexpr size_t QSB_LOCK_BYTES = 9'923;

TestPool Pool()
{
    TestPool pool = PrimaryBackup(2, 3, 6, 20, 3);
    pool.control.veto_fix = VetoFix::LAPSE_UNLESS_CONFIRMED;
    pool.control.veto_confirm_blocks = 10;
    pool.control.owner_beats_pending = 1;
    return pool;
}

//! A bare script of `bytes` bytes that matches no template.
SourceDescriptor BareSource(uint8_t salt, size_t bytes, CAmount amount = 100'000)
{
    SourceDescriptor sd;
    sd.input_index = 0;
    sd.outpoint = COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(0x40 ^ salt)}), 0};
    sd.amount = amount;
    sd.base_type = PrevoutScriptType::UNKNOWN_NONSTANDARD;
    sd.classification = RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED;
    sd.executed_path_kind = ExecutedPathKind::MARKER;
    sd.script_pub_key.assign(bytes, 0x51);
    return sd;
}

//! A coin held in recovery whose sources are `sources`.
HeldCoin HeldFrom(const QSAVEProductionProfile& profile, uint8_t salt, const std::vector<SourceDescriptor>& sources, CAmount amount = 100'000)
{
    HeldCoin coin = MakeHeldCoin(profile, salt, amount);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    coin.source = sources[0];
    RecoveryRecord probe;
    probe.network_id = profile.network_id;
    probe.activation_id = profile.activation_id;
    probe.recovery_profile_id = rec.recovery_profile_id;
    probe.recovery_policy_id = rec.recovery_policy_id;
    probe.conditional_profile_hash = rec.conditional_profile_hash;
    probe.source_set_hash = SourceSetHash(sources);
    probe.source_classification_hash = SourceClassificationHash(sources);
    probe.recovery_nonce = coin.nonce;
    coin.meta.recovery_id = ComputeRecoveryId(probe);
    coin.meta.source_set_hash = probe.source_set_hash;
    coin.witness_script = BuildRecoveryWitnessScript(coin.meta, rec);
    coin.txout = CTxOut{amount, RecoveryScriptPubKey(coin.witness_script)};
    return coin;
}

size_t CountRecordOutputs(const CMutableTransaction& tx, const QSAVERecoveryProfile& rec)
{
    size_t n = 0;
    for (const CTxOut& o : tx.vout) n += IsRecoveryCarrierOutput(o, rec.recovery_magic) ? 1 : 0;
    return n;
}

//! The kinds in the witness of the proof transaction filed for `tx`.
std::vector<uint8_t> WitnessKinds(const CMutableTransaction& tx)
{
    std::vector<uint8_t> kinds;
    const auto it = PairProofs().find(tx.GetHash());
    if (it == PairProofs().end()) return kinds;
    for (const Bytes& item : it->second.vin[0].scriptWitness.stack) kinds.push_back(item[16]);
    return kinds;
}

//! Phase A's cost for `tx`, or -1 when Phase A refuses it.
int64_t PhaseACost(const QSAVEProductionProfile& profile, const CMutableTransaction& mtx, const std::vector<SpentCoin>& coins, int height)
{
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    for (const SpentCoin& c : coins) view.AddCoin(c.outpoint, Coin{c.txout, static_cast<int>(c.height), false}, false);
    const CTransaction tx{mtx};
    DeploymentState dep;
    dep.optional_active = true;
    dep.mandatory_active = true;
    TxValidationState state;
    std::optional<PendingVerify> job;
    int64_t cost = 0;
    std::optional<CTransaction> proof;
    const auto it = PairProofs().find(tx.GetHash());
    if (it != PairProofs().end()) proof.emplace(it->second);
    ChainContext chain;
    chain.pool_state = &TestPoolState();
    if (!CheckQSAVEStructureAndCost(tx, view, height, dep, profile, state, job, cost, proof ? &*proof : nullptr, &chain)) return -1;
    return cost;
}

CMutableTransaction ProofWith(const QSAVEProductionProfile& profile, RecordKind kind, size_t payload_bytes)
{
    CMutableTransaction spend;
    spend.vout.emplace_back(0, profile.pair->carrier_script);
    return BuildPairProofTx(spend.GetHash(), 0, *profile.pair,
                            BuildPairRecordWitness(profile.recovery->recovery_magic, {RecoveryCarrierPayload{kind, Bytes(payload_bytes, 0x07)}}));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_witness_record_tests, WitnessRecordSetup)

// The reader of a proof transaction's record witness: a release record or a
// claim certificate is admitted only above what the OP_RETURN carriers hold
// and at most the ceiling. No other kind that lives in outputs is admitted at
// any size.
BOOST_AUTO_TEST_CASE(the_size_decides_where_a_record_travels)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const std::vector<unsigned char>& magic = profile.recovery->recovery_magic;
    BOOST_CHECK_EQUAL(MAX_OUTPUT_RECORD_BYTES, 3'200U);
    BOOST_CHECK_EQUAL(MAX_WITNESS_RECORD_BYTES, 200'000U);
    auto reads = [&](RecordKind kind, size_t bytes) {
        std::vector<RecoveryCarrierPayload> out;
        const char* reason = nullptr;
        const bool ok = ReadPairRecordWitness(CTransaction{ProofWith(profile, kind, bytes)}, magic, out, reason);
        if (!ok) BOOST_CHECK_EQUAL(std::string{reason}, errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
        return ok;
    };
    for (RecordKind kind : {RecordKind::RELEASE, RecordKind::CLAIM_CERT}) {
        BOOST_CHECK(!reads(kind, 1));
        BOOST_CHECK(!reads(kind, MAX_OUTPUT_RECORD_BYTES));      // it fits its carriers: outputs only
        BOOST_CHECK(reads(kind, MAX_OUTPUT_RECORD_BYTES + 1));
        BOOST_CHECK(reads(kind, MAX_WITNESS_RECORD_BYTES));
        BOOST_CHECK(!reads(kind, MAX_WITNESS_RECORD_BYTES + 1)); // above the ceiling
        BOOST_CHECK(IsWitnessCarriedRecord(kind, MAX_OUTPUT_RECORD_BYTES + 1));
        BOOST_CHECK(!IsWitnessCarriedRecord(kind, MAX_OUTPUT_RECORD_BYTES));
        // And the carriers hold exactly what the witness does not take.
        BOOST_CHECK_EQUAL(BuildRecoveryCarrierScripts(magic, kind, Bytes(MAX_OUTPUT_RECORD_BYTES, 1), RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES).size(), 8U);
        BOOST_CHECK(BuildRecoveryCarrierScripts(magic, kind, Bytes(MAX_OUTPUT_RECORD_BYTES + 1, 1), RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES).empty());
    }
    for (RecordKind kind : {RecordKind::ENTRY, RecordKind::FINALITY_CERT, RecordKind::VETO}) {
        BOOST_CHECK(!reads(kind, 3));
        BOOST_CHECK(!reads(kind, MAX_OUTPUT_RECORD_BYTES + 1));
        BOOST_CHECK(!IsWitnessCarriedRecord(kind, MAX_OUTPUT_RECORD_BYTES + 1));
    }
    // The kinds that were always witness data keep their rule (no size test).
    for (RecordKind kind : {RecordKind::POOL_AUTH, RecordKind::REMOVAL, RecordKind::RELEASE_ARTIFACT}) {
        BOOST_CHECK(reads(kind, 1));
        BOOST_CHECK(reads(kind, MAX_WITNESS_RECORD_BYTES + 1));
    }
}

// The pool route on a source of the mined QSB lock's size. The certificate
// is in the witness; the transaction has no record output; the release runs
// through both phases with real signatures, and its completion pays.
BOOST_AUTO_TEST_CASE(pool_release_of_a_large_source)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const HeldCoin coin = HeldFrom(profile, 1, {BareSource(1, QSB_LOCK_BYTES)});

    const BuiltRelease release = BuildRelease(profile, pool, coin, {coin.source}, coin.nonce, ReleaseSpec{});
    const Bytes cert_bytes = EncodeClaimCertificate(release.cert);
    BOOST_CHECK_GT(cert_bytes.size(), MAX_OUTPUT_RECORD_BYTES);
    BOOST_CHECK_EQUAL(CountRecordOutputs(release.tx, rec), 0U);
    BOOST_REQUIRE_EQUAL(release.tx.vout.size(), 2U); // the pending output, the pair's carrier output
    BOOST_CHECK(release.tx.vout.back().scriptPubKey == profile.pair->carrier_script);
    BOOST_CHECK((WitnessKinds(release.tx) == std::vector<uint8_t>{3, 5}));
    std::string debug;
    BOOST_REQUIRE_MESSAGE(RunPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
    BOOST_CHECK(ScriptsAccept(release.tx, {Spent(coin)}));

    // The completion, by anyone, after the delay.
    const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
    const CMutableTransaction done = BuildCompletion(profile, {pending}, {ReleaseSpec{}.destination});
    BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(pending)}, R + 5), errors::QSAVE_RELEASE_TIMELOCK);
    BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(pending)}, R + 6), "");

    // The cost: what a release with its certificate in the outputs is
    // charged, and one unit for each byte of the certificate.
    const HeldCoin small = MakeHeldCoin(profile, 2);
    const BuiltRelease small_release = BuildRelease(profile, pool, small);
    BOOST_CHECK_GT(CountRecordOutputs(small_release.tx, rec), 0U);
    BOOST_CHECK((WitnessKinds(small_release.tx) == std::vector<uint8_t>{5}));
    const int64_t small_cost = PhaseACost(profile, small_release.tx, {Spent(small)}, R);
    const int64_t large_cost = PhaseACost(profile, release.tx, {Spent(coin)}, R);
    BOOST_REQUIRE(small_cost > 0 && large_cost > 0);
    BOOST_CHECK_EQUAL(large_cost - small_cost, static_cast<int64_t>(cert_bytes.size()));
    BOOST_TEST_MESSAGE("R41_WITNESS_RECORD certificate_bytes=" << cert_bytes.size() << " cost_small=" << small_cost
                       << " cost_large=" << large_cost << " release_weight=" << GetTransactionWeight(CTransaction{release.tx})
                       << " proof_weight=" << GetTransactionWeight(CTransaction{PairProofs().at(release.tx.GetHash())}));

    // Under the OP_RETURN carrier there is no witness to carry it: the
    // record has no carriers and the release has no certificate.
    const QSAVEProductionProfile opret = ProfileFor(pool);
    const HeldCoin coin_o = HeldFrom(opret, 1, {BareSource(1, QSB_LOCK_BYTES)});
    const BuiltRelease release_o = BuildRelease(opret, pool, coin_o, {coin_o.source}, coin_o.nonce, ReleaseSpec{});
    BOOST_CHECK(RunPool(opret, release_o.tx, {Spent(coin_o)}, R) != "");
}

// Nothing in a witness-carried certificate can be changed by a third party.
BOOST_AUTO_TEST_CASE(a_witness_carried_certificate_cannot_be_altered_swapped_or_stripped)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const HeldCoin coin = HeldFrom(profile, 1, {BareSource(1, QSB_LOCK_BYTES)});
    const HeldCoin other = HeldFrom(profile, 3, {BareSource(3, QSB_LOCK_BYTES)});
    const BuiltRelease release = BuildRelease(profile, pool, coin, {coin.source}, coin.nonce, ReleaseSpec{});
    const BuiltRelease release_other = BuildRelease(profile, pool, other, {other.source}, other.nonce, ReleaseSpec{});
    BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), "");
    BOOST_REQUIRE_EQUAL(RunPool(profile, release_other.tx, {Spent(other)}, R), "");

    const Txid id = release.tx.GetHash();
    const CMutableTransaction good = PairProofs().at(id);
    const std::vector<Bytes> good_stack = good.vin[0].scriptWitness.stack;
    BOOST_REQUIRE_EQUAL(good_stack.size(), 2U);
    auto run_with = [&](std::vector<Bytes> stack) {
        PairProofs()[id].vin[0].scriptWitness.stack = std::move(stack);
        const std::string reason = RunPool(profile, release.tx, {Spent(coin)}, R);
        PairProofs()[id] = good;
        return reason;
    };

    // Every one-bit change of the certificate, byte by byte.
    std::map<std::string, size_t> reasons;
    const size_t head = 16 + 1; // the magic and the kind
    for (size_t i = head; i < good_stack[0].size(); ++i) {
        std::vector<Bytes> stack = good_stack;
        stack[0][i] ^= static_cast<unsigned char>(1U << (i % 8));
        const std::string reason = run_with(std::move(stack));
        BOOST_REQUIRE_MESSAGE(reason != "", "a certificate with byte " << (i - head) << " changed was accepted");
        ++reasons[reason];
    }
    for (const auto& [reason, count] : reasons) BOOST_TEST_MESSAGE("R41_ALTERED " << reason << " x" << count);
    // Every byte of the source script is held by the source-set hash in the
    // spent output's script.
    BOOST_CHECK_GT(reasons[errors::QSAVE_RELEASE_SOURCE_UNCOVERED], QSB_LOCK_BYTES - 1);
    // No single change reaches the signature check: at a level with a delay
    // every field of the certificate is also fixed by the spent script or by
    // the pending output. What the signatures add is shown by a certificate
    // changed TOGETHER with the outputs it fixes (which takes the classical
    // keys): another claim hash, a pending output to match, fresh classical
    // signatures, and the Profile S signatures of the release above.
    {
        ReleaseSpec forged_spec;
        forged_spec.claim_hash = uint256{0x5d};
        forged_spec.reuse_auth = release.auth;
        const BuiltRelease forged = BuildRelease(profile, pool, coin, {coin.source}, coin.nonce, forged_spec);
        BOOST_CHECK(forged.tx.GetHash() != release.tx.GetHash());
        BOOST_CHECK(ScriptsAccept(forged.tx, {Spent(coin)}));
        BOOST_CHECK_EQUAL(RunPool(profile, forged.tx, {Spent(coin)}, R), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
    }

    // The certificate of another output, with that output's signatures.
    const std::vector<Bytes> other_stack = PairProofs().at(release_other.tx.GetHash()).vin[0].scriptWitness.stack;
    BOOST_CHECK_EQUAL(run_with(other_stack), errors::QSAVE_RELEASE_SOURCE_UNCOVERED);
    // The certificate of another output under this release's signatures.
    BOOST_CHECK_EQUAL(run_with({other_stack[0], good_stack[1]}), errors::QSAVE_RELEASE_SOURCE_UNCOVERED);
    // Stripped: the signatures alone.
    BOOST_CHECK_EQUAL(run_with({good_stack[1]}), errors::QSAVE_RELEASE_RECORD_MISSING);
    // A byte after it: the record decodes in one way.
    {
        std::vector<Bytes> stack = good_stack;
        stack[0].push_back(0x00);
        BOOST_CHECK_EQUAL(run_with(std::move(stack)), errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    }
    // Twice, and after the signatures.
    BOOST_CHECK_EQUAL(run_with({good_stack[0], good_stack[0], good_stack[1]}), errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
    BOOST_CHECK_EQUAL(run_with({good_stack[1], good_stack[0]}), errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
    // Unchanged, it is still accepted.
    BOOST_CHECK_EQUAL(run_with(good_stack), "");

    // A certificate that fits its carriers cannot be moved into the witness:
    // the same certificate and signatures, the carriers taken out.
    const HeldCoin small = MakeHeldCoin(profile, 2);
    const BuiltRelease sr = BuildRelease(profile, pool, small);
    BOOST_REQUIRE_EQUAL(RunPool(profile, sr.tx, {Spent(small)}, R), "");
    CMutableTransaction moved = sr.tx;
    const CTxOut carrier_out = moved.vout.back();
    moved.vout.resize(1);
    moved.vout.push_back(carrier_out);
    std::vector<RecoveryCarrierPayload> records{{RecordKind::CLAIM_CERT, EncodeClaimCertificate(sr.cert)}, {RecordKind::POOL_AUTH, EncodePoolAuth(sr.auth)}};
    PairProofs()[moved.GetHash()] = MakePairProof(profile, moved, records);
    BOOST_CHECK_EQUAL(RunPool(profile, moved, {Spent(small)}, R), errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
    // And one in the outputs with a second copy in the witness.
    PairProofs()[sr.tx.GetHash()] = MakePairProof(profile, sr.tx, records);
    BOOST_CHECK_EQUAL(RunPool(profile, sr.tx, {Spent(small)}, R), errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
}

// The boundary and the ceiling, through the whole rule.
BOOST_AUTO_TEST_CASE(the_boundary_and_the_ceiling)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    // The certificate of a bare source of n bytes is n + a constant.
    const size_t overhead = EncodeClaimCertificate(BuildRelease(profile, pool, HeldFrom(profile, 9, {BareSource(9, 100)}), {BareSource(9, 100)}, uint256{9}, ReleaseSpec{}).cert).size() - 100;
    for (const size_t cert_bytes : {MAX_OUTPUT_RECORD_BYTES, MAX_OUTPUT_RECORD_BYTES + 1}) {
        const SourceDescriptor sd = BareSource(4, cert_bytes - overhead);
        const HeldCoin coin = HeldFrom(profile, 4, {sd});
        const BuiltRelease release = BuildRelease(profile, pool, coin, {sd}, coin.nonce, ReleaseSpec{});
        BOOST_REQUIRE_EQUAL(EncodeClaimCertificate(release.cert).size(), cert_bytes);
        std::string debug;
        BOOST_CHECK_MESSAGE(RunPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
        const bool in_witness = cert_bytes > MAX_OUTPUT_RECORD_BYTES;
        BOOST_CHECK_EQUAL(CountRecordOutputs(release.tx, rec), in_witness ? 0U : 8U);
        BOOST_CHECK((WitnessKinds(release.tx) == (in_witness ? std::vector<uint8_t>{3, 5} : std::vector<uint8_t>{5})));
    }
    // The largest source the descriptor decoder admits: a scriptPubKey of
    // 10,000 bytes and an executed script of 100,000 (a Taproot leaf).
    {
        SourceDescriptor sd = BareSource(5, 34);
        sd.base_type = PrevoutScriptType::P2TR;
        sd.executed_path_kind = ExecutedPathKind::EXTRACTED;
        sd.executed_path.assign(100'000, 0x51);
        const HeldCoin coin = HeldFrom(profile, 5, {sd});
        const BuiltRelease release = BuildRelease(profile, pool, coin, {sd}, coin.nonce, ReleaseSpec{});
        BOOST_CHECK_LT(EncodeClaimCertificate(release.cert).size(), MAX_WITNESS_RECORD_BYTES);
        std::string debug;
        BOOST_CHECK_MESSAGE(RunPool(profile, release.tx, {Spent(coin)}, R, &debug) == "", debug);
        // One byte more of executed script does not decode.
        sd.executed_path.push_back(0x51);
        const HeldCoin over = HeldFrom(profile, 6, {sd});
        const BuiltRelease release_over = BuildRelease(profile, pool, over, {sd}, over.nonce, ReleaseSpec{});
        BOOST_CHECK_EQUAL(RunPool(profile, release_over.tx, {Spent(over)}, R), errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    }
    // Above the ceiling: two sources of 100,000 bytes of executed script each.
    {
        SourceDescriptor a = BareSource(7, 34), b = BareSource(8, 34);
        for (SourceDescriptor* sd : {&a, &b}) {
            sd->base_type = PrevoutScriptType::P2TR;
            sd->executed_path_kind = ExecutedPathKind::EXTRACTED;
            sd->executed_path.assign(100'000, 0x51);
        }
        b.input_index = 1;
        const HeldCoin coin = HeldFrom(profile, 7, {a, b});
        const BuiltRelease release = BuildRelease(profile, pool, coin, {a, b}, coin.nonce, ReleaseSpec{});
        BOOST_CHECK_GT(EncodeClaimCertificate(release.cert).size(), MAX_WITNESS_RECORD_BYTES);
        BOOST_CHECK_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
    }
}

// The owner's route (the unit-test route double in place of a factor). The
// release record is in the witness beside its artifact.
BOOST_AUTO_TEST_CASE(owner_release_of_a_large_source)
{
    const TestPool pool = Pool();
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const CScript destination = CScript() << OP_0 << Bytes(20, 0x99);
    const int height = 150 + static_cast<int>(rec.rapid_recovery_delay_blocks);
    const HeldCoin coin = HeldFrom(profile, 1, {BareSource(1, QSB_LOCK_BYTES)});
    const CMutableTransaction tx = BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, destination);
    BOOST_CHECK_EQUAL(CountRecordOutputs(tx, rec), 0U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2U);
    BOOST_CHECK((WitnessKinds(tx) == std::vector<uint8_t>{2, 8}));
    std::string debug;
    BOOST_REQUIRE_MESSAGE(RunPool(profile, tx, {Spent(coin)}, height, &debug) == "", debug);

    const Txid id = tx.GetHash();
    const CMutableTransaction good = PairProofs().at(id);
    const std::vector<Bytes> good_stack = good.vin[0].scriptWitness.stack;
    auto run_with = [&](std::vector<Bytes> stack) {
        PairProofs()[id].vin[0].scriptWitness.stack = std::move(stack);
        const std::string reason = RunPool(profile, tx, {Spent(coin)}, height);
        PairProofs()[id] = good;
        return reason;
    };
    // Every one-bit change of the record.
    std::map<std::string, size_t> reasons;
    for (size_t i = 17; i < good_stack[0].size(); ++i) {
        std::vector<Bytes> stack = good_stack;
        stack[0][i] ^= static_cast<unsigned char>(1U << (i % 8));
        const std::string reason = run_with(std::move(stack));
        BOOST_REQUIRE_MESSAGE(reason != "", "a release record with byte " << (i - 17) << " changed was accepted");
        ++reasons[reason];
    }
    for (const auto& [reason, count] : reasons) BOOST_TEST_MESSAGE("R41_ALTERED_OWNER " << reason << " x" << count);
    // Stripped; the artifact alone.
    BOOST_CHECK_EQUAL(run_with({good_stack[1]}), errors::QSAVE_RELEASE_RECORD_MISSING);
    // The record without its artifact.
    BOOST_CHECK(run_with({good_stack[0]}) != "");
    // The artifact inside the witness-carried record (a second encoding).
    {
        ReleaseRecord release;
        release.route_number = 2;
        ReleaseItem item;
        item.recovery_nonce = coin.nonce;
        item.sources = {coin.source};
        release.items.push_back(item);
        release.route_artifact.assign(good_stack[1].begin() + 17, good_stack[1].end());
        const Bytes with_artifact = EncodeReleaseRecord(release);
        Bytes item0(good_stack[0].begin(), good_stack[0].begin() + 17);
        item0.insert(item0.end(), with_artifact.begin(), with_artifact.end());
        BOOST_CHECK_EQUAL(run_with({item0}), errors::MALFORMED_QSAVE_RECOVERY_RECORD);
        BOOST_CHECK_EQUAL(run_with({item0, good_stack[1]}), errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    }
    // The record of another output.
    const HeldCoin other = HeldFrom(profile, 3, {BareSource(3, QSB_LOCK_BYTES)});
    const CMutableTransaction tx_other = BuildOwnerRelease(profile, other, {other.source}, other.nonce, destination);
    BOOST_CHECK_EQUAL(run_with(PairProofs().at(tx_other.GetHash()).vin[0].scriptWitness.stack), errors::QSAVE_RELEASE_SOURCE_UNCOVERED);
    BOOST_CHECK_EQUAL(run_with(good_stack), "");

    // A source that fits: the record is in the outputs, as before.
    const HeldCoin small = MakeHeldCoin(profile, 2);
    const CMutableTransaction small_tx = BuildOwnerRelease(profile, small, {small.source}, small.nonce, destination);
    BOOST_CHECK_GT(CountRecordOutputs(small_tx, rec), 0U);
    BOOST_CHECK((WitnessKinds(small_tx) == std::vector<uint8_t>{8}));
    BOOST_CHECK_EQUAL(RunPool(profile, small_tx, {Spent(small)}, height), "");
}

BOOST_AUTO_TEST_SUITE_END()
