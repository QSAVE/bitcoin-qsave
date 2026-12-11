// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the pool's Profile S signatures, and the owner's release factor, as
// WITNESS data through the paired proof transaction. PROVISIONAL: the carrier
// is not final; the OP_RETURN carrier stays selectable and is the default.
// Real signatures (SLH-DSA-SHA2-128s is a test choice).

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

using namespace qsave_pool_test;

namespace {

struct PoolPairSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    PoolPairSetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

constexpr int R = 150 + 18;

int64_t PairWeight(const CMutableTransaction& tx)
{
    const auto it = PairProofs().find(tx.GetHash());
    return GetTransactionWeight(CTransaction{tx}) + (it == PairProofs().end() ? 0 : GetTransactionWeight(CTransaction{it->second}));
}

std::string RunWithProof(const QSAVEProductionProfile& profile, const CMutableTransaction& mtx, const CMutableTransaction* proof,
                         const std::vector<SpentCoin>& coins, int height, std::string* debug = nullptr)
{
    if (proof != nullptr) {
        PairProofs()[mtx.GetHash()] = *proof;
    } else {
        PairProofs().erase(mtx.GetHash());
    }
    return RunPool(profile, mtx, coins, height, debug);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_pool_pair_tests, PoolPairSetup)

BOOST_AUTO_TEST_CASE(record_witness_has_one_form)
{
    const std::vector<unsigned char> magic(16, 0xa7);
    const std::vector<RecoveryCarrierPayload> records{{RecordKind::POOL_AUTH, Bytes(100, 1)}, {RecordKind::REMOVAL, Bytes(50, 2)}};
    CMutableTransaction proof;
    proof.vin.resize(1);
    proof.vin[0].scriptWitness.stack = BuildPairRecordWitness(magic, records);
    std::vector<RecoveryCarrierPayload> back;
    const char* reason = nullptr;
    BOOST_REQUIRE(ReadPairRecordWitness(CTransaction{proof}, magic, back, reason));
    BOOST_REQUIRE_EQUAL(back.size(), 2U);
    BOOST_CHECK(back[0].payload == records[0].payload && back[1].kind == RecordKind::REMOVAL);
    BOOST_CHECK(IsPairRecordWitness(CTransaction{proof}, magic));
    int refused = 0, tried = 0;
    const auto refuse = [&](const std::vector<Bytes>& stack, const char* what) {
        CMutableTransaction p;
        p.vin.resize(1);
        p.vin[0].scriptWitness.stack = stack;
        ++tried;
        const bool ok = ReadPairRecordWitness(CTransaction{p}, magic, back, reason);
        BOOST_CHECK_MESSAGE(!ok, what);
        if (!ok) ++refused;
    };
    const std::vector<Bytes> good = proof.vin[0].scriptWitness.stack;
    refuse({}, "empty");
    refuse({good[1], good[0]}, "kinds out of order");
    refuse({good[0], good[0]}, "one kind twice");
    { auto s = good; s[0][16] = static_cast<unsigned char>(RecordKind::CLAIM_CERT); refuse(s, "a kind that travels in outputs"); }
    { auto s = good; s[0][16] = 99; refuse(s, "an unknown kind"); }
    { auto s = good; s[0][0] ^= 1; refuse(s, "another magic"); }
    { auto s = good; s[0].resize(17); refuse(s, "an empty payload"); }
    { auto s = good; s.push_back(Bytes{}); refuse(s, "an empty item after the records"); }
    { auto s = good; s.push_back(good[1]); s.push_back(good[1]); refuse(s, "four items"); }
    BOOST_CHECK_EQUAL(tried, refused);
}

BOOST_AUTO_TEST_CASE(pool_actions_through_the_paired_proof_transaction)
{
    TestPool pool = PrimaryBackup(2, 3, 6, 20, 5);
    pool.control.veto_fix = VetoFix::REMOVAL_BY_OTHERS; // so that a removal certificate can be carried too
    pool.control.min_veto_holders = 3;
    const QSAVEProductionProfile profile = ProfileFor(pool, 1, 100, /*pair_carrier=*/true);
    const QSAVEProductionProfile opreturn_profile = ProfileFor(pool);
    BOOST_REQUIRE(profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX);
    BOOST_CHECK(profile.recovery->conditional_profile_hash != opreturn_profile.recovery->conditional_profile_hash); // the carrier is in the deployment hash
    const HeldCoin coin = MakeHeldCoin(profile, 1);
    std::string debug;

    // ---- Release: signatures in the proof transaction's witness.
    const BuiltRelease release = BuildRelease(profile, pool, coin);
    BOOST_REQUIRE(PairProofs().count(release.tx.GetHash()) == 1);
    const CMutableTransaction proof = PairProofs()[release.tx.GetHash()];
    BOOST_CHECK(ScriptsAccept(release.tx, {Spent(coin)}));
    BOOST_CHECK(release.tx.vout.back().scriptPubKey == profile.pair->carrier_script);
    BOOST_CHECK_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), "");
    {
        const HeldCoin c2 = MakeHeldCoin(opreturn_profile, 1);
        const BuiltRelease r2 = BuildRelease(opreturn_profile, pool, c2);
        BOOST_TEST_MESSAGE("release, 2 signatures: " << GetTransactionWeight(CTransaction{release.tx}) << " + proof transaction "
                           << GetTransactionWeight(CTransaction{proof}) << " = " << PairWeight(release.tx)
                           << " weight units as witness; " << GetTransactionWeight(CTransaction{r2.tx}) << " in OP_RETURN outputs");
    }
    // Without its proof transaction; with another release's; with the records in outputs.
    BOOST_CHECK_EQUAL(RunWithProof(profile, release.tx, nullptr, {Spent(coin)}, R), errors::QSAVE_PAIR_PROOF_TX_MISSING);
    {
        const HeldCoin other = MakeHeldCoin(profile, 2);
        const BuiltRelease r = BuildRelease(profile, pool, other);
        const CMutableTransaction other_proof = PairProofs()[r.tx.GetHash()];
        BOOST_CHECK_EQUAL(RunWithProof(profile, release.tx, &other_proof, {Spent(coin)}, R), errors::QSAVE_PAIR_PROOF_TX_SHAPE);
        // the other release's signatures in a proof transaction shaped for this one
        CMutableTransaction grafted = proof;
        grafted.vin[0].scriptWitness = other_proof.vin[0].scriptWitness;
        BOOST_CHECK_EQUAL(RunWithProof(profile, release.tx, &grafted, {Spent(coin)}, R), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
    }
    {
        CMutableTransaction flipped = proof; // one bit of one signature
        flipped.vin[0].scriptWitness.stack[0].back() ^= 0x01;
        BOOST_CHECK_EQUAL(RunWithProof(profile, release.tx, &flipped, {Spent(coin)}, R, &debug), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
        BOOST_CHECK_EQUAL(debug, "pool-auth-signature");
        CMutableTransaction extra = proof; // a second item of the same kind
        extra.vin[0].scriptWitness.stack.push_back(extra.vin[0].scriptWitness.stack[0]);
        BOOST_CHECK_EQUAL(RunWithProof(profile, release.tx, &extra, {Spent(coin)}, R), errors::QSAVE_PAIR_WITNESS_NONCANONICAL);
        CMutableTransaction shaped = proof; // not the fixed shape
        shaped.nLockTime = 1;
        BOOST_CHECK_EQUAL(RunWithProof(profile, release.tx, &shaped, {Spent(coin)}, R), errors::QSAVE_PAIR_PROOF_TX_SHAPE);
        PairProofs()[release.tx.GetHash()] = proof;
    }
    {
        // Under the witness carrier the authorization may not be in outputs.
        ReleaseSpec s;
        s.omit_auth = true;
        s.after_pq = [&](CMutableTransaction& tx) {
            for (const auto& sc : BuildRecoveryCarrierScripts(profile.recovery->recovery_magic, RecordKind::POOL_AUTH, EncodePoolAuth(release.auth), 400)) {
                tx.vout.emplace_back(0, CScript(sc.begin(), sc.end()));
            }
        };
        BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, coin, s).tx, {Spent(coin)}, R), errors::QSAVE_PAIR_OPRETURN_CARRIER);
        // The cracked-key case: classical signatures, a certificate, no carrier output, nothing in any witness.
        ReleaseSpec cracked;
        cracked.omit_auth = true;
        const BuiltRelease t = BuildRelease(profile, pool, coin, cracked);
        BOOST_CHECK(ScriptsAccept(t.tx, {Spent(coin)}));
        BOOST_CHECK_EQUAL(RunPool(profile, t.tx, {Spent(coin)}, R), errors::QSAVE_POOL_AUTH_MISSING);
        // ... and with a carrier output whose proof transaction holds signatures that are noise
        ReleaseSpec noise;
        PoolAuth junk = release.auth;
        for (PoolAuthSignature& sig : junk.signatures) std::fill(sig.signature.begin(), sig.signature.end(), 0x5a);
        noise.reuse_auth = junk;
        const BuiltRelease t2 = BuildRelease(profile, pool, coin, noise);
        BOOST_CHECK(ScriptsAccept(t2.tx, {Spent(coin)}));
        BOOST_CHECK_EQUAL(RunPool(profile, t2.tx, {Spent(coin)}, R), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
    }

    // ---- Veto and completion.
    const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
    const BuiltVeto veto = BuildVeto(profile, pool, {pending});
    BOOST_CHECK(ScriptsAccept(veto.tx, {Spent(pending)}));
    BOOST_CHECK_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, R + 1), "");
    BOOST_TEST_MESSAGE("veto of one pending output, 1 signature: " << GetTransactionWeight(CTransaction{veto.tx}) << " + proof transaction "
                       << (PairWeight(veto.tx) - GetTransactionWeight(CTransaction{veto.tx})) << " = " << PairWeight(veto.tx) << " weight units as witness");
    {
        const CMutableTransaction veto_proof = PairProofs()[veto.tx.GetHash()];
        BOOST_CHECK_EQUAL(RunWithProof(profile, veto.tx, nullptr, {Spent(pending)}, R + 1), errors::QSAVE_PAIR_PROOF_TX_MISSING);
        VetoSpec only_classical;
        only_classical.omit_auth = true;
        const BuiltVeto t = BuildVeto(profile, pool, {pending}, only_classical);
        BOOST_CHECK(ScriptsAccept(t.tx, {Spent(pending)}));
        BOOST_CHECK_EQUAL(RunPool(profile, t.tx, {Spent(pending)}, R + 1), errors::QSAVE_POOL_AUTH_MISSING);
        VetoSpec other_holder;
        other_holder.pq_signer = pool.veto[1];
        BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {pending}, other_holder).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_AUTH_INVALID);
        VetoSpec elsewhere;
        elsewhere.output_override = [](size_t) { return std::optional<CScript>{CScript() << OP_0 << Bytes(20, 0x66)}; };
        BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {pending}, elsewhere).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY);
        // the release's proof transaction witness on the veto
        CMutableTransaction wrong = veto_proof;
        wrong.vin[0].scriptWitness = proof.vin[0].scriptWitness;
        BOOST_CHECK_EQUAL(RunWithProof(profile, veto.tx, &wrong, {Spent(pending)}, R + 1), errors::QSAVE_VETO_AUTH_INVALID);
    }
    {
        // Completion carries nothing: no carrier output, no proof transaction.
        const CMutableTransaction done = BuildCompletion(profile, {pending}, {ReleaseSpec{}.destination});
        BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(pending)}, R + 6), "");
        BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(pending)}, R + 5), errors::QSAVE_RELEASE_TIMELOCK);
        BOOST_TEST_MESSAGE("completion: " << GetTransactionWeight(CTransaction{done}) << " weight units");
        CMutableTransaction with_carrier = done; // a completion made to carry a proof transaction
        with_carrier.vout.emplace_back(0, profile.pair->carrier_script);
        const CMutableTransaction p = MakePairProof(profile, with_carrier, {{RecordKind::POOL_AUTH, EncodePoolAuth(release.auth)}});
        BOOST_CHECK(RunWithProof(profile, with_carrier, &p, {Spent(pending)}, R + 6) != "");
    }

    // ---- A removal certificate (fix A) travels in the same proof transaction.
    {
        ReleaseSpec s;
        s.excluded_veto = 1u << 4;
        s.removals = {MakeRemoval(profile, pool, 4, 5000, {0, 1, 2})};
        const BuiltRelease r = BuildRelease(profile, pool, coin, s);
        BOOST_CHECK_EQUAL(PairProofs()[r.tx.GetHash()].vin[0].scriptWitness.stack.size(), 2U);
        BOOST_CHECK_EQUAL(RunPool(profile, r.tx, {Spent(coin)}, R), "");
        BOOST_TEST_MESSAGE("release with one removal certificate (3 more signatures): " << PairWeight(r.tx) << " weight units as witness");
        ReleaseSpec bad = s;
        bad.removals = {MakeRemoval(profile, pool, 4, 5000, {0, 1})};
        BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, coin, bad).tx, {Spent(coin)}, R), errors::QSAVE_VETO_REMOVAL_INVALID);
    }

    // ---- The owner's release factor as witness data.
    {
        const CScript dest = CScript() << OP_0 << Bytes(20, 0x44);
        const CMutableTransaction own = BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, dest);
        BOOST_REQUIRE(PairProofs().count(own.GetHash()) == 1);
        BOOST_CHECK_EQUAL(RunPool(profile, own, {Spent(coin)}, 150), "");
        const CMutableTransaction own_proof = PairProofs()[own.GetHash()];
        BOOST_CHECK_EQUAL(RunWithProof(profile, own, nullptr, {Spent(coin)}, 150), errors::QSAVE_PAIR_PROOF_TX_MISSING);
        CMutableTransaction bad = own_proof;
        bad.vin[0].scriptWitness.stack[0].back() ^= 1;
        BOOST_CHECK_EQUAL(RunWithProof(profile, own, &bad, {Spent(coin)}, 150), errors::QSAVE_RELEASE_PROOF_INVALID);
        BOOST_CHECK_EQUAL(RunPool(profile, BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, dest, 500, /*bad_artifact=*/true), {Spent(coin)}, 150), errors::QSAVE_RELEASE_PROOF_INVALID);
        // A factor far larger than the 3,200 bytes the OP_RETURN record could hold is carried
        // (it does not verify here: the route 2 double's factor is 64 bytes; the point is the carriage).
        CMutableTransaction big = own_proof;
        big.vin[0].scriptWitness.stack[0].resize(17 + 8167, 0x33);
        BOOST_CHECK_EQUAL(RunWithProof(profile, own, &big, {Spent(coin)}, 150), errors::QSAVE_RELEASE_PROOF_INVALID);
        PairProofs()[own.GetHash()] = own_proof;
        // Under the OP_RETURN carrier the witness kind does not exist.
        const HeldCoin c2 = MakeHeldCoin(opreturn_profile, 1);
        CMutableTransaction old_style = BuildOwnerRelease(opreturn_profile, c2, {c2.source}, c2.nonce, dest);
        BOOST_CHECK_EQUAL(RunPool(opreturn_profile, old_style, {Spent(c2)}, 150), "");
        AppendCarriers(old_style, *opreturn_profile.recovery, RecordKind::RELEASE_ARTIFACT, Bytes(64, 1));
        BOOST_CHECK_EQUAL(RunPool(opreturn_profile, old_style, {Spent(c2)}, 150), errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    }

    // ---- The fee-rate cap counts the proof transaction's weight: the pool
    // transaction pays for both.
    {
        const int64_t tx_weight = GetTransactionWeight(CTransaction{release.tx});
        const int64_t cap_alone = (tx_weight * profile.recovery->maximum_recovery_fee_rate + 999) / 1000;
        const int64_t cap_pair = (PairWeight(release.tx) * profile.recovery->maximum_recovery_fee_rate + 999) / 1000;
        BOOST_TEST_MESSAGE("fee-rate cap: " << cap_alone << " sat from the release alone, " << cap_pair << " sat counting its proof transaction");
        ReleaseSpec s; // a fee above what the release alone would allow, inside what the pair allows
        s.claimant_amount = 100000 - 10000 - (cap_alone + 2000);
        BOOST_REQUIRE(cap_alone + 2000 < cap_pair);
        BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, coin, s).tx, {Spent(coin)}, R), "");
        ReleaseSpec over;
        over.claimant_amount = 100000 - 10000 - (cap_pair + 2000);
        BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, coin, over).tx, {Spent(coin)}, R), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
}

// The other two structures, for their weights and one positive each.
BOOST_AUTO_TEST_CASE(weights_under_both_carriers)
{
    for (const int which : {0, 1, 2}) {
        const TestPool pool = which == 0 ? PrimaryBackup(2, 3, 6, 20, 3) : which == 1 ? PrimaryBackup(3, 5, 6, 20, 3) : DraftStructure();
        const char* const name = which == 0 ? "2 of 3" : which == 1 ? "3 of 5" : "draft, 3 from each of two groups";
        const QSAVEProductionProfile pair = ProfileFor(pool, 1, 100, true);
        const QSAVEProductionProfile outs = ProfileFor(pool);
        const HeldCoin a = MakeHeldCoin(pair, 7), b = MakeHeldCoin(outs, 7);
        const BuiltRelease ra = BuildRelease(pair, pool, a), rb = BuildRelease(outs, pool, b);
        BOOST_CHECK_EQUAL(RunPool(pair, ra.tx, {Spent(a)}, R), "");
        BOOST_CHECK_EQUAL(RunPool(outs, rb.tx, {Spent(b)}, R), "");
        BOOST_TEST_MESSAGE("release, " << name << ": witness " << PairWeight(ra.tx) << " weight units (" << (PairWeight(ra.tx) + 3) / 4
                           << " vB); OP_RETURN " << GetTransactionWeight(CTransaction{rb.tx}) << " (" << (GetTransactionWeight(CTransaction{rb.tx}) + 3) / 4 << " vB)");
        if (pool.control.veto_holders.empty()) continue;
        std::vector<TemplateCoin> pa, pb;
        std::vector<SpentCoin> sa, sb;
        for (uint8_t i = 0; i < 4; ++i) {
            const HeldCoin ca = MakeHeldCoin(pair, 20 + i), cb = MakeHeldCoin(outs, 20 + i);
            const BuiltRelease x = BuildRelease(pair, pool, ca), y = BuildRelease(outs, pool, cb);
            pa.push_back(CoinFromOutput(pair, x.tx, 0, x.first_output_meta, R));
            pb.push_back(CoinFromOutput(outs, y.tx, 0, y.first_output_meta, R));
            sa.push_back(Spent(pa.back()));
            sb.push_back(Spent(pb.back()));
        }
        const BuiltVeto v1a = BuildVeto(pair, pool, {pa[0]}), v1b = BuildVeto(outs, pool, {pb[0]});
        const BuiltVeto v4a = BuildVeto(pair, pool, pa), v4b = BuildVeto(outs, pool, pb);
        BOOST_CHECK_EQUAL(RunPool(pair, v4a.tx, sa, R + 1), "");
        BOOST_CHECK_EQUAL(RunPool(outs, v4b.tx, sb, R + 1), "");
        BOOST_TEST_MESSAGE("veto, " << name << ": one output, witness " << PairWeight(v1a.tx) << " / OP_RETURN " << GetTransactionWeight(CTransaction{v1b.tx})
                           << "; four outputs, witness " << PairWeight(v4a.tx) << " / OP_RETURN " << GetTransactionWeight(CTransaction{v4b.tx}));
    }
}

BOOST_AUTO_TEST_SUITE_END()
