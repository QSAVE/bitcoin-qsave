// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the switches of the recovery pool's control structure, and release on
// evidence with its reserve. EVERY switch here is PROVISIONAL and is OFF in the
// default profile:
//   - the captured-veto fix: A (removal by a majority of the other holders)
//     and C (a veto lapses unless a different holder confirms it);
//   - the owner's own factor beating a pending release.
// Each known abuse of these switches is run here, the
// ones the fix stops and the ones it does not.
// Real signatures throughout (SLH-DSA-SHA2-128s is a test choice).

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

using namespace qsave_pool_test;

namespace {

struct PoolSwitchSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    PoolSwitchSetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

constexpr int R = 150 + 18; // entry height 150, class-3 challenge period 18: the release height
constexpr uint32_t DELAY_PRIMARY = 6;
constexpr uint32_t DELAY_BACKUP = 20;

int g_negatives = 0;
void Expect(const std::string& got, const char* want, const std::string& what, const std::string& debug = "", const char* want_debug = nullptr)
{
    ++g_negatives;
    BOOST_CHECK_MESSAGE(got == want, what << ": got \"" << got << "\", expected \"" << want << "\"");
    if (want_debug != nullptr) BOOST_CHECK_MESSAGE(debug == want_debug, what << ": debug \"" << debug << "\", expected \"" << want_debug << "\"");
}

TemplateCoin AsTemplate(const HeldCoin& c)
{
    TemplateCoin t;
    t.outpoint = c.outpoint;
    t.txout = c.txout;
    t.height = c.height;
    t.meta = c.meta;
    t.witness_script = c.witness_script;
    return t;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_pool_switch_tests, PoolSwitchSetup)

// The default: no fix. One veto holder returns every release, as often as it
// is presented. This is the open problem, shown.
BOOST_AUTO_TEST_CASE(no_fix_one_holder_blocks_every_time)
{
    const TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
    BOOST_CHECK(pool.control.veto_fix == VetoFix::NONE);
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const HeldCoin coin = MakeHeldCoin(profile, 1);
    TemplateCoin held = AsTemplate(coin);
    int height = R;
    CAmount claimant = 80000, reserve = 10000;
    for (int round = 0; round < 3; ++round) {
        ReleaseSpec spec;
        spec.level = round % 2; // the primary group, then the backup group, then the primary again
        spec.claimant_amount = claimant;
        spec.reserve_amount = reserve;
        const BuiltRelease release = BuildRelease(profile, pool, held, {coin.source}, coin.nonce, spec);
        BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(held)}, height), "");
        const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, height);
        VetoSpec v;
        v.holder = 2; // the same holder every time
        const BuiltVeto veto = BuildVeto(profile, pool, {pending}, v);
        BOOST_REQUIRE_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, height + 1), "");
        held = CoinFromOutput(profile, veto.tx, 0, veto.output_meta[0], height + 1);
        BOOST_CHECK(held.txout.scriptPubKey == coin.txout.scriptPubKey);
        height += 1 + 18;
        claimant = held.txout.nValue * 8 / 10;
        reserve = held.txout.nValue / 10;
    }
    // Three rounds cost the coin three release fees and three veto fees.
    BOOST_TEST_MESSAGE("no fix: after 3 release-and-veto rounds a 100000 sat coin holds " << held.txout.nValue << " sat");
    BOOST_CHECK(held.txout.nValue < coin.txout.nValue);
    // A removal certificate, or a holder left out, has no meaning without fix A.
    ReleaseSpec spec;
    spec.excluded_veto = 0b100;
    Expect(RunPool(profile, BuildRelease(profile, pool, coin, spec).tx, {Spent(coin)}, R), errors::QSAVE_VETO_REMOVAL_INVALID, "a holder left out with no fix");
    ReleaseSpec spec2;
    spec2.excluded_veto = 0b100;
    spec2.removals = {MakeRemoval(profile, pool, 2, 1000, {0, 1})};
    Expect(RunPool(profile, BuildRelease(profile, pool, coin, spec2).tx, {Spent(coin)}, R), errors::QSAVE_VETO_REMOVAL_INVALID, "a removal certificate with no fix");
}

// Fix A: a majority of the OTHER veto holders removes a holder.
BOOST_AUTO_TEST_CASE(fix_a_removal_by_the_other_holders)
{
    TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, /*n_veto=*/5);
    pool.control.veto_fix = VetoFix::REMOVAL_BY_OTHERS;
    pool.control.min_veto_holders = 3;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const HeldCoin coin = MakeHeldCoin(profile, 2);
    const int before = g_negatives;
    std::string debug;

    // Holder 4 is captured and vetoes. No certificate is needed for that veto to stand.
    const BuiltRelease first = BuildRelease(profile, pool, coin);
    BOOST_REQUIRE_EQUAL(RunPool(profile, first.tx, {Spent(coin)}, R), "");
    const TemplateCoin pending1 = CoinFromOutput(profile, first.tx, 0, first.first_output_meta, R);
    VetoSpec by4;
    by4.holder = 4;
    const BuiltVeto veto1 = BuildVeto(profile, pool, {pending1}, by4);
    BOOST_REQUIRE_EQUAL(RunPool(profile, veto1.tx, {Spent(pending1)}, R + 1), "");
    const TemplateCoin returned = CoinFromOutput(profile, veto1.tx, 0, veto1.output_meta[0], R + 1);

    // Three of the other four holders remove holder 4 (a majority of the others).
    const uint32_t NOT_AFTER = 5000;
    const RemovalCertificate remove4 = MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1, 2});
    // "Releases that holder vetoed can be presented again": the same coin,
    // released again with the certificate. Holder 4's key is not in the
    // pending output, and holder 4 cannot veto it.
    ReleaseSpec again;
    again.claimant_amount = 88000;
    again.reserve_amount = 9900;
    again.excluded_veto = 1u << 4;
    again.removals = {remove4};
    const int R2 = R + 1 + 18;
    const BuiltRelease second = BuildRelease(profile, pool, returned, {coin.source}, coin.nonce, again);
    BOOST_CHECK(ScriptsAccept(second.tx, {Spent(returned)}));
    BOOST_REQUIRE_EQUAL(RunPool(profile, second.tx, {Spent(returned)}, R2), "");
    BOOST_TEST_MESSAGE("fix A: a release carrying one removal certificate of 3 signatures: " << GetTransactionWeight(CTransaction{second.tx})
                       << " weight units, against " << GetTransactionWeight(CTransaction{first.tx}) << " without");
    const TemplateCoin pending2 = CoinFromOutput(profile, second.tx, 0, second.first_output_meta, R2);
    BOOST_CHECK(pending2.txout.scriptPubKey != pending1.txout.scriptPubKey);
    {
        const BuiltVeto t = BuildVeto(profile, pool, {pending2}, by4);
        BOOST_CHECK(!ScriptsAccept(t.tx, {Spent(pending2)})); // not even the classical lock: the key is not in the script
        Expect(RunPool(profile, t.tx, {Spent(pending2)}, R2 + 1), errors::QSAVE_VETO_HOLDER_INVALID, "a veto by the removed holder");
        // ... or the removed holder signing under another holder's seat
        VetoSpec masked;
        masked.holder = 0;
        masked.classical_signer = pool.veto[4];
        masked.pq_signer = pool.veto[4];
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending2}, masked).tx, {Spent(pending2)}, R2 + 1), errors::QSAVE_VETO_AUTH_INVALID, "the removed holder signing under another holder's seat");
    }
    // Every other holder can still veto it, and after the delay it completes.
    for (uint8_t h = 0; h < 4; ++h) {
        VetoSpec v;
        v.holder = h;
        const BuiltVeto t = BuildVeto(profile, pool, {pending2}, v);
        BOOST_CHECK(ScriptsAccept(t.tx, {Spent(pending2)}));
        BOOST_CHECK_EQUAL(RunPool(profile, t.tx, {Spent(pending2)}, R2 + 1), "");
        BOOST_CHECK(t.tx.vout[0].scriptPubKey == coin.txout.scriptPubKey); // back to the same recovery output
    }
    BOOST_CHECK_EQUAL(RunPool(profile, BuildCompletion(profile, {pending2}, {ReleaseSpec{}.destination}), {Spent(pending2)}, R2 + static_cast<int>(DELAY_PRIMARY)), "");
    // A release that does not present the certificate can still be vetoed by holder 4 (as built).
    BOOST_CHECK_EQUAL(RunPool(profile, veto1.tx, {Spent(pending1)}, R + 2), "");

    // ---- What the certificate needs.
    const auto with = [&](uint16_t excluded, std::vector<RemovalCertificate> removals, int height = R) {
        ReleaseSpec s;
        s.excluded_veto = excluded;
        s.removals = std::move(removals);
        debug.clear();
        return RunPool(profile, BuildRelease(profile, pool, coin, s).tx, {Spent(coin)}, height, &debug);
    };
    BOOST_REQUIRE_EQUAL(with(1u << 4, {remove4}), "");
    Expect(with(1u << 4, {}), errors::QSAVE_VETO_REMOVAL_INVALID, "a holder left out, no certificate", debug, "veto holders left out with no removal certificate");
    Expect(with(0, {remove4}), errors::QSAVE_VETO_REMOVAL_INVALID, "a certificate, nobody left out", debug, "removal-set-is-not-the-excluded-set");
    Expect(with(1u << 3, {remove4}), errors::QSAVE_VETO_REMOVAL_INVALID, "a certificate for one holder, another left out", debug, "removal-set-is-not-the-excluded-set");
    Expect(with((1u << 4) | (1u << 3), {remove4}), errors::QSAVE_VETO_REMOVAL_INVALID, "two left out, one certificate", debug, "removal-set-is-not-the-excluded-set");
    Expect(with(1u << 4, {MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1})}), errors::QSAVE_VETO_REMOVAL_INVALID, "two of the other four: not a majority", debug, "removal-below-a-majority-of-the-others");
    Expect(with(1u << 4, {MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1, 4})}), errors::QSAVE_VETO_REMOVAL_INVALID, "the removed holder counted among its own removers", debug, "removal-signer-invalid");
    {   // a signature that is not the stated holder's
        RemovalCertificate forged = MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1, 2});
        forged.signatures[2] = PqSign(rec.control, pool.veto[3], PoolSigner{POOL_ROLE_VETO, 2}, uint256{0x11});
        Expect(with(1u << 4, {forged}), errors::QSAVE_VETO_REMOVAL_INVALID, "holder 3's key under holder 2's name", debug, "pool-auth-key-not-in-profile");
        RemovalCertificate wrong_message = remove4;
        wrong_message.signatures[1] = PqSign(rec.control, pool.veto[1], PoolSigner{POOL_ROLE_VETO, 1}, uint256{0x12});
        Expect(with(1u << 4, {wrong_message}), errors::QSAVE_VETO_REMOVAL_INVALID, "a signature over something else", debug, "removal-signature");
        RemovalCertificate keyholders = MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1, 2}); // keyholders are not veto holders
        keyholders.signatures[0] = PqSign(rec.control, pool.groups[0][0], PoolSigner{POOL_ROLE_VETO, 0},
                                          ComputeRemovalMessage(profile.network_id, profile.activation_id, rec.recovery_profile_hash, 4, rec.control.veto_holders[4].pq_key_hash, NOT_AFTER));
        Expect(with(1u << 4, {keyholders}), errors::QSAVE_VETO_REMOVAL_INVALID, "a keyholder's signature on a removal", debug, "pool-auth-key-not-in-profile");
    }
    // ---- Replay.
    {
        // The certificate for holder 4 presented as a removal of holder 3.
        RemovalCertificate renamed = remove4;
        renamed.holder = 3;
        renamed.signatures.erase(renamed.signatures.begin()); // keep it structurally plausible: signers 1, 2 ...
        renamed.signatures.push_back(remove4.signatures[0]);
        std::sort(renamed.signatures.begin(), renamed.signatures.end(), [](const auto& a, const auto& b) { return a.signer < b.signer; });
        Expect(with(1u << 3, {renamed}), errors::QSAVE_VETO_REMOVAL_INVALID, "holder 4's certificate presented against holder 3", debug, "removal-signature");
        // A certificate signed under another profile (the same people, another structure).
        TestPool other = pool;
        other.control.levels[0].delay_blocks = DELAY_PRIMARY + 1;
        const QSAVEProductionProfile other_profile = ProfileFor(other);
        BOOST_CHECK(other_profile.recovery->recovery_profile_hash != rec.recovery_profile_hash);
        Expect(with(1u << 4, {MakeRemoval(other_profile, other, 4, NOT_AFTER, {0, 1, 2})}), errors::QSAVE_VETO_REMOVAL_INVALID, "a certificate signed under another profile", debug, "removal-signature");
        // After its last valid height.
        const HeldCoin late = MakeHeldCoin(profile, 3, 100000, NOT_AFTER - 18); // its challenge period ends at NOT_AFTER
        ReleaseSpec s;
        s.excluded_veto = 1u << 4;
        s.removals = {remove4};
        const BuiltRelease t = BuildRelease(profile, pool, late, s);
        BOOST_CHECK_EQUAL(RunPool(profile, t.tx, {Spent(late)}, NOT_AFTER), ""); // the last valid height
        Expect(RunPool(profile, t.tx, {Spent(late)}, NOT_AFTER + 1, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "a certificate past its last valid height", debug, "removal-expired");
        // The last valid height changed after signing.
        RemovalCertificate extended = remove4;
        extended.not_after_height = NOT_AFTER + 100000;
        Expect(with(1u << 4, {extended}), errors::QSAVE_VETO_REMOVAL_INVALID, "a certificate with its last valid height moved", debug, "removal-signature");
    }
    // ---- The floor, and removers who are themselves removed.
    {
        // Two removals in one release: each needs three of the four others,
        // none of them removed in the same release. With five holders that
        // leaves three signers, exactly the majority.
        const RemovalCertificate r3 = MakeRemoval(profile, pool, 3, NOT_AFTER, {0, 1, 2});
        BOOST_CHECK_EQUAL(with((1u << 3) | (1u << 4), {r3, remove4}), "");
        const RemovalCertificate r4_by_3 = MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1, 3});
        Expect(with((1u << 3) | (1u << 4), {r3, r4_by_3}), errors::QSAVE_VETO_REMOVAL_INVALID, "a removal signed by a holder the same release removes", debug, "removal-signer-invalid");
        // Three removals would leave two holders; the floor is three.
        const RemovalCertificate r2 = MakeRemoval(profile, pool, 2, NOT_AFTER, {0, 1, 3});
        Expect(with((1u << 2) | (1u << 3) | (1u << 4), {r2, r3, remove4}), errors::QSAVE_VETO_REMOVAL_INVALID, "removals below the floor", debug, "removal-below-the-floor");
    }
    // ---- A level that pays at once has no pending output to leave anyone out of.
    {
        TestPool direct = DraftStructure();
        // (the draft structure has no veto holders and no fix; a removal there is refused as "no fix" above)
        BOOST_CHECK(direct.control.veto_holders.empty());
    }
    BOOST_TEST_MESSAGE("fix A: " << (g_negatives - before) << " negatives");

    // ---- THE ABUSE FIX A PERMITS. Holders 2, 3
    // and 4 are captured: a majority of the others for each honest holder.
    // They remove honest holders 0 and 1 and release with nobody honest left
    // able to veto. With a captured keyholder group as well, that is a theft
    // the base design (any ONE honest holder stops it) does not allow.
    {
        const RemovalCertificate r0 = MakeRemoval(profile, pool, 0, NOT_AFTER, {2, 3, 4});
        const RemovalCertificate r1 = MakeRemoval(profile, pool, 1, NOT_AFTER, {2, 3, 4});
        ReleaseSpec theft;
        theft.destination = CScript() << OP_0 << Bytes(20, 0xee); // the attacker's
        theft.excluded_veto = 0b00011;
        theft.removals = {r0, r1};
        const BuiltRelease t = BuildRelease(profile, pool, coin, theft);
        BOOST_CHECK_EQUAL(RunPool(profile, t.tx, {Spent(coin)}, R), "");
        const TemplateCoin stolen = CoinFromOutput(profile, t.tx, 0, t.first_output_meta, R);
        for (uint8_t honest : {uint8_t{0}, uint8_t{1}}) {
            VetoSpec v;
            v.holder = honest;
            BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {stolen}, v).tx, {Spent(stolen)}, R + 1), errors::QSAVE_VETO_HOLDER_INVALID);
        }
        BOOST_CHECK_EQUAL(RunPool(profile, BuildCompletion(profile, {stolen}, {theft.destination}), {Spent(stolen)}, R + static_cast<int>(DELAY_PRIMARY)), "");
        BOOST_TEST_MESSAGE("fix A: [abuse it permits] a captured group and 3 of 5 captured veto holders complete a release that neither honest holder can veto");
        // With the floor at five (nobody may be left out) the same structure refuses it.
        TestPool strict = pool;
        strict.control.min_veto_holders = 5;
        const QSAVEProductionProfile strict_profile = ProfileFor(strict);
        const HeldCoin c2 = MakeHeldCoin(strict_profile, 4);
        ReleaseSpec s;
        s.excluded_veto = 1u << 4;
        s.removals = {MakeRemoval(strict_profile, strict, 4, NOT_AFTER, {0, 1, 2})};
        BOOST_CHECK_EQUAL(RunPool(strict_profile, BuildRelease(strict_profile, strict, c2, s).tx, {Spent(c2)}, R), errors::QSAVE_VETO_REMOVAL_INVALID);
    }
}

// Fix C: one holder's veto stops a release at once and lapses unless a
// DIFFERENT holder confirms it within a further period.
BOOST_AUTO_TEST_CASE(fix_c_veto_lapses_unless_confirmed)
{
    constexpr uint32_t CONFIRM = 10;
    TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
    pool.control.veto_fix = VetoFix::LAPSE_UNLESS_CONFIRMED;
    pool.control.veto_confirm_blocks = CONFIRM;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const int before = g_negatives;
    const CScript destination = ReleaseSpec{}.destination;

    for (uint8_t L = 0; L < 2; ++L) {
        const uint32_t delay = L == 0 ? DELAY_PRIMARY : DELAY_BACKUP;
        const std::string at = "level " + std::to_string(L);
        const HeldCoin coin = MakeHeldCoin(profile, 10 + L);
        ReleaseSpec spec;
        spec.level = L;
        const BuiltRelease release = BuildRelease(profile, pool, coin, spec);
        BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), "");
        const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);

        // The first veto, at height V, pays a VETOED output: the release is stopped at once.
        const int V = R + 1;
        VetoSpec first;
        first.holder = 0;
        const BuiltVeto veto = BuildVeto(profile, pool, {pending}, first);
        BOOST_CHECK(ScriptsAccept(veto.tx, {Spent(pending)}));
        BOOST_REQUIRE_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, V), "");
        BOOST_CHECK(veto.output_meta[0].kind == TemplateKind::VETOED);
        BOOST_CHECK(veto.tx.vout[0].scriptPubKey != coin.txout.scriptPubKey);
        const TemplateCoin vetoed = CoinFromOutput(profile, veto.tx, 0, veto.output_meta[0], V);
        // The veto lapses at the LATER of the release's own delay and the
        // confirmation period: a veto can never make a release final sooner.
        const int LAPSE = std::max(R + static_cast<int>(delay), V + static_cast<int>(CONFIRM));

        // Under this fix a first veto may not pay straight back to recovery.
        {
            VetoSpec direct;
            direct.output_override = [&](size_t) { return std::optional<CScript>{coin.txout.scriptPubKey}; };
            Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, direct).tx, {Spent(pending)}, V), errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, at + ": one holder sending the coin straight back");
            // ... nor record a different height or holder in the vetoed output
            RecoveryScriptMetadata lie = veto.output_meta[0];
            lie.state.pending_height = R - 5;
            const CScript lie_spk = RecoveryScriptPubKey(BuildRecoveryWitnessScript(lie, rec));
            VetoSpec l;
            l.output_override = [&](size_t) { return std::optional<CScript>{lie_spk}; };
            Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, l).tx, {Spent(pending)}, V), errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, at + ": a vetoed output that misstates the pending height");
            // ... nor veto a pending output that is not yet mined (its height is not known)
            TemplateCoin unmined = pending;
            unmined.height = 0x7FFFFFFF;
            Expect(RunPool(profile, veto.tx, {Spent(unmined)}, V), errors::QSAVE_VETO_HOLDER_INVALID, at + ": a veto of a pending output still in the mempool");
        }

        // A DIFFERENT holder confirms before the lapse: the coin goes back to recovery.
        for (uint8_t h : {uint8_t{1}, uint8_t{2}}) {
            VetoSpec confirm;
            confirm.action = 2;
            confirm.holder = h;
            const BuiltVeto c = BuildVeto(profile, pool, {vetoed}, confirm);
            BOOST_CHECK(ScriptsAccept(c.tx, {Spent(vetoed)}));
            BOOST_CHECK_EQUAL(RunPool(profile, c.tx, {Spent(vetoed)}, V + 1), "");
            BOOST_CHECK_EQUAL(RunPool(profile, c.tx, {Spent(vetoed)}, LAPSE - 1), "");
            BOOST_CHECK(c.tx.vout[0].scriptPubKey == coin.txout.scriptPubKey);
            if (h == 1) {
                Expect(RunPool(profile, c.tx, {Spent(vetoed)}, LAPSE), errors::QSAVE_VETO_TOO_LATE, at + ": a confirmation at the height the veto lapses");
                VetoSpec only_classical = confirm;
                only_classical.omit_auth = true;
                Expect(RunPool(profile, BuildVeto(profile, pool, {vetoed}, only_classical).tx, {Spent(vetoed)}, V + 1), errors::QSAVE_POOL_AUTH_MISSING, at + ": a confirmation with the classical signature alone");
                VetoSpec elsewhere = confirm;
                elsewhere.output_override = [](size_t) { return std::optional<CScript>{CScript() << OP_0 << Bytes(20, 0x66)}; };
                Expect(RunPool(profile, BuildVeto(profile, pool, {vetoed}, elsewhere).tx, {Spent(vetoed)}, V + 1), errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, at + ": a confirmation paying somewhere else");
            }
        }
        // The holder who vetoed cannot confirm its own veto.
        {
            VetoSpec self;
            self.action = 2;
            self.holder = 0;
            const BuiltVeto t = BuildVeto(profile, pool, {vetoed}, self);
            BOOST_CHECK(ScriptsAccept(t.tx, {Spent(vetoed)}));
            Expect(RunPool(profile, t.tx, {Spent(vetoed)}, V + 1), errors::QSAVE_VETO_HOLDER_INVALID, at + ": a veto confirmed by the holder who made it");
            // ... nor veto again: a vetoed output takes a confirmation or nothing
            VetoSpec again;
            again.action = 1;
            again.holder = 1;
            Expect(RunPool(profile, BuildVeto(profile, pool, {vetoed}, again).tx, {Spent(vetoed)}, V + 1), errors::QSAVE_VETO_HOLDER_INVALID, at + ": a second first-step veto on a vetoed output");
            // ... and a confirmation is not a way to veto a pending output
            VetoSpec early;
            early.action = 2;
            early.holder = 1;
            Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, early).tx, {Spent(pending)}, V), errors::QSAVE_VETO_HOLDER_INVALID, at + ": a confirmation of a release nobody vetoed");
        }

        // Nobody confirms: the veto lapses and the release completes. THE
        // SHORTENING ATTACK: a captured holder
        // vetoes at once hoping the release becomes final after the
        // confirmation period, sooner than its own delay.
        const CMutableTransaction done = BuildCompletion(profile, {vetoed}, {destination});
        BOOST_CHECK(ScriptsAccept(done, {Spent(vetoed)}));
        Expect(RunPool(profile, done, {Spent(vetoed)}, LAPSE - 1), errors::QSAVE_RELEASE_TIMELOCK, at + ": completed one block before the veto lapses");
        if (R + static_cast<int>(delay) > V + static_cast<int>(CONFIRM)) {
            Expect(RunPool(profile, done, {Spent(vetoed)}, V + static_cast<int>(CONFIRM)), errors::QSAVE_RELEASE_TIMELOCK, at + ": completed at the end of the confirmation period, before the release's own delay (the shortening attack)");
        } else {
            Expect(RunPool(profile, done, {Spent(vetoed)}, R + static_cast<int>(delay)), errors::QSAVE_RELEASE_TIMELOCK, at + ": completed at the end of the release's delay, before the confirmation period");
        }
        BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(vetoed)}, LAPSE), "");
        Expect(RunPool(profile, BuildCompletion(profile, {vetoed}, {CScript() << OP_0 << Bytes(20, 0x66)}), {Spent(vetoed)}, LAPSE), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": a lapsed veto completed to another destination");
        // A late veto (in the last block of the delay) still gets the whole confirmation period.
        {
            const int LATE = R + static_cast<int>(delay) - 1;
            const BuiltVeto late = BuildVeto(profile, pool, {pending}, first);
            BOOST_CHECK_EQUAL(RunPool(profile, late.tx, {Spent(pending)}, LATE), "");
            const TemplateCoin vetoed_late = CoinFromOutput(profile, late.tx, 0, late.output_meta[0], LATE);
            const CMutableTransaction done_late = BuildCompletion(profile, {vetoed_late}, {destination});
            Expect(RunPool(profile, done_late, {Spent(vetoed_late)}, LATE + static_cast<int>(CONFIRM) - 1), errors::QSAVE_RELEASE_TIMELOCK, at + ": a late veto completed before its confirmation period ends");
            BOOST_CHECK_EQUAL(RunPool(profile, done_late, {Spent(vetoed_late)}, LATE + static_cast<int>(CONFIRM)), "");
            VetoSpec confirm;
            confirm.action = 2;
            confirm.holder = 2;
            BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {vetoed_late}, confirm).tx, {Spent(vetoed_late)}, LATE + static_cast<int>(CONFIRM) - 1), "");
        }
    }
    BOOST_TEST_MESSAGE("fix C: " << (g_negatives - before) << " negatives");
    BOOST_TEST_MESSAGE("fix C: [abuse it permits] a release vetoed by ONE holder and confirmed by nobody completes after the lapse; a lone honest holder does not stop it");
}

// Release on evidence: the certificate, the reserve and the two periods.
BOOST_AUTO_TEST_CASE(reserve_and_finality_certificate)
{
    const int before = g_negatives;
    for (const bool delayed : {false, true}) {
        const TestPool pool = delayed ? PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3) : DraftStructure();
        const std::string at = delayed ? "2-of-3 with delays" : "draft structure";
        const QSAVEProductionProfile profile = ProfileFor(pool);
        const QSAVERecoveryProfile& rec = *profile.recovery;
        const HeldCoin coin = MakeHeldCoin(profile, 20);
        std::string debug;

        // A provisional release: 89% to the claimant, 10% retained as a RESERVE output.
        const BuiltRelease claim = BuildRelease(profile, pool, coin);
        BOOST_REQUIRE_EQUAL(RunPool(profile, claim.tx, {Spent(coin)}, R), "");
        // With no delay the release makes the reserve output. With a delay
        // the reserve is inside the pending output and the completing
        // transaction makes it.
        CMutableTransaction reserve_tx = claim.tx;
        int RESERVE_BORN = R;
        if (delayed) {
            BOOST_REQUIRE_EQUAL(claim.tx.vout[0].nValue, 99000); // the claimant's 89,000 and the 10,000 reserve, in one pending output
            const TemplateCoin pending_claim = CoinFromOutput(profile, claim.tx, 0, claim.first_output_meta, R);
            RESERVE_BORN = R + static_cast<int>(DELAY_PRIMARY);
            reserve_tx = BuildCompletion(profile, {pending_claim}, {ReleaseSpec{}.destination});
            BOOST_REQUIRE_EQUAL(RunPool(profile, reserve_tx, {Spent(pending_claim)}, RESERVE_BORN), "");
        }
        BOOST_REQUIRE(reserve_tx.vout.size() >= 2);
        BOOST_CHECK(reserve_tx.vout[1].scriptPubKey != coin.txout.scriptPubKey); // a reserve is not a fresh recovery output
        BOOST_CHECK_EQUAL(reserve_tx.vout[1].nValue, 10000);
        const TemplateCoin reserve = CoinFromOutput(profile, reserve_tx, 1, claim.reserve_meta, RESERVE_BORN);
        BOOST_CHECK(reserve.meta.kind == TemplateKind::RESERVE);
        BOOST_CHECK(reserve.meta.recovery_id == coin.meta.recovery_id); // the same instance

        // Policy boundaries of the claim (class 3: at most 90%, at least 10% retained, 18 blocks).
        {
            ReleaseSpec s;
            s.reserve_amount = 9999;
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, s).tx, {Spent(coin)}, R), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, at + ": a reserve one satoshi under the class minimum");
            ReleaseSpec c2; // class 2: at most 75%, 25% retained, 36 blocks
            c2.evidence_class = 2;
            c2.claimant_amount = 74000;
            c2.reserve_amount = 25000;
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, c2).tx, {Spent(coin)}, 150 + 35), errors::QSAVE_RELEASE_TIMELOCK, at + ": class 2 one block before its challenge period ends");
            BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, coin, c2).tx, {Spent(coin)}, 150 + 36), "");
            ReleaseSpec c0; // class 0 (disputed): nothing is released
            c0.evidence_class = 0;
            c0.claimant_amount = 1;
            c0.reserve_amount = 99000;
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, c0).tx, {Spent(coin)}, 150 + 144), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, at + ": a disputed class paying the claimant anything");
            ReleaseSpec unknown;
            unknown.evidence_class = 9;
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, unknown).tx, {Spent(coin)}, R), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, at + ": an evidence class the policy does not have");
            // The fee caps are per transaction (regtest: 100,000 sat, and 2 sat
            // a weight unit). A release of a 100,000 sat coin that leaves
            // 89,000 sat as fee is INSIDE both caps and is accepted: the caps
            // bound what one transaction can burn, not what share of a small
            // coin. Not a rule this build can add.
            ReleaseSpec small;
            small.claimant_amount = 1000;
            small.reserve_amount = 10000;
            BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, coin, small).tx, {Spent(coin)}, R), "");
            const HeldCoin large = MakeHeldCoin(profile, 21, 1000000);
            ReleaseSpec fee;
            fee.claimant_amount = 100000;
            fee.reserve_amount = 100000; // 800,000 sat would be fee
            Expect(RunPool(profile, BuildRelease(profile, pool, large, fee).tx, {Spent(large)}, R), errors::QSAVE_RECOVERY_FEE_EXCEEDED, at + ": a fee above the absolute cap");
            if (!delayed) {
                ReleaseSpec plain; // the retained part paid to the plain recovery output instead of a reserve output
                plain.first_output_override = plain.destination;
                plain.omit_reserve_output = true;
                plain.after_pq = [&](CMutableTransaction& tx) { tx.vout.insert(tx.vout.begin() + 1, CTxOut{10000, coin.txout.scriptPubKey}); };
                Expect(RunPool(profile, BuildRelease(profile, pool, coin, plain).tx, {Spent(coin)}, R, &debug), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": the reserve paid to a plain recovery output");
            }
        }

        // The reserve is disposed of by a FINALITY certificate, after the reserve period of its class (36 blocks).
        const int RESERVE_FINAL = RESERVE_BORN + 36;
        ReleaseSpec finality;
        finality.cert_kind = CertKind::FINALITY;
        finality.disposition = Disposition::CLAIMANT;
        finality.claimant_amount = reserve.txout.nValue - 600;
        finality.reserve_amount = 0;
        const BuiltRelease dispose = BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, finality);
        BOOST_CHECK(ScriptsAccept(dispose.tx, {Spent(reserve)}));
        BOOST_CHECK_EQUAL(RunPool(profile, dispose.tx, {Spent(reserve)}, RESERVE_FINAL), "");
        Expect(RunPool(profile, dispose.tx, {Spent(reserve)}, RESERVE_FINAL - 1), errors::QSAVE_RELEASE_TIMELOCK, at + ": the reserve released one block before its period ends");
        for (const Disposition d : {Disposition::COMPETING_CLAIMANT, Disposition::COSTS}) {
            ReleaseSpec s = finality;
            s.disposition = d;
            BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, s).tx, {Spent(reserve)}, RESERVE_FINAL), "");
        }
        {
            // Recovered coins are held and not disposed of. The
            // retired public-good disposition (value 5) is refused under its
            // own reason, on a reserve and on a recovery output, signed by a
            // full quorum; a value above it is a malformed record.
            ReleaseSpec s = finality;
            s.disposition = static_cast<Disposition>(RETIRED_DISPOSITION_PUBLIC_GOOD);
            const BuiltRelease pg = BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, s);
            BOOST_CHECK(ScriptsAccept(pg.tx, {Spent(reserve)}));
            Expect(RunPool(profile, pg.tx, {Spent(reserve)}, RESERVE_FINAL), errors::QSAVE_DISPOSITION_NOT_PERMITTED, at + ": a finality certificate with the public-good disposition");
            Expect(RunPool(profile, pg.tx, {Spent(reserve)}, RESERVE_FINAL + 1000), errors::QSAVE_DISPOSITION_NOT_PERMITTED, at + ": the same, long after the reserve period");
            ReleaseSpec on_recovery; // a claim certificate that declares it
            on_recovery.disposition = static_cast<Disposition>(RETIRED_DISPOSITION_PUBLIC_GOOD);
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, on_recovery).tx, {Spent(coin)}, R), errors::QSAVE_DISPOSITION_NOT_PERMITTED, at + ": a claim certificate with the public-good disposition");
            // The decoder itself: values 1 to 4 decode and re-encode to the
            // same bytes; 5 and above do not decode.
            for (uint8_t d = 1; d <= 7; ++d) {
                ClaimCertificate c;
                c.cert_kind = CertKind::FINALITY;
                c.disposition = static_cast<Disposition>(d);
                c.sources = {coin.source};
                c.claimant_script = {0x51};
                const std::vector<unsigned char> enc = EncodeClaimCertificate(c);
                const std::optional<ClaimCertificate> dec = DecodeClaimCertificate(enc);
                BOOST_CHECK_EQUAL(dec.has_value(), d <= 4);
                if (dec.has_value()) BOOST_CHECK(EncodeClaimCertificate(*dec) == enc);
                BOOST_CHECK_EQUAL(CertificateDeclaresRetiredDisposition(enc), d == 5);
            }
            s.disposition = static_cast<Disposition>(6);
            Expect(RunPool(profile, BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, s).tx, {Spent(reserve)}, RESERVE_FINAL), errors::MALFORMED_QSAVE_RECOVERY_RECORD, at + ": disposition 6");
        }
        {
            // A claim certificate does not spend a reserve, and a finality certificate does not spend a recovery output.
            ReleaseSpec claim_on_reserve;
            claim_on_reserve.claimant_amount = 8000;
            claim_on_reserve.reserve_amount = 1000;
            Expect(RunPool(profile, BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, claim_on_reserve).tx, {Spent(reserve)}, RESERVE_FINAL), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, at + ": a claim certificate on a reserve (releasing 90% of the 10% again)");
            ReleaseSpec finality_on_recovery = finality;
            finality_on_recovery.claimant_amount = 99000;
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, finality_on_recovery).tx, {Spent(coin)}, R + 400), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, at + ": a finality certificate on a recovery output (the whole coin, no schedule)");
            ReleaseSpec other_class = finality;
            other_class.evidence_class = 2;
            Expect(RunPool(profile, BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, other_class).tx, {Spent(reserve)}, RESERVE_BORN + 400), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, at + ": a reserve disposed of under another class");
            ReleaseSpec keeps = finality; // a disposition that pays the claimant and still states a reserve
            keeps.reserve_amount = 100;
            keeps.claimant_amount -= 100;
            Expect(RunPool(profile, BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, keeps).tx, {Spent(reserve)}, RESERVE_FINAL), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, at + ": a reserve amount on a disposition that keeps no reserve");
            ReleaseSpec cracked = finality;
            cracked.omit_auth = true;
            const BuiltRelease t = BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, cracked);
            BOOST_CHECK(ScriptsAccept(t.tx, {Spent(reserve)}));
            Expect(RunPool(profile, t.tx, {Spent(reserve)}, RESERVE_FINAL), errors::QSAVE_POOL_AUTH_MISSING, at + ": a reserve disposition with classical signatures alone");
            ReleaseSpec none = cracked;
            none.omit_cert = true;
            Expect(RunPool(profile, BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, none).tx, {Spent(reserve)}, RESERVE_FINAL), errors::QSAVE_RELEASE_RECORD_MISSING, at + ": a reserve spent with classical signatures and no record");
        }
        // Continued reserve: part is paid, part stays a reserve of the same instance.
        {
            ReleaseSpec cont = finality;
            cont.disposition = Disposition::CONTINUED_RESERVE;
            cont.claimant_amount = 4000;
            cont.reserve_amount = reserve.txout.nValue - 4000 - 600;
            const BuiltRelease t = BuildRelease(profile, pool, reserve, {coin.source}, coin.nonce, cont);
            BOOST_CHECK_EQUAL(RunPool(profile, t.tx, {Spent(reserve)}, RESERVE_FINAL), "");
            if (!delayed) {
                BOOST_CHECK(t.tx.vout[1].scriptPubKey == reserve.txout.scriptPubKey);
            } else {
                const TemplateCoin p = CoinFromOutput(profile, t.tx, 0, t.first_output_meta, RESERVE_FINAL);
                const CMutableTransaction c = BuildCompletion(profile, {p}, {cont.destination});
                BOOST_CHECK_EQUAL(RunPool(profile, c, {Spent(p)}, RESERVE_FINAL + static_cast<int>(DELAY_PRIMARY)), "");
                BOOST_CHECK(c.vout[1].scriptPubKey == reserve.txout.scriptPubKey);
            }
        }
        // The owner's own factor takes a reserve at any time: the owner's path does not wait for a certificate.
        {
            const CMutableTransaction own = BuildOwnerRelease(profile, reserve, {coin.source}, coin.nonce, CScript() << OP_0 << Bytes(20, 0x44));
            BOOST_CHECK_EQUAL(RunPool(profile, own, {Spent(reserve)}, RESERVE_BORN + 1), "");
            Expect(RunPool(profile, BuildOwnerRelease(profile, reserve, {coin.source}, coin.nonce, CScript() << OP_0 << Bytes(20, 0x44), 500, /*bad_artifact=*/true), {Spent(reserve)}, RESERVE_BORN + 1), errors::QSAVE_RELEASE_PROOF_INVALID, at + ": the owner's path on a reserve with a factor that does not verify");
        }
        if (delayed) {
            // With a delay, a reserve disposition also waits as a pending
            // output, and a veto returns it to the RESERVE output it came
            // from, class and claim unchanged.
            BOOST_CHECK(dispose.has_pending);
            const TemplateCoin pending = CoinFromOutput(profile, dispose.tx, 0, dispose.first_output_meta, RESERVE_FINAL);
            const BuiltVeto veto = BuildVeto(profile, pool, {pending});
            BOOST_CHECK_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, RESERVE_FINAL + 1), "");
            BOOST_CHECK(veto.tx.vout[0].scriptPubKey == reserve.txout.scriptPubKey);
            VetoSpec to_recovery; // not to the plain recovery output: that would drop the reserve's terms
            to_recovery.output_override = [&](size_t) { return std::optional<CScript>{coin.txout.scriptPubKey}; };
            Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, to_recovery).tx, {Spent(pending)}, RESERVE_FINAL + 1), errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, at + ": a vetoed reserve disposition returned to the plain recovery output");
            BOOST_CHECK_EQUAL(RunPool(profile, BuildCompletion(profile, {pending}, {finality.destination}), {Spent(pending)}, RESERVE_FINAL + static_cast<int>(DELAY_PRIMARY)), "");
        }
    }
    BOOST_TEST_MESSAGE("reserve and finality: " << (g_negatives - before) << " negatives");
}

// The true owner's own factor beats a pending release.
// PROVISIONAL; off by default. The owner's factor here is the unit-test route 2
// double (test/util/qsave_recovery_doubles.h), not a seed proof or a signature.
BOOST_AUTO_TEST_CASE(owner_beats_pending_switch)
{
    const CScript owner_destination = CScript() << OP_0 << Bytes(20, 0x44);
    for (const bool on : {false, true}) {
        TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
        pool.control.owner_beats_pending = on ? 1 : 0;
        const QSAVEProductionProfile profile = ProfileFor(pool);
        const HeldCoin coin = MakeHeldCoin(profile, 30);
        // The owner's path on the recovery output itself is always there.
        BOOST_CHECK_EQUAL(RunPool(profile, BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, owner_destination), {Spent(coin)}, 150), "");
        // A release moves the coin into a pending output.
        const BuiltRelease release = BuildRelease(profile, pool, coin);
        BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), "");
        const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
        const CMutableTransaction own = BuildOwnerRelease(profile, pending, {coin.source}, coin.nonce, owner_destination);
        if (!on) {
            Expect(RunPool(profile, own, {Spent(pending)}, R + 1), errors::QSAVE_PENDING_OWNER_PATH_DISABLED, "switch off: the owner's factor on a pending output");
            continue;
        }
        // On: the owner takes the pending output, during the delay and after it, and the claimant's completion then has nothing to spend.
        BOOST_CHECK_EQUAL(RunPool(profile, own, {Spent(pending)}, R + 1), "");
        BOOST_CHECK_EQUAL(RunPool(profile, own, {Spent(pending)}, R + 500), "");
        Expect(RunPool(profile, BuildOwnerRelease(profile, pending, {coin.source}, coin.nonce, owner_destination, 500, /*bad_artifact=*/true), {Spent(pending)}, R + 1), errors::QSAVE_RELEASE_PROOF_INVALID, "switch on: a factor that does not verify");
        // Somebody else's source package does not open this instance.
        const HeldCoin other = MakeHeldCoin(profile, 31);
        Expect(RunPool(profile, BuildOwnerRelease(profile, pending, {other.source}, other.nonce, owner_destination), {Spent(pending)}, R + 1), errors::QSAVE_RELEASE_SOURCE_UNCOVERED, "switch on: another coin's sources");
        // The owner cannot use the path to park the coin in a template output.
        const CMutableTransaction rewrap = BuildOwnerRelease(profile, pending, {coin.source}, coin.nonce, coin.txout.scriptPubKey);
        Expect(RunPool(profile, rewrap, {Spent(pending)}, R + 1), errors::QSAVE_RELEASE_DESTINATION_INVALID, "switch on: the owner's release back into a recovery output");
    }
}

BOOST_AUTO_TEST_SUITE_END()
