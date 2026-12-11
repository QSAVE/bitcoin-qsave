// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the pool rules that read the node's pool state, and the further
// values of the captured-veto switch. PROVISIONAL: every rule here is behind a
// switch of the control structure that is off by default.
//   - fix A, recorded variant: a removal recorded from a height;
//   - option B: a veto needs two holders;
//   - A together with C;
//   - the rate limit.
// Real signatures (SLH-DSA-SHA2-128s is a test choice).

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <map>

using namespace qsave_pool_test;

namespace {

struct PoolStateSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    PoolStateSetup() : BasicTestingSetup(ChainType::REGTEST)
    {
        ResetPoolState();
        NoPoolState() = false;
    }
    ~PoolStateSetup()
    {
        ResetPoolState();
        NoPoolState() = false;
    }
};

constexpr int R = 150 + 18;
constexpr uint32_t DELAY_PRIMARY = 6;
constexpr uint32_t DELAY_BACKUP = 20;

int g_neg = 0;
void Expect(const std::string& got, const char* want, const std::string& what, const std::string& debug = "", const char* want_debug = nullptr)
{
    ++g_neg;
    BOOST_CHECK_MESSAGE(got == want, what << ": got \"" << got << "\", expected \"" << want << "\"");
    if (want_debug != nullptr) BOOST_CHECK_MESSAGE(debug == want_debug, what << ": debug \"" << debug << "\", expected \"" << want_debug << "\"");
}

//! What is "on disk" in these tests.
struct MapStore final : PoolStateStore {
    std::map<StateBytes, StateBytes> m;
    std::optional<StateBytes> ReadPoolState(const StateBytes& key) const override
    {
        const auto it = m.find(key);
        return it == m.end() ? std::nullopt : std::optional<StateBytes>{it->second};
    }
    std::vector<std::pair<StateBytes, StateBytes>> ScanPoolState(const StateBytes& from, const StateBytes& to) const override
    {
        std::vector<std::pair<StateBytes, StateBytes>> out;
        for (auto it = m.lower_bound(from); it != m.end() && it->first < to; ++it) out.emplace_back(*it);
        return out;
    }
    //! What CCoinsViewDB::BatchWrite does with the pending changes.
    void Flush(PoolState& state)
    {
        for (const auto& [k, v] : state.Pending()) {
            if (v) {
                m[k] = *v;
            } else {
                m.erase(k);
            }
        }
        state.ClearPending();
    }
};

PoolBlockEffects Remove(const uint256& profile, uint8_t holder, uint8_t holders = 5, uint8_t floor = 3)
{
    PoolBlockEffects fx;
    fx.removals.push_back({profile, holder, holders, floor});
    return fx;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_pool_state_tests, PoolStateSetup)

// The table by itself: heights, the floor, a flush, a restart, a disconnect.
BOOST_AUTO_TEST_CASE(pool_state_table)
{
    const uint256 P{0x11}, Q{0x22};
    MapStore disk;
    {
        PoolState st{disk};
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 1000), 0);
        BOOST_CHECK_EQUAL(st.ConnectBlock(Remove(P, 4), 200), 1U);
        // A read sees only what blocks BELOW its height recorded.
        BOOST_CHECK(!st.RemovalHeight(P, 4, 200).has_value());
        BOOST_CHECK_EQUAL(st.RemovalHeight(P, 4, 201).value_or(-1), 200);
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 200), 0);
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 201), 1 << 4);
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(Q, 201), 0); // another profile
        // In force: more than the delay after the height recorded.
        BOOST_CHECK_EQUAL(st.RemovalsInForce(P, 10, 210), 0);
        BOOST_CHECK_EQUAL(st.RemovalsInForce(P, 10, 211), 1 << 4);
        BOOST_CHECK_EQUAL(st.RemovalsInForce(P, 0, 201), 1 << 4);
        // Recorded once: a second record changes nothing and keeps the height.
        BOOST_CHECK_EQUAL(st.ConnectBlock(Remove(P, 4), 205), 0U);
        BOOST_CHECK_EQUAL(st.RemovalHeight(P, 4, 300).value_or(-1), 200);
        // The floor: five holders, at least three remain.
        BOOST_CHECK_EQUAL(st.ConnectBlock(Remove(P, 3), 206), 1U);
        BOOST_CHECK_EQUAL(st.ConnectBlock(Remove(P, 2), 207), 0U);
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 300), (1 << 4) | (1 << 3));
        // Two removals in ONE block that are each within the floor and not together: the first stands.
        PoolBlockEffects both = Remove(Q, 0);
        both.removals.push_back({Q, 1, 5, 4});
        both.removals[0].min_holders = 4;
        BOOST_CHECK_EQUAL(st.ConnectBlock(both, 208), 1U);
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(Q, 300), 1 << 0);
        // A holder that does not exist.
        BOOST_CHECK_EQUAL(st.ConnectBlock(Remove(P, 5), 209), 0U);
        // Before the write, nothing is on disk; after it, everything is.
        BOOST_CHECK(disk.m.empty());
        disk.Flush(st);
        BOOST_CHECK_EQUAL(disk.m.size(), 3U);
        BOOST_CHECK(st.Pending().empty());
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 300), (1 << 4) | (1 << 3));
    }
    {
        // A restart: a new in-memory side over the same disk.
        PoolState st{disk};
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 300), (1 << 4) | (1 << 3));
        BOOST_CHECK_EQUAL(st.RemovalsInForce(P, 10, 216), 1 << 4);
        BOOST_CHECK_EQUAL(st.RemovalsInForce(P, 10, 217), (1 << 4) | (1 << 3));
        // A reorganisation: disconnect 208, 207, 206. Holder 3's removal goes; holder 4's stays.
        BOOST_CHECK_EQUAL(st.DisconnectBlock(208), 1U);
        BOOST_CHECK_EQUAL(st.DisconnectBlock(207), 0U);
        BOOST_CHECK_EQUAL(st.DisconnectBlock(206), 1U);
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 300), 1 << 4);
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(Q, 300), 0);
        BOOST_CHECK_EQUAL(disk.m.size(), 3U); // not yet written
        // ... and on the other branch holder 2 is removed at 206 instead.
        BOOST_CHECK_EQUAL(st.ConnectBlock(Remove(P, 2), 206), 1U);
        disk.Flush(st);
        BOOST_CHECK_EQUAL(disk.m.size(), 2U);
    }
    {
        PoolState st{disk};
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 300), (1 << 4) | (1 << 2));
        // A disconnect straight after a restart (nothing pending) erases from disk at the next write.
        BOOST_CHECK_EQUAL(st.DisconnectBlock(206), 1U);
        BOOST_CHECK_EQUAL(st.RemovalsRecorded(P, 300), 1 << 4);
        disk.Flush(st);
        BOOST_CHECK_EQUAL(disk.m.size(), 1U);
    }
    {
        // The value that left the pool, by height.
        PoolState st{disk};
        const auto released = [&](const uint256& profile, int64_t amount) {
            PoolBlockEffects fx;
            fx.released.push_back({profile, amount});
            return fx;
        };
        st.ConnectBlock(released(P, 100), 300);
        PoolBlockEffects two = released(P, 7);
        two.released.push_back({P, 8});
        two.released.push_back({Q, 1000});
        st.ConnectBlock(two, 302);
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(P, 10, 300), 0);   // not the block itself
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(P, 10, 301), 100);
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(P, 10, 303), 115);
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(Q, 10, 303), 1000);
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(P, 10, 309), 115); // heights 300 to 308
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(P, 10, 310), 15);  // heights 301 to 309
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(P, 10, 312), 0);
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(P, 1, 303), 0);
        BOOST_CHECK_EQUAL(st.ReleasedInWindow(P, 2, 303), 15);
        disk.Flush(st);
        PoolState again{disk};
        BOOST_CHECK_EQUAL(again.ReleasedInWindow(P, 10, 303), 115);
        BOOST_CHECK_EQUAL(again.DisconnectBlock(302), 2U);
        BOOST_CHECK_EQUAL(again.ReleasedInWindow(P, 10, 303), 100);
        BOOST_CHECK_EQUAL(again.ReleasedInWindow(Q, 10, 303), 0);
        BOOST_CHECK_EQUAL(again.RemovalsRecorded(P, 400), 1 << 4); // the other family is untouched
    }
}

// Fix A, recorded: a removal is carried once, by a release, and from the
// height it takes effect every release leaves that holder out.
BOOST_AUTO_TEST_CASE(fix_a_recorded_removal_from_a_height)
{
    constexpr uint32_t EFFECT = 10;
    TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, /*n_veto=*/5);
    pool.control.veto_fix = VetoFix::REMOVAL_RECORDED;
    pool.control.min_veto_holders = 3;
    pool.control.removal_effect_delay_blocks = EFFECT;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const uint256& P = rec.recovery_profile_hash;
    const int before = g_neg;
    std::string debug;
    const uint32_t NOT_AFTER = 5000;
    const auto coin_at = [&](uint8_t salt, int release_height) { return MakeHeldCoin(profile, salt, 100000, release_height - 18); };

    // A caller with no chain state cannot check a release of this structure.
    {
        const HeldCoin coin = coin_at(1, R);
        NoPoolState() = true;
        Expect(RunPool(profile, BuildRelease(profile, pool, coin).tx, {Spent(coin)}, R), errors::QSAVE_POOL_STATE_MISSING, "a release checked with no pool state");
        NoPoolState() = false;
    }

    // Holder 4 is captured and vetoes. Nothing is recorded yet.
    const HeldCoin coin = coin_at(2, R);
    const BuiltRelease first = BuildRelease(profile, pool, coin);
    BOOST_REQUIRE_EQUAL(ConnectPool(profile, first.tx, {Spent(coin)}, R), "");
    const TemplateCoin pending1 = CoinFromOutput(profile, first.tx, 0, first.first_output_meta, R);
    VetoSpec by4;
    by4.holder = 4;
    BOOST_REQUIRE_EQUAL(ConnectPool(profile, BuildVeto(profile, pool, {pending1}, by4).tx, {Spent(pending1)}, R + 1), "");
    {
        // A release may not leave a holder out on its own say.
        ReleaseSpec s;
        s.excluded_veto = 1u << 4;
        Expect(RunPool(profile, BuildRelease(profile, pool, coin, s).tx, {Spent(coin)}, R, &debug), errors::QSAVE_VETO_REMOVAL_INVALID,
               "a holder left out before any removal is recorded", debug, "the holders left out are not the holders whose removal is in force");
        // ... and a certificate does not let this release leave the holder out either (that is the other variant).
        s.removals = {MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1, 2})};
        Expect(RunPool(profile, BuildRelease(profile, pool, coin, s).tx, {Spent(coin)}, R), errors::QSAVE_VETO_REMOVAL_INVALID, "a release that removes and leaves out at once");
    }

    // Three of the other four remove holder 4. The removal rides on a release
    // at height H; that release itself still has all five holders.
    const int H = R + 2;
    const HeldCoin carrier_coin = coin_at(3, H);
    const RemovalCertificate remove4 = MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1, 2});
    {
        // The certificate's own rules, as in the certificate variant.
        ReleaseSpec s;
        s.removals = {MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1})};
        Expect(RunPool(profile, BuildRelease(profile, pool, carrier_coin, s).tx, {Spent(carrier_coin)}, H, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "two of the other four", debug, "removal-below-a-majority-of-the-others");
        s.removals = {MakeRemoval(profile, pool, 4, NOT_AFTER, {0, 1, 4})};
        Expect(RunPool(profile, BuildRelease(profile, pool, carrier_coin, s).tx, {Spent(carrier_coin)}, H, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "the holder counted among its own removers", debug, "removal-signer-invalid");
        s.removals = {MakeRemoval(profile, pool, 4, H - 1, {0, 1, 2})};
        Expect(RunPool(profile, BuildRelease(profile, pool, carrier_coin, s).tx, {Spent(carrier_coin)}, H, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "a certificate past its last valid height", debug, "removal-expired");
        RemovalCertificate forged = remove4;
        forged.signatures[0].signature[100] ^= 1;
        s.removals = {forged};
        Expect(RunPool(profile, BuildRelease(profile, pool, carrier_coin, s).tx, {Spent(carrier_coin)}, H, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "one bit of one remover's signature", debug, "removal-signature");
        RemovalCertificate other_holder = remove4; // signed against holder 4, presented against holder 3
        other_holder.holder = 3;
        s.removals = {other_holder};
        Expect(RunPool(profile, BuildRelease(profile, pool, carrier_coin, s).tx, {Spent(carrier_coin)}, H, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "a certificate against another holder", debug, "removal-signature");
        BOOST_CHECK_EQUAL(TestPoolState().RemovalsRecorded(P, 100000), 0); // none of these recorded anything
    }
    ReleaseSpec carry;
    carry.removals = {remove4};
    const BuiltRelease carrier = BuildRelease(profile, pool, carrier_coin, carry);
    BOOST_REQUIRE_EQUAL(ConnectPool(profile, carrier.tx, {Spent(carrier_coin)}, H), "");
    BOOST_CHECK_EQUAL(TestPoolState().RemovalsRecorded(P, H + 1), 1 << 4);
    BOOST_TEST_MESSAGE("a release that carries one removal (3 more signatures): " << GetTransactionWeight(CTransaction{carrier.tx}) << " weight units in OP_RETURN outputs");
    {
        // The carrying release is an ordinary release: holder 4 can still veto IT.
        const TemplateCoin p = CoinFromOutput(profile, carrier.tx, 0, carrier.first_output_meta, H);
        BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {p}, by4).tx, {Spent(p)}, H + 1), "");
        // The veto does not undo the record: it is the release being mined that records.
    }

    // Until the removal is in force (H + EFFECT), releases are as before.
    const int LAST_BEFORE = H + EFFECT;
    const int FIRST_IN_FORCE = H + EFFECT + 1;
    {
        const HeldCoin c = coin_at(4, LAST_BEFORE);
        const BuiltRelease r = BuildRelease(profile, pool, c);
        BOOST_CHECK_EQUAL(RunPool(profile, r.tx, {Spent(c)}, LAST_BEFORE), "");
        ReleaseSpec early;
        early.excluded_veto = 1u << 4;
        Expect(RunPool(profile, BuildRelease(profile, pool, c, early).tx, {Spent(c)}, LAST_BEFORE), errors::QSAVE_VETO_REMOVAL_INVALID, "the holder left out one block before the removal is in force");
        // The window is what the delay is for: holder 4's veto of a release mined inside it stands.
        const TemplateCoin p = CoinFromOutput(profile, r.tx, 0, r.first_output_meta, LAST_BEFORE);
        BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {p}, by4).tx, {Spent(p)}, FIRST_IN_FORCE + 2), "");
    }
    // From then on every release leaves holder 4 out, with no certificate.
    const HeldCoin c5 = coin_at(5, FIRST_IN_FORCE);
    ReleaseSpec without4;
    without4.excluded_veto = 1u << 4;
    const BuiltRelease after = BuildRelease(profile, pool, c5, without4);
    BOOST_REQUIRE_EQUAL(RunPool(profile, after.tx, {Spent(c5)}, FIRST_IN_FORCE), "");
    BOOST_TEST_MESSAGE("a release after the removal is in force (no certificate): " << GetTransactionWeight(CTransaction{after.tx}) << " weight units in OP_RETURN outputs");
    {
        Expect(RunPool(profile, BuildRelease(profile, pool, c5).tx, {Spent(c5)}, FIRST_IN_FORCE, &debug), errors::QSAVE_VETO_REMOVAL_INVALID,
               "a release that keeps the removed holder", debug, "the holders left out are not the holders whose removal is in force");
        ReleaseSpec wrong;
        wrong.excluded_veto = (1u << 4) | (1u << 0);
        Expect(RunPool(profile, BuildRelease(profile, pool, c5, wrong).tx, {Spent(c5)}, FIRST_IN_FORCE), errors::QSAVE_VETO_REMOVAL_INVALID, "a release that leaves out one holder more");
        // Holder 4 cannot veto it, by its own key or under another seat.
        const TemplateCoin p = CoinFromOutput(profile, after.tx, 0, after.first_output_meta, FIRST_IN_FORCE);
        Expect(RunPool(profile, BuildVeto(profile, pool, {p}, by4).tx, {Spent(p)}, FIRST_IN_FORCE + 1), errors::QSAVE_VETO_HOLDER_INVALID, "a veto by the removed holder");
        VetoSpec masked;
        masked.holder = 0;
        masked.classical_signer = pool.veto[4];
        masked.pq_signer = pool.veto[4];
        BOOST_CHECK(!ScriptsAccept(BuildVeto(profile, pool, {p}, masked).tx, {Spent(p)}));
        Expect(RunPool(profile, BuildVeto(profile, pool, {p}, masked).tx, {Spent(p)}, FIRST_IN_FORCE + 1), errors::QSAVE_VETO_AUTH_INVALID, "the removed holder signing under another seat");
        // An honest holder still can.
        VetoSpec by0;
        by0.holder = 0;
        BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {p}, by0).tx, {Spent(p)}, FIRST_IN_FORCE + 1), "");
    }
    {
        // Already recorded: not again; and a removed holder removes nobody.
        ReleaseSpec s = without4;
        s.removals = {remove4};
        Expect(RunPool(profile, BuildRelease(profile, pool, c5, s).tx, {Spent(c5)}, FIRST_IN_FORCE, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "a removal that is already recorded", debug, "removal-already-recorded");
        s.removals = {MakeRemoval(profile, pool, 3, NOT_AFTER, {0, 1, 4})};
        Expect(RunPool(profile, BuildRelease(profile, pool, c5, s).tx, {Spent(c5)}, FIRST_IN_FORCE, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "a removed holder among the removers", debug, "removal-signer-invalid");
    }

    // The floor: one more removal leaves three; the next is refused.
    {
        ReleaseSpec s = without4;
        s.removals = {MakeRemoval(profile, pool, 3, NOT_AFTER, {0, 1, 2})};
        BOOST_REQUIRE_EQUAL(ConnectPool(profile, BuildRelease(profile, pool, c5, s).tx, {Spent(c5)}, FIRST_IN_FORCE), "");
        BOOST_CHECK_EQUAL(TestPoolState().RemovalsRecorded(P, FIRST_IN_FORCE + 1), (1 << 4) | (1 << 3));
        const HeldCoin c6 = coin_at(6, FIRST_IN_FORCE + 1);
        ReleaseSpec t = without4;
        t.removals = {MakeRemoval(profile, pool, 2, NOT_AFTER, {0, 1})};
        Expect(RunPool(profile, BuildRelease(profile, pool, c6, t).tx, {Spent(c6)}, FIRST_IN_FORCE + 1, &debug), errors::QSAVE_VETO_REMOVAL_INVALID, "a removal below the floor", debug, "removal-below-the-floor");
    }

    // A reorganisation across the removal: the block at H is disconnected.
    {
        for (int h = FIRST_IN_FORCE; h >= H; --h) DisconnectPoolHeight(h);
        BOOST_CHECK_EQUAL(TestPoolState().RemovalsRecorded(P, 100000), 0);
        // On the branch without it, the release that left holder 4 out is invalid at the same height ...
        Expect(RunPool(profile, after.tx, {Spent(c5)}, FIRST_IN_FORCE), errors::QSAVE_VETO_REMOVAL_INVALID, "after the reorganisation: the release that left the holder out");
        // ... and a release with all five holders is valid there.
        BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, c5).tx, {Spent(c5)}, FIRST_IN_FORCE), "");
        // The removal mined later on the new branch takes effect from its new height.
        const int H2 = H + 3;
        const HeldCoin c7 = coin_at(7, H2);
        BOOST_REQUIRE_EQUAL(ConnectPool(profile, BuildRelease(profile, pool, c7, carry).tx, {Spent(c7)}, H2), "");
        Expect(RunPool(profile, after.tx, {Spent(c5)}, FIRST_IN_FORCE), errors::QSAVE_VETO_REMOVAL_INVALID, "on the new branch, at the old effect height");
        const HeldCoin c8 = coin_at(8, H2 + EFFECT + 1);
        BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, c8, without4).tx, {Spent(c8)}, H2 + EFFECT + 1), "");
    }
    BOOST_TEST_MESSAGE("fix A, recorded: " << (g_neg - before) << " refusals checked");
}

// The same weakness as the certificate variant, kept as an assertion: a
// captured MAJORITY of the veto holders removes the honest ones, and then a
// captured group steals. PERMITTED BY DESIGN under option A. The delay gives
// notice; it does not prevent it.
BOOST_AUTO_TEST_CASE(fix_a_recorded_captured_majority_disarms_the_rest)
{
    constexpr uint32_t EFFECT = 4;
    TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 5);
    pool.control.veto_fix = VetoFix::REMOVAL_RECORDED;
    pool.control.min_veto_holders = 3;
    pool.control.removal_effect_delay_blocks = EFFECT;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    // Holders 2, 3 and 4 are captured, and so is the primary group. Holders 0 and 1 are honest.
    const HeldCoin c1 = MakeHeldCoin(profile, 1);
    ReleaseSpec carry;
    carry.removals = {MakeRemoval(profile, pool, 0, 5000, {2, 3, 4}), MakeRemoval(profile, pool, 1, 5000, {2, 3, 4})};
    const BuiltRelease carrier = BuildRelease(profile, pool, c1, carry);
    BOOST_REQUIRE_EQUAL(ConnectPool(profile, carrier.tx, {Spent(c1)}, R), "");
    // The honest holders see it and can veto everything mined inside the delay, including the carrier ...
    const TemplateCoin p0 = CoinFromOutput(profile, carrier.tx, 0, carrier.first_output_meta, R);
    VetoSpec honest;
    honest.holder = 0;
    BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {p0}, honest).tx, {Spent(p0)}, R + 1), "");
    // ... and cannot answer in kind: two honest holders are not a majority of the other four.
    {
        const HeldCoin c = MakeHeldCoin(profile, 2);
        ReleaseSpec s;
        s.removals = {MakeRemoval(profile, pool, 4, 5000, {0, 1})};
        BOOST_CHECK_EQUAL(RunPool(profile, BuildRelease(profile, pool, c, s).tx, {Spent(c)}, R + 1), errors::QSAVE_VETO_REMOVAL_INVALID);
    }
    // Once in force, the theft: a release neither honest holder can veto.
    const int T = R + EFFECT + 1;
    const HeldCoin c3 = MakeHeldCoin(profile, 3, 100000, T - 18);
    ReleaseSpec theft;
    theft.excluded_veto = 0b00011;
    theft.destination = CScript() << OP_0 << Bytes(20, 0xee);
    const BuiltRelease stolen = BuildRelease(profile, pool, c3, theft);
    BOOST_REQUIRE_EQUAL(RunPool(profile, stolen.tx, {Spent(c3)}, T), "");
    const TemplateCoin p = CoinFromOutput(profile, stolen.tx, 0, stolen.first_output_meta, T);
    for (uint8_t h : {uint8_t{0}, uint8_t{1}}) {
        VetoSpec v;
        v.holder = h;
        BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {p}, v).tx, {Spent(p)}, T + 1), errors::QSAVE_VETO_HOLDER_INVALID);
    }
    BOOST_CHECK_EQUAL(RunPool(profile, BuildCompletion(profile, {p}, {theft.destination}), {Spent(p)}, T + DELAY_PRIMARY), "");
    BOOST_TEST_MESSAGE("PERMITTED by option A (recorded): a captured majority removed the honest holders and a captured group's release completed");
    // With the floor at five nobody can ever be removed, and this does not happen.
    ResetPoolState();
    pool.control.min_veto_holders = 5;
    const QSAVEProductionProfile strict = ProfileFor(pool);
    const HeldCoin c4 = MakeHeldCoin(strict, 4);
    ReleaseSpec s;
    s.removals = {MakeRemoval(strict, pool, 0, 5000, {2, 3, 4})};
    BOOST_CHECK_EQUAL(RunPool(strict, BuildRelease(strict, pool, c4, s).tx, {Spent(c4)}, R), errors::QSAVE_VETO_REMOVAL_INVALID);
}

// Option B: a veto needs two holders.
BOOST_AUTO_TEST_CASE(option_b_a_veto_needs_two_holders)
{
    TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
    pool.control.veto_fix = VetoFix::TWO_HOLDERS;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const int before = g_neg;
    std::string debug;
    const HeldCoin coin = MakeHeldCoin(profile, 1);
    const BuiltRelease release = BuildRelease(profile, pool, coin);
    BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), "");
    const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);

    // One captured holder blocks nothing: its veto alone is not a veto.
    {
        VetoSpec alone;
        alone.holder = 2;
        const BuiltVeto v = BuildVeto(profile, pool, {pending}, alone);
        BOOST_CHECK(!ScriptsAccept(v.tx, {Spent(pending)})); // the script wants two signatures
        Expect(RunPool(profile, v.tx, {Spent(pending)}, R + 1, &debug), errors::QSAVE_VETO_HOLDER_INVALID, "one holder under the two-holder rule", debug, "the two-holder rule needs a second holder");
        // ... and the release it tried to stop completes.
        BOOST_CHECK_EQUAL(RunPool(profile, BuildCompletion(profile, {pending}, {ReleaseSpec{}.destination}), {Spent(pending)}, R + DELAY_PRIMARY), "");
    }
    // Two holders, in one transaction.
    VetoSpec both;
    both.holder = 0;
    both.holder2 = 2;
    const BuiltVeto veto = BuildVeto(profile, pool, {pending}, both);
    BOOST_CHECK(ScriptsAccept(veto.tx, {Spent(pending)}));
    BOOST_REQUIRE_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, R + 1), "");
    BOOST_CHECK(veto.tx.vout[0].scriptPubKey == coin.txout.scriptPubKey); // straight back to the output it came from
    BOOST_TEST_MESSAGE("two-holder veto of one pending output: " << GetTransactionWeight(CTransaction{veto.tx}) << " weight units in OP_RETURN outputs");
    {
        VetoSpec s = both;
        s.omit_second_pq = true;
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_AUTH_INVALID, "two classical signatures and one Profile S signature");
        s = both;
        s.omit_second_classical = true;
        BOOST_CHECK(!ScriptsAccept(BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}));
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_RECORD_INVALID, "two Profile S signatures and one classical signature");
        s = both;
        s.pq_signer2 = pool.veto[1]; // the named second holder's classical key, another holder's Profile S key
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_AUTH_INVALID, "the second holder's Profile S signature by another holder");
        s = both;
        s.classical_signer2 = pool.veto[1]; // the record says holder 2; the classical signature is holder 1's
        BOOST_CHECK(ScriptsAccept(BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}));
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_AUTH_INVALID, "the classical signer is not the holder the record names");
        s = both;
        s.pq_signer = pool.veto[0];
        s.pq_signer2 = pool.veto[0]; // one holder's Profile S key twice
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_AUTH_INVALID, "one holder's Profile S signature in both places");
        s = both;
        s.holder = 2;
        s.holder2 = 2; // one holder twice: not a record
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_RECORD_INVALID, "one holder named twice");
        s = both;
        s.holder = 2;
        s.holder2 = 0; // descending: not a record
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_RECORD_INVALID, "holders out of order");
        s = both;
        s.holder2 = 3; // no such holder
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_HOLDER_INVALID, "a second holder that does not exist");
        Expect(RunPool(profile, veto.tx, {Spent(pending)}, R + DELAY_PRIMARY), errors::QSAVE_VETO_TOO_LATE, "two holders, after the delay");
        s = both;
        s.output_override = [](size_t) { return std::optional<CScript>{CScript() << OP_0 << Bytes(20, 0x66)}; };
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, "two holders paying elsewhere");
    }
    {
        // A two-holder record under a structure that has no such rule.
        TestPool plain = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
        const QSAVEProductionProfile plain_profile = ProfileFor(plain);
        const HeldCoin c = MakeHeldCoin(plain_profile, 1);
        const BuiltRelease r = BuildRelease(plain_profile, plain, c);
        const TemplateCoin p = CoinFromOutput(plain_profile, r.tx, 0, r.first_output_meta, R);
        Expect(RunPool(plain_profile, BuildVeto(plain_profile, plain, {p}, both).tx, {Spent(p)}, R + 1, &debug), errors::QSAVE_VETO_HOLDER_INVALID, "a second holder without the two-holder rule", debug, "a second holder without the two-holder rule");
    }
    // B's own abuse: two captured holders block every time, as one does with no fix.
    {
        TemplateCoin held;
        held.outpoint = coin.outpoint;
        HeldCoin cur = coin;
        for (int round = 0; round < 2; ++round) {
            ReleaseSpec again; // the coin is smaller each round: the two fees of the round before
            again.claimant_amount = 89000 - 2000 * round;
            const BuiltRelease r = BuildRelease(profile, pool, cur, again);
            const std::string got = RunPool(profile, r.tx, {Spent(cur)}, R + 30 * round, &debug);
            BOOST_REQUIRE_MESSAGE(got.empty(), "round " << round << ": " << got << " (" << debug << ")");
            const TemplateCoin p = CoinFromOutput(profile, r.tx, 0, r.first_output_meta, R + 30 * round);
            VetoSpec captured;
            captured.holder = 1;
            captured.holder2 = 2;
            const BuiltVeto v = BuildVeto(profile, pool, {p}, captured);
            BOOST_REQUIRE_EQUAL(RunPool(profile, v.tx, {Spent(p)}, R + 30 * round + 1), "");
            cur.outpoint = COutPoint{v.tx.GetHash(), 0};
            cur.txout = v.tx.vout[0];
            cur.height = R + 30 * round + 1 - 18 + 18 - 18; // old enough for the next round's challenge period
        }
        BOOST_TEST_MESSAGE("PERMITTED by option B: two captured holders returned the same coin twice");
    }
    BOOST_TEST_MESSAGE("option B: " << (g_neg - before) << " refusals checked");
}

// A together with C, both variants of A.
BOOST_AUTO_TEST_CASE(a_together_with_c)
{
    constexpr uint32_t CONFIRM = 10;
    const CScript destination = ReleaseSpec{}.destination;
    const int before = g_neg;
    // ---- A by certificate, with C.
    {
        TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 5);
        pool.control.veto_fix = VetoFix::REMOVAL_BY_OTHERS_AND_LAPSE;
        pool.control.min_veto_holders = 3;
        pool.control.veto_confirm_blocks = CONFIRM;
        const QSAVEProductionProfile profile = ProfileFor(pool);
        const HeldCoin coin = MakeHeldCoin(profile, 1);
        ReleaseSpec s;
        s.excluded_veto = 1u << 4;
        s.removals = {MakeRemoval(profile, pool, 4, 5000, {0, 1, 2})};
        const BuiltRelease release = BuildRelease(profile, pool, coin, s);
        BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), "");
        const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
        VetoSpec removed;
        removed.holder = 4;
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, removed).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_HOLDER_INVALID, "A with C: a first veto by the removed holder");
        VetoSpec first;
        first.holder = 0;
        const BuiltVeto veto = BuildVeto(profile, pool, {pending}, first);
        BOOST_REQUIRE_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, R + 1), "");
        BOOST_CHECK(veto.output_meta[0].kind == TemplateKind::VETOED);
        const TemplateCoin vetoed = CoinFromOutput(profile, veto.tx, 0, veto.output_meta[0], R + 1);
        VetoSpec confirm;
        confirm.action = 2;
        confirm.holder = 4;
        Expect(RunPool(profile, BuildVeto(profile, pool, {vetoed}, confirm).tx, {Spent(vetoed)}, R + 2), errors::QSAVE_VETO_HOLDER_INVALID, "A with C: a confirmation by the removed holder");
        confirm.holder = 0;
        Expect(RunPool(profile, BuildVeto(profile, pool, {vetoed}, confirm).tx, {Spent(vetoed)}, R + 2), errors::QSAVE_VETO_HOLDER_INVALID, "A with C: a confirmation by the holder who vetoed");
        confirm.holder = 1;
        const BuiltVeto confirmed = BuildVeto(profile, pool, {vetoed}, confirm);
        BOOST_CHECK_EQUAL(RunPool(profile, confirmed.tx, {Spent(vetoed)}, R + 2), "");
        BOOST_CHECK(confirmed.tx.vout[0].scriptPubKey == coin.txout.scriptPubKey);
        // Unconfirmed, the veto lapses and the release completes, no earlier than either period.
        const int LAPSE = std::max(R + static_cast<int>(DELAY_PRIMARY), R + 1 + static_cast<int>(CONFIRM));
        Expect(RunPool(profile, BuildCompletion(profile, {vetoed}, {destination}), {Spent(vetoed)}, LAPSE - 1), errors::QSAVE_RELEASE_TIMELOCK, "A with C: completion one block before the lapse");
        BOOST_CHECK_EQUAL(RunPool(profile, BuildCompletion(profile, {vetoed}, {destination}), {Spent(vetoed)}, LAPSE), "");
    }
    // ---- A recorded, with C.
    {
        ResetPoolState();
        TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 5);
        pool.control.veto_fix = VetoFix::REMOVAL_RECORDED_AND_LAPSE;
        pool.control.min_veto_holders = 3;
        pool.control.veto_confirm_blocks = CONFIRM;
        pool.control.removal_effect_delay_blocks = 0;
        const QSAVEProductionProfile profile = ProfileFor(pool);
        const HeldCoin c1 = MakeHeldCoin(profile, 1);
        ReleaseSpec carry;
        carry.removals = {MakeRemoval(profile, pool, 4, 5000, {0, 1, 2})};
        BOOST_REQUIRE_EQUAL(ConnectPool(profile, BuildRelease(profile, pool, c1, carry).tx, {Spent(c1)}, R), "");
        // With no effect delay the removal is in force from the next block.
        const HeldCoin c2 = MakeHeldCoin(profile, 2, 100000, R + 1 - 18);
        Expect(RunPool(profile, BuildRelease(profile, pool, c2).tx, {Spent(c2)}, R + 1), errors::QSAVE_VETO_REMOVAL_INVALID, "recorded A with C: a release that keeps the removed holder");
        ReleaseSpec s;
        s.excluded_veto = 1u << 4;
        const BuiltRelease release = BuildRelease(profile, pool, c2, s);
        BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(c2)}, R + 1), "");
        const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R + 1);
        VetoSpec first;
        first.holder = 2;
        const BuiltVeto veto = BuildVeto(profile, pool, {pending}, first);
        BOOST_REQUIRE_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, R + 2), "");
        const TemplateCoin vetoed = CoinFromOutput(profile, veto.tx, 0, veto.output_meta[0], R + 2);
        VetoSpec confirm;
        confirm.action = 2;
        confirm.holder = 4;
        Expect(RunPool(profile, BuildVeto(profile, pool, {vetoed}, confirm).tx, {Spent(vetoed)}, R + 3), errors::QSAVE_VETO_HOLDER_INVALID, "recorded A with C: a confirmation by the removed holder");
        confirm.holder = 3;
        BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {vetoed}, confirm).tx, {Spent(vetoed)}, R + 3), "");
    }
    BOOST_TEST_MESSAGE("A with C: " << (g_neg - before) << " refusals checked");
}

// Fix C, a defect found by the node run and corrected: a veto's fee is taken
// from the coin, and the pending output held exactly what its completion
// pays. A vetoed output that kept the pending amounts could never be
// completed once the veto lapsed: one holder could freeze a coin for ever.
BOOST_AUTO_TEST_CASE(fix_c_a_lapsed_veto_can_always_be_completed)
{
    constexpr uint32_t CONFIRM = 10;
    const CScript destination = ReleaseSpec{}.destination;
    TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
    pool.control.veto_fix = VetoFix::LAPSE_UNLESS_CONFIRMED;
    pool.control.veto_confirm_blocks = CONFIRM;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const HeldCoin coin = MakeHeldCoin(profile, 1);
    const BuiltRelease release = BuildRelease(profile, pool, coin); // 88,500 to the destination, 10,000 reserve, 500 for the completion
    BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), "");
    const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
    BOOST_REQUIRE_EQUAL(pending.meta.state.destination_amount, 88500);
    // A veto that pays 9,000 in fees: far more than the 500 the release left for its completion.
    VetoSpec costly;
    costly.fee_per_input = 9000;
    const BuiltVeto veto = BuildVeto(profile, pool, {pending}, costly);
    BOOST_REQUIRE_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, R + 1), "");
    BOOST_CHECK_EQUAL(veto.output_meta[0].state.destination_amount, 79500);
    const TemplateCoin vetoed = CoinFromOutput(profile, veto.tx, 0, veto.output_meta[0], R + 1);
    // A vetoed output that keeps the pending amounts (what the rule was before) is not the one the node expects.
    {
        RecoveryScriptMetadata old_form = veto.output_meta[0];
        old_form.state.destination_amount = 88500;
        const CScript old_spk = RecoveryScriptPubKey(BuildRecoveryWitnessScript(old_form, *profile.recovery));
        VetoSpec s = costly;
        s.output_override = [&](size_t) { return std::optional<CScript>{old_spk}; };
        Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, s).tx, {Spent(pending)}, R + 1), errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, "a vetoed output that keeps the destination's full amount");
    }
    // Nobody confirms. After the lapse the release completes: the destination bears the veto's fee.
    const int LAPSE = std::max(R + static_cast<int>(DELAY_PRIMARY), R + 1 + static_cast<int>(CONFIRM));
    const CMutableTransaction done = BuildCompletion(profile, {vetoed}, {destination});
    BOOST_CHECK_EQUAL(done.vout[0].nValue, 79500);
    BOOST_CHECK_EQUAL(done.vout[1].nValue, 10000);
    BOOST_CHECK_EQUAL(vetoed.txout.nValue - done.vout[0].nValue - done.vout[1].nValue, 500); // the completion fee the release set
    BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(vetoed)}, LAPSE), "");
    // A veto cannot take more than the destination was to receive.
    {
        const HeldCoin small = MakeHeldCoin(profile, 2);
        ReleaseSpec s;
        s.claimant_amount = 5000;
        s.destination_amount = 4500;
        s.reserve_amount = 94000;
        const BuiltRelease r = BuildRelease(profile, pool, small, s);
        BOOST_REQUIRE_EQUAL(RunPool(profile, r.tx, {Spent(small)}, R), "");
        const TemplateCoin p = CoinFromOutput(profile, r.tx, 0, r.first_output_meta, R);
        VetoSpec over;
        over.fee_per_input = 4501;
        Expect(RunPool(profile, BuildVeto(profile, pool, {p}, over).tx, {Spent(p)}, R + 1), errors::QSAVE_RECOVERY_FEE_EXCEEDED, "a veto fee above the destination's amount");
        VetoSpec all;
        all.fee_per_input = 4500;
        BOOST_CHECK_EQUAL(RunPool(profile, BuildVeto(profile, pool, {p}, all).tx, {Spent(p)}, R + 1), "");
    }
    // A confirmed veto still returns the coin to the output it came from.
    VetoSpec confirm;
    confirm.action = 2;
    confirm.holder = 1;
    const BuiltVeto back = BuildVeto(profile, pool, {vetoed}, confirm);
    BOOST_CHECK_EQUAL(RunPool(profile, back.tx, {Spent(vetoed)}, R + 2), "");
    BOOST_CHECK(back.tx.vout[0].scriptPubKey == coin.txout.scriptPubKey);
}

// The rate limit: value leaving the pool by the keyholders' releases, per window.
BOOST_AUTO_TEST_CASE(rate_limit_per_window)
{
    constexpr uint32_t WINDOW = 10;
    const CScript destination = ReleaseSpec{}.destination;
    const int before = g_neg;
    TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
    pool.control.rate_limit_sats = 150000;
    pool.control.rate_window_blocks = WINDOW;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    // Three coins of 100,000 released at R: each pending output holds 99,000
    // (89,000 for the claimant and 10,000 reserve), so a completion takes
    // 89,000 out of the pool.
    std::vector<TemplateCoin> pending;
    for (uint8_t i = 0; i < 3; ++i) {
        const HeldCoin c = MakeHeldCoin(profile, 30 + i);
        const BuiltRelease r = BuildRelease(profile, pool, c);
        // A release with a delay takes nothing out: it is not limited and not counted.
        BOOST_REQUIRE_EQUAL(ConnectPool(profile, r.tx, {Spent(c)}, R), "");
        pending.push_back(CoinFromOutput(profile, r.tx, 0, r.first_output_meta, R));
    }
    BOOST_CHECK_EQUAL(TestPoolState().ReleasedInWindow(rec.recovery_profile_hash, WINDOW, R + 1), 0);
    const int C = R + DELAY_PRIMARY;
    const CMutableTransaction done0 = BuildCompletion(profile, {pending[0]}, {destination});
    NoPoolState() = true;
    Expect(RunPool(profile, done0, {Spent(pending[0])}, C), errors::QSAVE_POOL_STATE_MISSING, "a completion checked with no pool state");
    NoPoolState() = false;
    // Two completions in ONE transaction: 178,000 is over the limit.
    Expect(RunPool(profile, BuildCompletion(profile, {pending[0], pending[1]}, {destination, destination}), {Spent(pending[0]), Spent(pending[1])}, C),
           errors::QSAVE_POOL_RATE_LIMIT, "two completions in one transaction, over the limit");
    BOOST_REQUIRE_EQUAL(ConnectPool(profile, done0, {Spent(pending[0])}, C), "");
    BOOST_CHECK_EQUAL(TestPoolState().ReleasedInWindow(rec.recovery_profile_hash, WINDOW, C + 1), 89000);
    // The second, in a later block of the same window.
    const CMutableTransaction done1 = BuildCompletion(profile, {pending[1]}, {destination});
    Expect(RunPool(profile, done1, {Spent(pending[1])}, C + 1), errors::QSAVE_POOL_RATE_LIMIT, "a second completion in the window");
    Expect(RunPool(profile, done1, {Spent(pending[1])}, C + WINDOW - 1), errors::QSAVE_POOL_RATE_LIMIT, "the last block of the window");
    // Two transactions of one block, each within the limit alone: the block rule.
    {
        PoolBlockEffects block;
        block.released.push_back({rec.recovery_profile_hash, 89000});
        BOOST_CHECK(CheckPoolBlockRate(rec, &TestPoolState(), C + WINDOW, block));
        block.released.push_back({rec.recovery_profile_hash, 89000});
        BOOST_CHECK(!CheckPoolBlockRate(rec, &TestPoolState(), C + WINDOW, block));
        ++g_neg;
    }
    // When the window has moved past the first completion, the second is valid.
    BOOST_REQUIRE_EQUAL(ConnectPool(profile, done1, {Spent(pending[1])}, C + WINDOW), "");
    // A reorganisation that removes it gives the room back.
    const CMutableTransaction done2 = BuildCompletion(profile, {pending[2]}, {destination});
    Expect(RunPool(profile, done2, {Spent(pending[2])}, C + WINDOW + 1), errors::QSAVE_POOL_RATE_LIMIT, "a third completion while the second is in the window");
    DisconnectPoolHeight(C + WINDOW);
    BOOST_CHECK_EQUAL(RunPool(profile, done2, {Spent(pending[2])}, C + WINDOW + 1), "");
    // The owner's own release is never limited and never counted.
    {
        BOOST_REQUIRE_EQUAL(ConnectPool(profile, done1, {Spent(pending[1])}, C + WINDOW), "");
        const HeldCoin own = MakeHeldCoin(profile, 40, 5000000);
        const CMutableTransaction owner = BuildOwnerRelease(profile, own, {own.source}, own.nonce, CScript() << OP_0 << Bytes(20, 0x44));
        BOOST_CHECK_EQUAL(ConnectPool(profile, owner, {Spent(own)}, C + WINDOW + 1), "");
        BOOST_CHECK_EQUAL(TestPoolState().ReleasedInWindow(rec.recovery_profile_hash, WINDOW, C + WINDOW + 2), 89000);
    }
    // A vetoed release never left: it is not counted.
    {
        const HeldCoin c = MakeHeldCoin(profile, 41, 100000, C + WINDOW + 2 - 18);
        const BuiltRelease r = BuildRelease(profile, pool, c);
        BOOST_REQUIRE_EQUAL(ConnectPool(profile, r.tx, {Spent(c)}, C + WINDOW + 2), "");
        const TemplateCoin p = CoinFromOutput(profile, r.tx, 0, r.first_output_meta, C + WINDOW + 2);
        BOOST_REQUIRE_EQUAL(ConnectPool(profile, BuildVeto(profile, pool, {p}).tx, {Spent(p)}, C + WINDOW + 3), "");
        BOOST_CHECK_EQUAL(TestPoolState().ReleasedInWindow(rec.recovery_profile_hash, WINDOW, C + WINDOW + 4), 89000);
    }
    // A level with no delay takes the value out at the release itself.
    {
        ResetPoolState();
        TestPool draft = DraftStructure();
        draft.control.rate_limit_sats = 100000;
        draft.control.rate_window_blocks = WINDOW;
        const QSAVEProductionProfile dp = ProfileFor(draft);
        const HeldCoin a = MakeHeldCoin(dp, 50), b = MakeHeldCoin(dp, 51);
        BOOST_REQUIRE_EQUAL(ConnectPool(dp, BuildRelease(dp, draft, a).tx, {Spent(a)}, R), "");
        BOOST_CHECK_EQUAL(TestPoolState().ReleasedInWindow(dp.recovery->recovery_profile_hash, WINDOW, R + 1), 90000); // 100,000 less the 10,000 reserve
        Expect(RunPool(dp, BuildRelease(dp, draft, b).tx, {Spent(b)}, R + 1), errors::QSAVE_POOL_RATE_LIMIT, "a second release at once in the window");
        BOOST_CHECK_EQUAL(RunPool(dp, BuildRelease(dp, draft, b).tx, {Spent(b)}, R + WINDOW), "");
    }
    // A delayed release that alone is over the limit could be made pending
    // and never completed: it is refused at the release.
    {
        const auto with_limit = [&](CAmount limit) {
            ResetPoolState();
            TestPool p = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
            p.control.rate_limit_sats = limit;
            p.control.rate_window_blocks = WINDOW;
            return p;
        };
        // The default release: 89,000 for the claimant, 10,000 reserve.
        {
            const TestPool over = with_limit(88999);
            const QSAVEProductionProfile op = ProfileFor(over);
            const HeldCoin c = MakeHeldCoin(op, 60);
            Expect(RunPool(op, BuildRelease(op, over, c).tx, {Spent(c)}, R), errors::QSAVE_POOL_RATE_LIMIT,
                   "a delayed release one satoshi over the limit");
        }
        {
            const TestPool at = with_limit(89000);
            const QSAVEProductionProfile ap = ProfileFor(at);
            const HeldCoin c = MakeHeldCoin(ap, 61);
            const BuiltRelease r = BuildRelease(ap, at, c);
            BOOST_REQUIRE_EQUAL(ConnectPool(ap, r.tx, {Spent(c)}, R), "");
            const TemplateCoin p = CoinFromOutput(ap, r.tx, 0, r.first_output_meta, R);
            BOOST_CHECK_EQUAL(TestPoolState().ReleasedInWindow(ap.recovery->recovery_profile_hash, WINDOW, R + DELAY_PRIMARY), 0);
            BOOST_REQUIRE_EQUAL(ConnectPool(ap, BuildCompletion(ap, {p}, {destination}), {Spent(p)}, R + DELAY_PRIMARY), "");
            BOOST_CHECK_EQUAL(TestPoolState().ReleasedInWindow(ap.recovery->recovery_profile_hash, WINDOW, R + DELAY_PRIMARY + 1), 89000);
        }
    }
    BOOST_TEST_MESSAGE("rate limit: " << (g_neg - before) << " refusals checked");
}

// The base rule permits no input beside the pool's own, so a
// release, a veto or a completion cannot be fee-funded from outside. Shown,
// not changed.
BOOST_AUTO_TEST_CASE(a_fee_input_from_outside_the_pool_is_refused)
{
    const TestPool pool = PrimaryBackup(2, 3, DELAY_PRIMARY, DELAY_BACKUP, 3);
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const CScript destination = ReleaseSpec{}.destination;
    SpentCoin fee_coin;
    fee_coin.outpoint = COutPoint{Txid::FromUint256(uint256{0xfe}), 0};
    fee_coin.txout = CTxOut{50000, CScript() << OP_0 << Bytes(20, 0x31)}; // an ordinary P2WPKH coin
    fee_coin.height = 120;
    const auto add_fee_input = [&](CMutableTransaction& tx) {
        CTxIn in;
        in.prevout = fee_coin.outpoint;
        tx.vin.push_back(in);
    };
    const HeldCoin coin = MakeHeldCoin(profile, 1);
    ReleaseSpec s;
    s.after_pq = add_fee_input;
    Expect(RunPool(profile, BuildRelease(profile, pool, coin, s).tx, {Spent(coin), fee_coin}, R), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, "a release with a fee input from outside the pool");
    const BuiltRelease release = BuildRelease(profile, pool, coin);
    BOOST_REQUIRE_EQUAL(RunPool(profile, release.tx, {Spent(coin)}, R), "");
    const TemplateCoin pending = CoinFromOutput(profile, release.tx, 0, release.first_output_meta, R);
    VetoSpec v;
    v.after_pq = add_fee_input;
    Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, v).tx, {Spent(pending), fee_coin}, R + 1), errors::QSAVE_VETO_RECORD_INVALID, "a veto with a fee input from outside the pool");
    CMutableTransaction done = BuildCompletion(profile, {pending}, {destination});
    add_fee_input(done);
    Expect(RunPool(profile, done, {Spent(pending), fee_coin}, R + DELAY_PRIMARY), errors::MALFORMED_QSAVE_RELEASE_WITNESS, "a completion with a fee input from outside the pool");
    CMutableTransaction owner = BuildOwnerRelease(profile, coin, {coin.source}, coin.nonce, CScript() << OP_0 << Bytes(20, 0x44));
    add_fee_input(owner);
    Expect(RunPool(profile, owner, {Spent(coin), fee_coin}, 150), errors::MALFORMED_QSAVE_RELEASE_WITNESS, "the owner's release with a fee input from outside the pool");
}

BOOST_AUTO_TEST_SUITE_END()
