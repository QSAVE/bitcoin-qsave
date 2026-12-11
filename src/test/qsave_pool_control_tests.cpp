// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the recovery pool's control structure as profile data
// (consensus/qsave/recovery/pool.h). Three structures, each a set of profile
// values and nothing else:
//   (i)   2-of-3 primary + 2-of-3 backup, delays, veto holders
//   (ii)  3-of-5 primary + 3-of-5 backup, delays, veto holders
//   (iii) the protective-recovery draft: two groups of five, three from each,
//         both required, no delay, no veto holder
// Every transaction here carries REAL signatures: classical ECDSA that the
// script interpreter accepts, and SLH-DSA-SHA2-128s (a test choice) through
// the consensus verifier. Each negative names the node's reject reason.
//
// PROVISIONAL: no threshold, delay or veto-holder count here is final; each may change.

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <set>

using namespace qsave_pool_test;

namespace {

struct PoolSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    PoolSetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

constexpr uint32_t ENTRY_HEIGHT = 150;
constexpr int CHALLENGE = 18;                       // class 3 of the regtest policy table
constexpr int RELEASE_HEIGHT = ENTRY_HEIGHT + CHALLENGE;

std::string WireHex(const uint256& v) { return HexStr(std::span<const unsigned char>{v.begin(), 32}); }

int g_negatives = 0;
void Expect(const std::string& got, const char* want, const std::string& what)
{
    ++g_negatives;
    BOOST_CHECK_MESSAGE(got == want, what << ": got \"" << got << "\", expected \"" << want << "\"");
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_pool_control_tests, PoolSetup)

// The ten Profile S key hashes pinned in the regtest profile are the hashes of
// the keys this test code derives. (The secret keys are test values.)
BOOST_AUTO_TEST_CASE(pinned_key_hashes_are_the_test_keys)
{
    const PoolControl pinned = RegtestDefaultPoolControl();
    BOOST_REQUIRE_EQUAL(pinned.groups.size(), 2U);
    const char* const roles[2] = {"recovery-pool", "supervisor-pool"};
    for (size_t g = 0; g < 2; ++g) {
        BOOST_REQUIRE_EQUAL(pinned.groups[g].members.size(), 5U);
        for (uint32_t i = 0; i < 5; ++i) {
            const Holder h{roles[g], i};
            BOOST_TEST_MESSAGE("pq key hash " << roles[g] << " " << i << " " << WireHex(PqKeyFor(h).hash));
            BOOST_CHECK(pinned.groups[g].members[i].pq_key_hash == PqKeyFor(h).hash);
            BOOST_CHECK(pinned.groups[g].members[i].classical == ClassicalKey(h).GetPubKey());
        }
    }
}

BOOST_AUTO_TEST_CASE(three_structures_are_profile_values)
{
    const TestPool two_of_three = PrimaryBackup(2, 3, /*delay_primary=*/6, /*delay_backup=*/20, /*n_veto=*/3);
    const TestPool three_of_five = PrimaryBackup(3, 5, 6, 20, 3);
    const TestPool draft = DraftStructure();
    std::set<uint256> hashes, profile_hashes;
    for (const TestPool* pool : {&two_of_three, &three_of_five, &draft}) {
        std::string error;
        BOOST_CHECK_MESSAGE(ValidatePoolControl(pool->control, error), error);
        const std::vector<unsigned char> enc = pool->control.Encode();
        const std::optional<PoolControl> back = DecodePoolControl(enc);
        BOOST_REQUIRE(back.has_value());
        BOOST_CHECK(back->Encode() == enc);
        BOOST_CHECK(*back == pool->control);
        hashes.insert(PoolControlHash(pool->control));
        const QSAVEProductionProfile profile = ProfileFor(*pool);
        BOOST_CHECK(profile.recovery->control == pool->control);
        profile_hashes.insert(profile.recovery->recovery_profile_hash);
        // one byte of the encoding changed: another hash, so another profile
        std::vector<unsigned char> changed = enc;
        changed.back() ^= 1;
        BOOST_CHECK(!DecodePoolControl(changed).has_value() || PoolControlHash(*DecodePoolControl(changed)) != PoolControlHash(pool->control));
        // a trailing byte, and every truncation, do not decode
        std::vector<unsigned char> longer = enc;
        longer.push_back(0);
        BOOST_CHECK(!DecodePoolControl(longer).has_value());
        for (size_t len = 0; len < enc.size(); len += 7) {
            BOOST_CHECK(!DecodePoolControl(std::span<const unsigned char>{enc.data(), len}).has_value());
        }
    }
    BOOST_CHECK_EQUAL(hashes.size(), 3U);         // the structure is inside the hash
    BOOST_CHECK_EQUAL(profile_hashes.size(), 3U); // and so inside the recovery profile hash
    BOOST_CHECK(draft.control == RegtestDefaultPoolControl());

    // The draft structure gives, byte for byte, the script of the fixed
    // 3-of-5 + 3-of-5 template the data-driven one replaces.
    {
        const QSAVEProductionProfile profile = ProfileFor(draft);
        const HeldCoin coin = MakeHeldCoin(profile, 1);
        const auto u = [](const uint256& v) { return Bytes(v.begin(), v.end()); };
        CScript old;
        old << Bytes{0x02, 0x00} << u(coin.meta.network_id) << OP_2DROP;
        old << u(coin.meta.activation_id) << u(coin.meta.recovery_profile_id) << OP_2DROP;
        old << u(coin.meta.recovery_policy_id) << u(coin.meta.recovery_id) << OP_2DROP;
        old << u(coin.meta.source_set_hash) << OP_DROP;
        old << OP_IF << OP_1 << OP_ELSE << OP_3;
        for (const PoolMember& m : draft.control.groups[0].members) old << Bytes(m.classical.begin(), m.classical.end());
        old << OP_5 << OP_CHECKMULTISIGVERIFY << OP_3;
        for (const PoolMember& m : draft.control.groups[1].members) old << Bytes(m.classical.begin(), m.classical.end());
        old << OP_5 << OP_CHECKMULTISIG << OP_ENDIF;
        BOOST_CHECK(old == coin.witness_script);
    }
    // The four kinds of one instance have four different scripts, and each
    // parses back to its own kind and state.
    {
        const QSAVEProductionProfile profile = ProfileFor(two_of_three);
        const QSAVERecoveryProfile& rec = *profile.recovery;
        const HeldCoin coin = MakeHeldCoin(profile, 2);
        RecoveryScriptMetadata pending = PendingMetadata(coin.meta, 1, uint256{0x77}, 12345, uint256{0x5c});
        RecoveryScriptMetadata vetoed = pending;
        vetoed.kind = TemplateKind::VETOED;
        vetoed.state.pending_height = 4242;
        vetoed.state.veto_holder = 2;
        const RecoveryScriptMetadata reserve = ReserveMetadata(coin.meta, 3, uint256{0x5c});
        std::set<CScript> scripts;
        for (const RecoveryScriptMetadata* m : std::initializer_list<const RecoveryScriptMetadata*>{&coin.meta, &pending, &vetoed, &reserve}) {
            const CScript s = BuildRecoveryWitnessScript(*m, rec);
            scripts.insert(s);
            const auto parsed = ParseRecoveryWitnessScript(ScriptBytes(s), rec);
            BOOST_REQUIRE(parsed.has_value());
            BOOST_CHECK(parsed->kind == m->kind);
            BOOST_CHECK(parsed->state == m->state);
            BOOST_CHECK(parsed->recovery_id == m->recovery_id);
        }
        BOOST_CHECK_EQUAL(scripts.size(), 4U);
        BOOST_CHECK(OriginMetadata(pending).kind == TemplateKind::RECOVERY);
        BOOST_CHECK(BuildRecoveryWitnessScript(OriginMetadata(pending), rec) == coin.witness_script);
        const RecoveryScriptMetadata pending_of_reserve = PendingMetadata(reserve, 0, uint256{0x77}, 1, uint256{0x5d});
        BOOST_CHECK(BuildRecoveryWitnessScript(OriginMetadata(pending_of_reserve), rec) == BuildRecoveryWitnessScript(reserve, rec));
        // A script of another profile's structure is not a template of this one.
        const QSAVEProductionProfile other = ProfileFor(three_of_five);
        BOOST_CHECK(!ParseRecoveryWitnessScript(ScriptBytes(coin.witness_script), *other.recovery).has_value());
    }
}

BOOST_AUTO_TEST_CASE(control_structure_refusals)
{
    const TestPool good = PrimaryBackup(2, 3, 6, 20, 3);
    int tried = 0, refused = 0;
    const auto refuse = [&](const PoolControl& c, const char* what) {
        ++tried;
        std::string error;
        const bool ok = ValidatePoolControl(c, error);
        BOOST_CHECK_MESSAGE(!ok, what);
        if (!ok) {
            ++refused;
            BOOST_TEST_MESSAGE("  refused (" << what << "): " << error);
        }
        // and a recovery profile that carries it does not validate either
        qsave_test::ProfileOptions options;
        options.control = &c;
        BOOST_CHECK(!qsave_test::BuildRecoveryProfile(1, 100, options).has_value());
    };
    { PoolControl c = good.control; c.groups.clear(); c.levels.clear(); refuse(c, "no group"); }
    { PoolControl c = good.control; c.levels.clear(); refuse(c, "no level"); }
    { PoolControl c = good.control; c.levels[0].groups.clear(); refuse(c, "a level that needs nobody"); }
    { PoolControl c = good.control; c.levels[0].groups = {7}; refuse(c, "a level naming an unknown group"); }
    { PoolControl c = good.control; c.levels[1].groups = {0}; refuse(c, "two levels with the same groups"); }
    { PoolControl c = good.control; c.levels[0].groups = {1, 0}; refuse(c, "groups out of order"); }
    { PoolControl c = good.control; c.groups[0].threshold = 0; refuse(c, "threshold 0"); }
    { PoolControl c = good.control; c.groups[0].threshold = 4; refuse(c, "threshold above the group size"); }
    { PoolControl c = good.control; c.groups[1].members[0] = c.groups[0].members[0]; refuse(c, "one holder in both groups"); }
    { PoolControl c = good.control; c.veto_holders[0] = c.groups[0].members[1]; refuse(c, "a keyholder who is also a veto holder"); }
    { PoolControl c = good.control; c.groups[1].members[0].pq_key_hash = c.groups[0].members[0].pq_key_hash; refuse(c, "one Profile S key in two seats"); }
    { PoolControl c = good.control; c.groups[1].members[0].classical = c.groups[0].members[0].classical; refuse(c, "one classical key in two seats"); }
    { PoolControl c = good.control; c.groups[0].members[0].pq_key_hash.SetNull(); refuse(c, "a null Profile S key hash"); }
    { PoolControl c = good.control; c.groups[0].members[0].classical = CPubKey{}; refuse(c, "an invalid classical key"); }
    { PoolControl c = good.control; c.levels[0].delay_blocks = 0; refuse(c, "a level with no delay while veto holders exist"); }
    { PoolControl c = good.control; c.veto_confirm_blocks = 5; refuse(c, "a veto-fix value while the fix is off"); }
    { PoolControl c = good.control; c.veto_fix = static_cast<VetoFix>(9); refuse(c, "an unknown veto fix"); }
    { PoolControl c = good.control; c.veto_fix = VetoFix::LAPSE_UNLESS_CONFIRMED; refuse(c, "lapse with no confirmation period"); }
    { PoolControl c = good.control; c.veto_fix = VetoFix::REMOVAL_BY_OTHERS; refuse(c, "removal with no floor"); }
    { PoolControl c = good.control; c.owner_beats_pending = 2; refuse(c, "a switch that is not 0 or 1"); }
    { PoolControl c = good.control; c.profile_change_enabled = 1; refuse(c, "a profile change by nobody"); }
    { PoolControl c = good.control; c.rate_limit_sats = 1000; refuse(c, "a rate limit with no window"); }
    { PoolControl c = good.control; c.rate_limit_sats = -1; c.rate_window_blocks = 10; refuse(c, "a negative rate limit"); }
    {   // the switch whose rule is not built: well-formed values are refused too
        PoolControl c = good.control;
        c.profile_change_enabled = 1;
        c.profile_change_groups = {0, 1};
        c.profile_change_delay_blocks = 20;
        refuse(c, "a well-formed profile-change switch (not built: fail closed)");
        // the rate limit is built: a well-formed one validates
        c = good.control;
        c.rate_limit_sats = 1000000;
        c.rate_window_blocks = 144;
        std::string error;
        BOOST_CHECK_MESSAGE(ValidatePoolControl(c, error), error);
    }
    // The veto-fix byte is a set of bits and only seven values exist.
    for (const int v : {5, 6, 7, 9, 11, 12, 13, 14, 15, 16, 255}) {
        PoolControl c = good.control;
        c.veto_fix = static_cast<VetoFix>(v);
        c.min_veto_holders = 2;
        c.veto_confirm_blocks = 5;
        refuse(c, "a veto-fix value that is not one of the seven");
    }
    { PoolControl c = good.control; c.veto_fix = VetoFix::TWO_HOLDERS; c.veto_confirm_blocks = 5; refuse(c, "a confirmation period under the two-holder rule"); }
    { PoolControl c = good.control; c.veto_fix = VetoFix::TWO_HOLDERS; c.min_veto_holders = 2; refuse(c, "a floor under the two-holder rule"); }
    { PoolControl c = good.control; c.veto_fix = VetoFix::REMOVAL_BY_OTHERS; c.min_veto_holders = 2; c.removal_effect_delay_blocks = 5; refuse(c, "an effect delay under the certificate variant"); }
    { PoolControl c = good.control; c.veto_fix = VetoFix::REMOVAL_BY_OTHERS_AND_LAPSE; c.min_veto_holders = 1; c.veto_confirm_blocks = 5; refuse(c, "removal with the lapse rule and a floor of one"); }
    { PoolControl c = good.control; c.veto_fix = VetoFix::REMOVAL_RECORDED_AND_LAPSE; c.min_veto_holders = 2; refuse(c, "removal with the lapse rule and no confirmation period"); }
    { PoolControl c = good.control; c.veto_fix = VetoFix::LAPSE_UNLESS_CONFIRMED; c.veto_confirm_blocks = 5; c.removal_effect_delay_blocks = 3; refuse(c, "an effect delay with no removal rule"); }
    { PoolControl c = good.control; c.pq_entry.signature_bytes = 7855; refuse(c, "a signature length that is not the parameter set's"); }
    { PoolControl c = good.control; c.pq_entry.parameter_set = 99; refuse(c, "an unknown parameter set"); }
    { PoolControl c = good.control; c.pq_entry.verify_cost = 1; refuse(c, "a verification cost below the worst case"); }
    { PoolControl c = good.control; c.version = 2; refuse(c, "an unknown version"); }
    {   // 256s keyholders in two groups of 16 with threshold 16: the authorization is too large for the carrier
        TestPool big = BasePool();
        AddGroup(big, 16, "recovery-pool", 0, 16);
        AddGroup(big, 16, "supervisor-pool", 0, 16);
        big.control.levels.push_back(PoolLevel{{0, 1}, 0});
        big.control.pq_entry.parameter_set = 24;
        big.control.pq_entry.public_key_bytes = 64;
        big.control.pq_entry.signature_bytes = 29792;
        big.control.pq_entry.verify_cost = registered::WorstCaseVerifyCompressions(24, 32, 0);
        refuse(big.control, "an authorization that does not fit the carrier");
    }
    BOOST_TEST_MESSAGE("control structure refusals: " << tried << " tried, " << refused << " refused");
    BOOST_CHECK_EQUAL(tried, refused);

    // Structures that ARE allowed and are neither (i), (ii) nor (iii): the
    // structure is data, so these need no code.
    {
        TestPool three_groups = BasePool(); // any two of three groups, as three levels
        AddGroup(three_groups, 2, "recovery-pool", 0, 3);
        AddGroup(three_groups, 1, "supervisor-pool", 0, 2);
        AddGroup(three_groups, 4, "third-pool", 0, 7);
        three_groups.control.levels = {PoolLevel{{0, 1}, 3}, PoolLevel{{0, 2}, 5}, PoolLevel{{1, 2}, 9}};
        AddVetoHolders(three_groups, 5);
        std::string error;
        BOOST_CHECK_MESSAGE(ValidatePoolControl(three_groups.control, error), error);
        TestPool one_of_one = BasePool();
        AddGroup(one_of_one, 1, "recovery-pool", 0, 1);
        one_of_one.control.levels = {PoolLevel{{0}, 0}};
        BOOST_CHECK_MESSAGE(ValidatePoolControl(one_of_one.control, error), error);
    }
}

//! Everything that applies to one structure.
static void RunStructure(const TestPool& pool, const std::string& name)
{
    BOOST_TEST_MESSAGE("structure " << name);
    const int before = g_negatives;
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const PoolControl& control = rec.control;
    uint8_t salt = 10;

    for (uint8_t L = 0; L < control.levels.size(); ++L) {
        const PoolLevel& level = control.levels[L];
        const uint32_t delay = level.delay_blocks;
        const size_t n_sigs = PoolLevelSignatureCount(control, L);
        const std::string at = name + ", level " + std::to_string(L);
        const HeldCoin coin = MakeHeldCoin(profile, salt++);
        ReleaseSpec base;
        base.level = L;

        // ---- The honest release.
        const BuiltRelease good = BuildRelease(profile, pool, coin, base);
        BOOST_CHECK_MESSAGE(ScriptsAccept(good.tx, {Spent(coin)}), at << ": the classical lock");
        BOOST_CHECK_EQUAL(RunPool(profile, good.tx, {Spent(coin)}, RELEASE_HEIGHT), "");
        BOOST_TEST_MESSAGE("  level " << int{L} << ": " << n_sigs << " signatures of each kind, delay " << delay << ", release "
                           << GetTransactionWeight(CTransaction{good.tx}) << " weight units");
        // Any other qualifying set of members releases too (the last `threshold` of each group).
        {
            ReleaseSpec s = base;
            for (uint8_t g : level.groups) {
                std::vector<uint8_t> last;
                const size_t n = control.groups[g].members.size(), m = control.groups[g].threshold;
                for (size_t i = n - m; i < n; ++i) last.push_back(static_cast<uint8_t>(i));
                s.classical.push_back(last);
            }
            const BuiltRelease other = BuildRelease(profile, pool, coin, s);
            BOOST_CHECK(ScriptsAccept(other.tx, {Spent(coin)}));
            BOOST_CHECK_EQUAL(RunPool(profile, other.tx, {Spent(coin)}, RELEASE_HEIGHT), "");
        }

        // ---- Below a group's threshold.
        {
            ReleaseSpec s = base;
            for (uint8_t g : level.groups) {
                std::vector<uint8_t> members;
                for (uint8_t i = 0; i < control.groups[g].threshold; ++i) members.push_back(i);
                s.classical.push_back(members);
            }
            s.classical[0].pop_back(); // one classical signature short in the first group, and one Profile S short with it
            const BuiltRelease t = BuildRelease(profile, pool, coin, s);
            BOOST_CHECK(!ScriptsAccept(t.tx, {Spent(coin)}));
            Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::MALFORMED_QSAVE_RELEASE_WITNESS, at + ": one classical signature short");
            ReleaseSpec q = base; // classical complete, Profile S one short
            q.classical = s.classical;
            q.classical[0].push_back(static_cast<uint8_t>(control.groups[level.groups[0]].threshold - 1));
            q.pq = s.classical;
            const BuiltRelease t2 = BuildRelease(profile, pool, coin, q);
            BOOST_CHECK(ScriptsAccept(t2.tx, {Spent(coin)}));
            Expect(RunPool(profile, t2.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": one Profile S signature short");
        }

        // ---- The right count from the wrong group.
        {
            // Every seat of the level's first group signed, classically and
            // with Profile S, by members of a group that is not in the level
            // (or, when the level takes every group, by members of another
            // group of the level).
            const uint8_t own = level.groups[0];
            const uint8_t other = static_cast<uint8_t>((own + 1) % control.groups.size());
            ReleaseSpec s = base;
            const uint8_t m = control.groups[own].threshold;
            for (uint8_t i = 0; i < m; ++i) {
                const Holder stranger = pool.groups[other][pool.groups[other].size() - 1 - (i % pool.groups[other].size())];
                s.classical_impostor[{0, i}] = stranger;
                s.pq_impostor[{0, i}] = stranger;
            }
            const BuiltRelease t = BuildRelease(profile, pool, coin, s);
            BOOST_CHECK(!ScriptsAccept(t.tx, {Spent(coin)}));
            Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": signed by another group's members");
            // Classical signatures right; the Profile S signatures are another
            // group's, stated honestly under that group's own seats.
            ReleaseSpec q = base;
            const BuiltRelease honest = BuildRelease(profile, pool, coin, base);
            PoolAuth wrong;
            wrong.purpose = PoolPurpose::RELEASE;
            for (const PoolAuthSignature& sig : honest.auth.signatures) {
                PoolAuthSignature w = sig;
                if (sig.signer.group == own) {
                    w = PqSign(control, pool.groups[other][sig.signer.member], PoolSigner{other, sig.signer.member}, honest.cert_hash);
                }
                wrong.signatures.push_back(w);
            }
            std::sort(wrong.signatures.begin(), wrong.signatures.end(), [](const auto& a, const auto& b) { return a.signer < b.signer; });
            bool ascending = true;
            for (size_t i = 1; i < wrong.signatures.size(); ++i) ascending = ascending && wrong.signatures[i - 1].signer < wrong.signatures[i].signer;
            if (ascending) {
                q.reuse_auth = wrong;
                const BuiltRelease t2 = BuildRelease(profile, pool, coin, q);
                BOOST_CHECK(ScriptsAccept(t2.tx, {Spent(coin)}));
                Expect(RunPool(profile, t2.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": Profile S signatures from the wrong group");
            }
        }
        // Profile S signers that are not the classical signers, inside one group.
        if (control.groups[level.groups[0]].members.size() > control.groups[level.groups[0]].threshold) {
            ReleaseSpec s = base;
            const BuiltRelease honest = BuildRelease(profile, pool, coin, base); // seats 0..m-1
            s.pq = Seats{};
            for (uint8_t g : level.groups) {
                std::vector<uint8_t> members;
                for (uint8_t i = 0; i < control.groups[g].threshold; ++i) members.push_back(i);
                s.pq.push_back(members);
            }
            s.pq[0].back() = static_cast<uint8_t>(control.groups[level.groups[0]].members.size() - 1); // a member who did not sign classically
            const BuiltRelease t = BuildRelease(profile, pool, coin, s);
            BOOST_CHECK(ScriptsAccept(t.tx, {Spent(coin)}));
            Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": a Profile S signer with no classical signature");
        }

        // ---- A signature over another transaction.
        {
            ReleaseSpec s = base; // lock time changed after the Profile S signatures; classical signatures made after it
            s.after_pq = [](CMutableTransaction& tx) { tx.nLockTime = 7; };
            const BuiltRelease t = BuildRelease(profile, pool, coin, s);
            BOOST_CHECK(ScriptsAccept(t.tx, {Spent(coin)}));
            Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": lock time changed after the Profile S signatures");
            const HeldCoin other_coin = MakeHeldCoin(profile, salt++);
            const BuiltRelease other = BuildRelease(profile, pool, other_coin, base);
            BOOST_CHECK_EQUAL(RunPool(profile, other.tx, {Spent(other_coin)}, RELEASE_HEIGHT), "");
            ReleaseSpec r = base; // the complete, valid authorization of another coin's release
            r.reuse_auth = other.auth;
            const BuiltRelease t2 = BuildRelease(profile, pool, coin, r);
            BOOST_CHECK(ScriptsAccept(t2.tx, {Spent(coin)}));
            Expect(RunPool(profile, t2.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": the authorization of another release");
            ReleaseSpec d = base; // another destination, same amounts
            d.destination = CScript() << OP_0 << Bytes(20, 0x66);
            d.reuse_auth = good.auth;
            const BuiltRelease t3 = BuildRelease(profile, pool, coin, d);
            Expect(RunPool(profile, t3.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": the destination changed under the same signatures");
        }

        // ---- A key not in the profile.
        {
            ReleaseSpec s = base; // a Profile S key that hashes to nothing the profile names, under a real seat
            s.pq_impostor[{0, 0}] = Holder{"outsider", 0};
            const BuiltRelease t = BuildRelease(profile, pool, coin, s);
            BOOST_CHECK(ScriptsAccept(t.tx, {Spent(coin)}));
            std::string debug;
            Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT, &debug), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": a Profile S key not in the profile");
            BOOST_CHECK_EQUAL(debug, "pool-auth-key-not-in-profile");
            ReleaseSpec c = base; // a classical key not in the profile
            c.classical_impostor[{0, 0}] = Holder{"outsider", 0};
            const BuiltRelease t2 = BuildRelease(profile, pool, coin, c);
            BOOST_CHECK(!ScriptsAccept(t2.tx, {Spent(coin)}));
            Expect(RunPool(profile, t2.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": a classical key not in the profile");
        }
        // One holder's Profile S signature twice in place of two holders'.
        if (n_sigs >= 2) {
            ReleaseSpec s = base;
            PoolAuth twice = good.auth;
            twice.signatures[1] = twice.signatures[0];
            s.reuse_auth = twice;
            const BuiltRelease t = BuildRelease(profile, pool, coin, s);
            Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": one holder's signature counted twice");
        }

        // ---- The cracked-key case: every classical signature valid, no
        // Profile S signature. The coin must stay where it is.
        {
            ReleaseSpec s = base;
            s.omit_auth = true;
            const BuiltRelease t = BuildRelease(profile, pool, coin, s);
            BOOST_CHECK_MESSAGE(ScriptsAccept(t.tx, {Spent(coin)}), at << ": the classical lock alone is open");
            Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_POOL_AUTH_MISSING, at + ": classical signatures and a certificate, no authorization");
            ReleaseSpec n = base;
            n.omit_auth = true;
            n.omit_cert = true;
            const BuiltRelease t2 = BuildRelease(profile, pool, coin, n);
            BOOST_CHECK(ScriptsAccept(t2.tx, {Spent(coin)}));
            Expect(RunPool(profile, t2.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_RELEASE_RECORD_MISSING, at + ": classical signatures and nothing else");
            // ... paying to the very recovery output it came from, with no record: still refused, the coin does not move
            ReleaseSpec back = n;
            back.first_output_override = coin.txout.scriptPubKey;
            const BuiltRelease t3 = BuildRelease(profile, pool, coin, back);
            BOOST_CHECK(ScriptsAccept(t3.tx, {Spent(coin)}));
            Expect(RunPool(profile, t3.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_RELEASE_RECORD_MISSING, at + ": classical signatures paying back to recovery");
            // ... with an authorization of the right shape and signatures that are noise
            ReleaseSpec noise = base;
            PoolAuth junk = good.auth;
            for (PoolAuthSignature& sig : junk.signatures) std::fill(sig.signature.begin(), sig.signature.end(), 0x5a);
            noise.reuse_auth = junk;
            const BuiltRelease t4 = BuildRelease(profile, pool, coin, noise);
            BOOST_CHECK(ScriptsAccept(t4.tx, {Spent(coin)}));
            Expect(RunPool(profile, t4.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING, at + ": classical signatures and forged Profile S signatures");
        }

        // ---- Structure of the release.
        {
            ReleaseSpec s = base;
            s.level = static_cast<uint8_t>(control.levels.size());
            const BuiltRelease t = BuildRelease(profile, pool, coin, s);
            Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_POOL_LEVEL_UNKNOWN, at + ": a level the structure does not have");
            Expect(RunPool(profile, good.tx, {Spent(coin)}, RELEASE_HEIGHT - 1), errors::QSAVE_RELEASE_TIMELOCK, at + ": one block before the challenge period ends");
            ReleaseSpec big = base;
            big.claimant_amount = 90001; // class 3: at most 90%
            big.reserve_amount = 9999;
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, big).tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CLAIM_CERTIFICATE_INVALID, at + ": above the provisional share");
            ReleaseSpec split = base; // the authorization record re-chunked
            split.omit_auth = true;
            split.after_pq = [&](CMutableTransaction& tx) { AppendCarriers(tx, rec, RecordKind::POOL_AUTH, EncodePoolAuth(good.auth), 399); };
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, split).tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL, at + ": the authorization split at 399 bytes a chunk");
        }

        if (delay == 0) {
            // A level with no delay pays the destination in the release.
            BOOST_CHECK(good.tx.vout[0].scriptPubKey == base.destination);
            BOOST_CHECK(!good.has_pending);
            continue;
        }

        // ---- The pending output, the delay and the veto.
        BOOST_CHECK(good.has_pending);
        BOOST_CHECK(good.tx.vout[0].scriptPubKey != base.destination);
        {
            // A level with a delay cannot pay the destination directly.
            ReleaseSpec s = base;
            s.first_output_override = base.destination;
            Expect(RunPool(profile, BuildRelease(profile, pool, coin, s).tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": a delayed level paying the destination at once");
            // ... nor a pending output of a level with a shorter delay.
            for (uint8_t other_level = 0; other_level < control.levels.size(); ++other_level) {
                if (other_level == L) continue;
                ReleaseSpec w = base;
                uint256 dh;
                CSHA256().Write(base.destination.data(), base.destination.size()).Finalize(dh.begin());
                w.first_output_override = RecoveryScriptPubKey(BuildRecoveryWitnessScript(
                    PendingMetadata(coin.meta, other_level, dh, base.claimant_amount - 500, base.claim_hash), rec));
                Expect(RunPool(profile, BuildRelease(profile, pool, coin, w).tx, {Spent(coin)}, RELEASE_HEIGHT), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": a pending output that names another level");
            }
        }
        const TemplateCoin pending = CoinFromOutput(profile, good.tx, 0, good.first_output_meta, RELEASE_HEIGHT);
        const int FINAL = RELEASE_HEIGHT + static_cast<int>(delay);

        // Completion: anyone, after the delay, to the signed destination and amount.
        {
            const CMutableTransaction done = BuildCompletion(profile, {pending}, {base.destination});
            BOOST_CHECK(ScriptsAccept(done, {Spent(pending)}));
            // The completion makes the reserve output: the retained part
            // was inside the pending output until now.
            BOOST_REQUIRE_EQUAL(done.vout.size(), 2U);
            BOOST_CHECK(done.vout[1].scriptPubKey == RecoveryScriptPubKey(BuildRecoveryWitnessScript(good.reserve_meta, rec)));
            BOOST_CHECK_EQUAL(done.vout[1].nValue, base.reserve_amount);
            Expect(RunPool(profile, BuildCompletion({pending}, {base.destination}), {Spent(pending)}, FINAL), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": completed without the reserve output");
            {
                CMutableTransaction r = done; // the reserve paid to the plain recovery output, or short by one
                r.vout[1].scriptPubKey = coin.txout.scriptPubKey;
                Expect(RunPool(profile, r, {Spent(pending)}, FINAL), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": completed with the reserve in a plain recovery output");
                r = done;
                r.vout[1].nValue -= 1;
                Expect(RunPool(profile, r, {Spent(pending)}, FINAL), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": completed with the reserve one satoshi short");
            }
            BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(pending)}, FINAL), "");
            BOOST_CHECK_EQUAL(RunPool(profile, done, {Spent(pending)}, FINAL + 1000), "");
            Expect(RunPool(profile, done, {Spent(pending)}, FINAL - 1), errors::QSAVE_RELEASE_TIMELOCK, at + ": completed one block before the delay ends");
            Expect(RunPool(profile, done, {Spent(pending)}, RELEASE_HEIGHT), errors::QSAVE_RELEASE_TIMELOCK, at + ": completed in the block of the release");
            CMutableTransaction elsewhere = BuildCompletion(profile, {pending}, {CScript() << OP_0 << Bytes(20, 0x66)});
            Expect(RunPool(profile, elsewhere, {Spent(pending)}, FINAL), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": completed to another destination");
            CMutableTransaction less = done;
            less.vout[0].nValue -= 1;
            Expect(RunPool(profile, less, {Spent(pending)}, FINAL), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": completed for one satoshi less (a fee the completer chose)");
            CMutableTransaction extra = done;
            extra.vout[0].nValue -= 100;
            extra.vout.emplace_back(100, CScript() << OP_0 << Bytes(20, 0x67));
            Expect(RunPool(profile, extra, {Spent(pending)}, FINAL), errors::QSAVE_PENDING_OUTPUT_INVALID, at + ": completed with a second output");
            // The keyholders cannot act on a pending output: no override, no second release.
            ReleaseSpec again = base;
            const BuiltRelease over = BuildRelease(profile, pool, pending, {coin.source}, coin.nonce, again);
            Expect(RunPool(profile, over.tx, {Spent(pending)}, FINAL), errors::MALFORMED_QSAVE_RECOVERY_RECORD, at + ": a certificate on a pending output");
        }

        // The veto: any ONE holder, before the delay ends, back to where the coin came from.
        TemplateCoin returned;
        for (uint8_t h = 0; h < control.veto_holders.size(); ++h) {
            VetoSpec v;
            v.holder = h;
            const BuiltVeto veto = BuildVeto(profile, pool, {pending}, v);
            BOOST_CHECK(ScriptsAccept(veto.tx, {Spent(pending)}));
            BOOST_CHECK_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, RELEASE_HEIGHT + 1), "");
            BOOST_CHECK_EQUAL(RunPool(profile, veto.tx, {Spent(pending)}, FINAL - 1), ""); // the last block of the delay
            BOOST_CHECK(veto.tx.vout[0].scriptPubKey == coin.txout.scriptPubKey);         // the same recovery output, same terms
            if (h == 0) {
                Expect(RunPool(profile, veto.tx, {Spent(pending)}, FINAL), errors::QSAVE_VETO_TOO_LATE, at + ": a veto at the height the release becomes final");
                Expect(RunPool(profile, veto.tx, {Spent(pending)}, FINAL + 50), errors::QSAVE_VETO_TOO_LATE, at + ": a veto after the delay");
                returned = CoinFromOutput(profile, veto.tx, 0, veto.output_meta[0], RELEASE_HEIGHT + 1);
            }
        }
        {
            const int H = RELEASE_HEIGHT + 1;
            // A veto that pays anywhere but back.
            const std::vector<std::pair<const char*, CScript>> elsewhere{
                {"an ordinary address", CScript() << OP_0 << Bytes(20, 0x66)},
                {"the claimant's destination", base.destination},
                {"another coin's recovery output", MakeHeldCoin(profile, salt++).txout.scriptPubKey},
                {"the reserve output of the same instance", RecoveryScriptPubKey(BuildRecoveryWitnessScript(good.reserve_meta, rec))},
                {"the pending output again", pending.txout.scriptPubKey},
            };
            for (const auto& [what, spk] : elsewhere) {
                VetoSpec v;
                const CScript target = spk;
                v.output_override = [target](size_t) { return std::optional<CScript>{target}; };
                const BuiltVeto t = BuildVeto(profile, pool, {pending}, v);
                BOOST_CHECK(ScriptsAccept(t.tx, {Spent(pending)}));
                Expect(RunPool(profile, t.tx, {Spent(pending)}, H), errors::QSAVE_VETO_OUTPUT_NOT_RECOVERY, at + ": a veto paying " + what);
            }
            {
                VetoSpec v; // a second output that takes part of the coin
                v.after_pq = [](CMutableTransaction& tx) { tx.vout.emplace_back(100, CScript() << OP_0 << Bytes(20, 0x66)); };
                Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, v).tx, {Spent(pending)}, H), errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL, at + ": a veto with an extra output");
                VetoSpec f; // most of the coin spent as fee
                f.fee_per_input = 80000; // under the absolute cap, over the fee-rate cap
                Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, f).tx, {Spent(pending)}, H), errors::QSAVE_RECOVERY_FEE_EXCEEDED, at + ": a veto that burns the coin as fee");
            }
            // A veto with only the classical signature (a cracked veto key).
            {
                VetoSpec v;
                v.omit_auth = true;
                const BuiltVeto t = BuildVeto(profile, pool, {pending}, v);
                BOOST_CHECK_MESSAGE(ScriptsAccept(t.tx, {Spent(pending)}), at << ": the veto's classical lock alone is open");
                Expect(RunPool(profile, t.tx, {Spent(pending)}, H), errors::QSAVE_POOL_AUTH_MISSING, at + ": a veto with the classical signature and no Profile S signature");
                VetoSpec n;
                n.omit_auth = true;
                n.omit_record = true;
                const BuiltVeto t2 = BuildVeto(profile, pool, {pending}, n);
                BOOST_CHECK(ScriptsAccept(t2.tx, {Spent(pending)}));
                Expect(RunPool(profile, t2.tx, {Spent(pending)}, H), errors::MALFORMED_QSAVE_RELEASE_WITNESS, at + ": a veto with the classical signature and no record");
            }
            // The two locks of a veto must be the same holder's.
            if (control.veto_holders.size() >= 2) {
                VetoSpec v; // record names holder 0; the classical signature is holder 1's
                v.classical_signer = pool.veto[1];
                const BuiltVeto t = BuildVeto(profile, pool, {pending}, v);
                BOOST_CHECK(ScriptsAccept(t.tx, {Spent(pending)}));
                Expect(RunPool(profile, t.tx, {Spent(pending)}, H), errors::QSAVE_VETO_AUTH_INVALID, at + ": classical signature of one veto holder, Profile S of another");
                VetoSpec q; // Profile S key of holder 1 under holder 0's seat
                q.pq_signer = pool.veto[1];
                Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, q).tx, {Spent(pending)}, H), errors::QSAVE_VETO_AUTH_INVALID, at + ": another holder's Profile S key under this holder's seat");
                VetoSpec seat; // holder 1's Profile S signature honestly stated as holder 1's, on holder 0's veto
                seat.pq_signer = pool.veto[1];
                seat.pq_seat = 1;
                Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, seat).tx, {Spent(pending)}, H), errors::QSAVE_VETO_AUTH_INVALID, at + ": a Profile S signature for another seat");
            }
            {
                VetoSpec k; // a keyholder is not a veto holder
                k.classical_signer = pool.groups[0][0];
                k.pq_signer = pool.groups[0][0];
                const BuiltVeto t = BuildVeto(profile, pool, {pending}, k);
                BOOST_CHECK(!ScriptsAccept(t.tx, {Spent(pending)}));
                Expect(RunPool(profile, t.tx, {Spent(pending)}, H), errors::QSAVE_VETO_AUTH_INVALID, at + ": a veto signed by a keyholder");
                VetoSpec u;
                u.holder = static_cast<uint8_t>(control.veto_holders.size());
                Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, u).tx, {Spent(pending)}, H), errors::QSAVE_VETO_HOLDER_INVALID, at + ": a veto holder the profile does not have");
                VetoSpec moved; // the Profile S signature was made for another transaction
                moved.after_pq = [](CMutableTransaction& tx) { tx.vout[0].nValue -= 1; };
                const BuiltVeto t3 = BuildVeto(profile, pool, {pending}, moved);
                BOOST_CHECK(ScriptsAccept(t3.tx, {Spent(pending)}));
                Expect(RunPool(profile, t3.tx, {Spent(pending)}, H), errors::QSAVE_VETO_AUTH_INVALID, at + ": a veto whose Profile S signature is for another transaction");
                VetoSpec confirm; // a confirmation has no meaning without the lapse rule
                confirm.action = 2;
                Expect(RunPool(profile, BuildVeto(profile, pool, {pending}, confirm).tx, {Spent(pending)}, H), errors::QSAVE_VETO_HOLDER_INVALID, at + ": a confirmation while the lapse rule is off");
            }
            // A veto cannot be used on a held output (it is not a release).
            {
                TemplateCoin held;
                held.outpoint = coin.outpoint;
                held.txout = coin.txout;
                held.height = coin.height;
                held.meta = coin.meta;
                held.witness_script = coin.witness_script;
                VetoSpec v;
                v.output_override = [](size_t) { return std::optional<CScript>{CScript() << OP_0 << Bytes(20, 0x66)}; };
                Expect(RunPool(profile, BuildVeto(profile, pool, {held}, v).tx, {Spent(held)}, H), errors::QSAVE_RELEASE_RECORD_MISSING, at + ": a veto record on a held output");
            }
        }
        // After a veto: the claimant cannot spend, and the coin is where it was.
        {
            const int H = RELEASE_HEIGHT + 1;
            const CMutableTransaction claim = BuildCompletion({returned}, {base.destination});
            BOOST_CHECK(ScriptsAccept(claim, {Spent(returned)})); // the owner limb is OP_1 under the old rules
            Expect(RunPool(profile, claim, {Spent(returned)}, FINAL + 10), errors::QSAVE_RELEASE_RECORD_MISSING, at + ": the claimant's spend after a veto");
            BOOST_CHECK(returned.txout.scriptPubKey == coin.txout.scriptPubKey);
            // The release can be presented again, by this level or another.
            // A veto returns ALL of what the release took, the reserve
            // included: the coin is smaller by the two fees and nothing else.
            BOOST_CHECK_EQUAL(returned.txout.nValue, base.claimant_amount + base.reserve_amount - 300);
            ReleaseSpec second = base;
            second.claimant_amount = 88000;
            second.reserve_amount = 9900;
            const BuiltRelease again = BuildRelease(profile, pool, returned, {coin.source}, coin.nonce, second);
            BOOST_CHECK_EQUAL(RunPool(profile, again.tx, {Spent(returned)}, H + CHALLENGE), "");
        }
        // One veto transaction, ONE Profile S signature, several pending outputs.
        {
            std::vector<TemplateCoin> many{pending};
            std::vector<SpentCoin> spent{Spent(pending)};
            for (int i = 0; i < 3; ++i) {
                const HeldCoin c = MakeHeldCoin(profile, salt++);
                const BuiltRelease r = BuildRelease(profile, pool, c, base);
                many.push_back(CoinFromOutput(profile, r.tx, 0, r.first_output_meta, RELEASE_HEIGHT));
                spent.push_back(Spent(many.back()));
            }
            const BuiltVeto veto = BuildVeto(profile, pool, many);
            BOOST_CHECK(ScriptsAccept(veto.tx, spent));
            BOOST_CHECK_EQUAL(RunPool(profile, veto.tx, spent, RELEASE_HEIGHT + 1), "");
            BOOST_TEST_MESSAGE("  one veto of 4 pending outputs: " << GetTransactionWeight(CTransaction{veto.tx}) << " weight units");
            // ... and several completed in one transaction
            std::vector<CScript> dests(many.size(), base.destination);
            BOOST_CHECK_EQUAL(RunPool(profile, BuildCompletion(profile, many, dests), spent, FINAL), "");
        }
    }
    BOOST_TEST_MESSAGE("  " << (g_negatives - before) << " negatives, each with its reject reason");
}

BOOST_AUTO_TEST_CASE(two_of_three_primary_and_backup)
{
    RunStructure(PrimaryBackup(2, 3, /*delay_primary=*/6, /*delay_backup=*/20, /*n_veto=*/3), "2-of-3 primary + 2-of-3 backup");
}

BOOST_AUTO_TEST_CASE(three_of_five_primary_and_backup)
{
    RunStructure(PrimaryBackup(3, 5, 6, 20, 3), "3-of-5 primary + 3-of-5 backup");
}

BOOST_AUTO_TEST_CASE(draft_two_groups_of_five_both_required)
{
    RunStructure(DraftStructure(), "draft: two groups of five, three from each");
    // The draft's rule that the two groups are not a generic 6-of-10: five
    // signatures of the first group and one of the second.
    const TestPool pool = DraftStructure();
    const QSAVEProductionProfile profile = ProfileFor(pool);
    const HeldCoin coin = MakeHeldCoin(profile, 200);
    ReleaseSpec s;
    s.classical = {{0, 1, 2, 3, 4}, {0}};
    const BuiltRelease t = BuildRelease(profile, pool, coin, s);
    BOOST_CHECK(!ScriptsAccept(t.tx, {Spent(coin)}));
    Expect(RunPool(profile, t.tx, {Spent(coin)}, RELEASE_HEIGHT), errors::MALFORMED_QSAVE_RELEASE_WITNESS, "five of one group and one of the other");
}

// The draft's two groups with a delay and veto holders added: the structures
// are values, so the combination needs no code. All the pending and veto
// negatives run under the "both groups required" rule as well.
BOOST_AUTO_TEST_CASE(draft_groups_with_a_delay_and_veto_holders)
{
    TestPool pool = DraftStructure();
    pool.control.levels[0].delay_blocks = 12;
    AddVetoHolders(pool, 2);
    RunStructure(pool, "draft groups, delay 12, two veto holders");
}

BOOST_AUTO_TEST_SUITE_END()
