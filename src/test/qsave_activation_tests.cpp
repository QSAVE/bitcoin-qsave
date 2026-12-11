// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE activation.
//
// The stage gate node::QSAVEActivationAfter is tested here against chains of
// block-index entries built by hand. They are headers only (no block data, no
// UTXO set), which is exactly what a node holds for the blocks below an
// assumeutxo snapshot: the gate needs nothing else.
//
// Three groups:
//   qsave_activation_tests  the gate, both modes, and the parameter check;
//   qsave_mainnet_tests     nothing can activate on mainnet;
//   qsave_devnet_tests      the development-network chain parameters.

#include <chain.h>
#include <chainparams.h>
#include <common/args.h>
#include <consensus/params.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/registered/registry.h>
#include <kernel/chainparams.h>
#include <node/qsave_activation.h>
#include <node/qsave_args.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Mode = Consensus::Params::QSAVEActivationMode;
using Status = node::QSAVEActivationStatus;

constexpr int kNever{std::numeric_limits<int>::max()};
constexpr int32_t kSignal{VERSIONBITS_TOP_BITS | (1 << 27)};
constexpr int32_t kNoSignal{VERSIONBITS_TOP_BITS};

//! Owns every block-index entry of a test; chains are vectors of pointers into it.
struct IndexArena {
    std::vector<std::unique_ptr<CBlockIndex>> blocks;

    CBlockIndex* Add(CBlockIndex* prev, int32_t version)
    {
        auto index{std::make_unique<CBlockIndex>()};
        index->pprev = prev;
        index->nHeight = prev ? prev->nHeight + 1 : 0;
        index->nTime = 1700000000 + 600 * index->nHeight;
        index->nVersion = version;
        index->BuildSkip();
        blocks.push_back(std::move(index));
        return blocks.back().get();
    }

    //! Extend from `tip` by `n` blocks of `version`; returns the new tip.
    CBlockIndex* Mine(CBlockIndex* tip, int n, int32_t version)
    {
        for (int i{0}; i < n; ++i) tip = Add(tip, version);
        return tip;
    }
};

//! Regtest consensus parameters switched to the signalled mode.
Consensus::Params SignalledParams(int period, int threshold, int optional, int mandatory)
{
    Consensus::Params p{CreateChainParams(ArgsManager{}, ChainType::REGTEST)->GetConsensus()};
    p.qsave_activation_mode = Mode::SIGNALLED;
    Consensus::BIP9Deployment& d{p.vDeployments[Consensus::DEPLOYMENT_QSAVE]};
    d.nStartTime = 0;
    d.nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
    d.period = period;
    d.threshold = threshold;
    d.min_activation_height = optional;
    p.qsave_optional_spend_height = optional;
    p.qsave_mandatory_height = mandatory;
    return p;
}

//! The stage of the block at `height` on the chain ending at `tip`.
node::QSAVEActivation At(const CBlockIndex* tip, int height, const Consensus::Params& p,
                         VersionBitsCache& cache, bool loaded = true)
{
    BOOST_REQUIRE(height >= 1 && height <= tip->nHeight + 1);
    return node::QSAVEActivationAfter(tip->GetAncestor(height - 1), p, cache, loaded);
}

void CheckStage(const node::QSAVEActivation& a, bool optional, bool mandatory, Status status)
{
    BOOST_CHECK_EQUAL(a.stage.optional_active, optional);
    BOOST_CHECK_EQUAL(a.stage.mandatory_active, mandatory);
    BOOST_CHECK(a.status == status);
}

// Test geometry: period 10, threshold 8, optional height 30, mandatory 45.
// Period 0 (blocks 0-9) is DEFINED; blocks 10-19 are the only period whose
// signalling can lock in in time (LOCKED_IN for 20-29, ACTIVE from 30).
constexpr int P{10}, T{8}, OPT{30}, MAND{45};

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_activation_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(flag_height_applies_the_heights_whatever_is_signalled)
{
    Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
    p.qsave_activation_mode = Mode::FLAG_HEIGHT;
    IndexArena arena;
    VersionBitsCache cache;
    const CBlockIndex* tip{arena.Mine(nullptr, 80, kNoSignal)}; // nobody signals

    CheckStage(At(tip, OPT - 1, p, cache), false, false, Status::FLAG_HEIGHT);
    CheckStage(At(tip, OPT, p, cache), true, false, Status::FLAG_HEIGHT);
    CheckStage(At(tip, MAND - 1, p, cache), true, false, Status::FLAG_HEIGHT);
    CheckStage(At(tip, MAND, p, cache), true, true, Status::FLAG_HEIGHT);
    CheckStage(At(tip, 80, p, cache), true, true, Status::FLAG_HEIGHT);
}

BOOST_AUTO_TEST_CASE(signalled_lock_in_switches_on_at_exactly_the_published_heights)
{
    const Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
    IndexArena arena;
    VersionBitsCache cache;
    CBlockIndex* tip{arena.Mine(nullptr, 10, kNoSignal)}; // 0-9
    tip = arena.Mine(tip, 10, kSignal);                    // 10-19: the whole period signals
    tip = arena.Mine(tip, 80, kNoSignal);                  // 20-99: signalling stops; it no longer matters

    // Nothing applies before the optional height, including through the whole
    // locked-in period.
    for (int h{1}; h < OPT; ++h) CheckStage(At(tip, h, p, cache), false, false, Status::UNDECIDED);
    CheckStage(At(tip, OPT, p, cache), true, false, Status::ACTIVATED);
    CheckStage(At(tip, MAND - 1, p, cache), true, false, Status::ACTIVATED);
    CheckStage(At(tip, MAND, p, cache), true, true, Status::ACTIVATED);
    CheckStage(At(tip, 100, p, cache), true, true, Status::ACTIVATED);
}

BOOST_AUTO_TEST_CASE(threshold_is_exact)
{
    const Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
    // Exactly the threshold: 8 of 10.
    {
        IndexArena arena;
        VersionBitsCache cache;
        CBlockIndex* tip{arena.Mine(nullptr, 10, kNoSignal)};
        tip = arena.Mine(tip, T, kSignal);
        tip = arena.Mine(tip, P - T, kNoSignal);
        tip = arena.Mine(tip, 40, kNoSignal);
        CheckStage(At(tip, OPT, p, cache), true, false, Status::ACTIVATED);
        CheckStage(At(tip, MAND, p, cache), true, true, Status::ACTIVATED);
    }
    // NEGATIVE: one block short of the threshold. Neither stage ever applies.
    {
        IndexArena arena;
        VersionBitsCache cache;
        CBlockIndex* tip{arena.Mine(nullptr, 10, kNoSignal)};
        tip = arena.Mine(tip, T - 1, kSignal);
        tip = arena.Mine(tip, P - T + 1, kNoSignal);
        tip = arena.Mine(tip, 280, kNoSignal);
        for (int h{OPT}; h <= 300; ++h) CheckStage(At(tip, h, p, cache), false, false, Status::FAILED);
    }
}

BOOST_AUTO_TEST_CASE(late_lock_in_never_activates)
{
    // NEGATIVE: the chain does not signal in the one period that counts, then
    // signals in every block after it. Version bits alone would lock in during
    // 20-29 and report ACTIVE from 40. The decision was taken at block 30, so
    // the rule never applies on this chain.
    const Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
    IndexArena arena;
    VersionBitsCache cache;
    CBlockIndex* tip{arena.Mine(nullptr, 20, kNoSignal)}; // 0-19: no signal in the deciding period
    tip = arena.Mine(tip, 280, kSignal);                   // 20-299: everyone signals, too late

    // Version bits alone would say active for block 41. Once the gate has
    // failed the cache reports the deployment as failed instead: not active, no bit in the block version, nothing for
    // getblocktemplate, "failed" for getdeploymentinfo.
    const int32_t bit_mask{int32_t{1} << p.vDeployments[Consensus::DEPLOYMENT_QSAVE].bit};
    BOOST_CHECK(!cache.IsActiveAfter(tip->GetAncestor(40), p, Consensus::DEPLOYMENT_QSAVE));
    BOOST_CHECK(!cache.IsActiveAfter(tip, p, Consensus::DEPLOYMENT_QSAVE));
    for (int h{OPT - 1}; h < 300; h += 7) {
        const CBlockIndex* prev{tip->GetAncestor(h)};
        BOOST_CHECK_EQUAL(cache.ComputeBlockVersion(prev, p) & bit_mask, 0);
        const BIP9GBTStatus gbt{cache.GBTStatus(*prev, p)};
        BOOST_CHECK(!gbt.signalling.contains("qsave") && !gbt.locked_in.contains("qsave") && !gbt.active.contains("qsave"));
        const BIP9Info info{cache.Info(*prev, p, Consensus::DEPLOYMENT_QSAVE)};
        BOOST_CHECK_EQUAL(info.next_state, "failed");
        BOOST_CHECK(!info.active_since.has_value());
        if (h >= OPT) {
            BOOST_CHECK_EQUAL(info.current_state, "failed");
            BOOST_CHECK_EQUAL(info.since, OPT);
            BOOST_CHECK(!info.stats.has_value());
        }
    }
    // Below the decision block nothing has failed yet: the late signalling is
    // reported as it is (the bit is set for block OPT - 1).
    BOOST_CHECK(cache.ComputeBlockVersion(tip->GetAncestor(OPT - 2), p) & bit_mask);
    BOOST_CHECK(cache.GBTStatus(*tip->GetAncestor(OPT - 2), p).signalling.contains("qsave"));
    // What the gate says: failed, at every height.
    for (int h{OPT}; h <= 300; ++h) CheckStage(At(tip, h, p, cache), false, false, Status::FAILED);
}

BOOST_AUTO_TEST_CASE(each_branch_is_judged_by_its_own_blocks)
{
    // A reorganization across the signalling period. Two branches share blocks
    // 0-9. Branch A signals in 10-19; branch B does not. One cache serves both,
    // as one node's cache would across a reorganization.
    const Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
    IndexArena arena;
    VersionBitsCache cache;
    CBlockIndex* fork{arena.Mine(nullptr, 10, kNoSignal)};
    const CBlockIndex* tip_a{arena.Mine(arena.Mine(fork, 10, kSignal), 60, kNoSignal)};
    const CBlockIndex* tip_b{arena.Mine(arena.Mine(fork, 10, kNoSignal), 70, kSignal)}; // longer, and signals late

    for (int round{0}; round < 2; ++round) { // twice: the answers do not depend on query order
        CheckStage(At(tip_a, OPT, p, cache), true, false, Status::ACTIVATED);
        CheckStage(At(tip_b, OPT, p, cache), false, false, Status::FAILED);
        CheckStage(At(tip_a, MAND, p, cache), true, true, Status::ACTIVATED);
        CheckStage(At(tip_b, MAND, p, cache), false, false, Status::FAILED);
        CheckStage(At(tip_b, 90, p, cache), false, false, Status::FAILED);
        CheckStage(At(tip_a, 80, p, cache), true, true, Status::ACTIVATED);
    }
    // A reorganization that does not reach the signalling period cannot change
    // the outcome: fork branch A at height 25 and compare.
    const CBlockIndex* tip_a2{arena.Mine(const_cast<CBlockIndex*>(tip_a->GetAncestor(25)), 60, kNoSignal)};
    CheckStage(At(tip_a2, OPT, p, cache), true, false, Status::ACTIVATED);
    CheckStage(At(tip_a2, MAND, p, cache), true, true, Status::ACTIVATED);
}

BOOST_AUTO_TEST_CASE(no_profile_means_nothing_applies)
{
    IndexArena arena;
    VersionBitsCache cache;
    CBlockIndex* tip{arena.Mine(nullptr, 10, kNoSignal)};
    tip = arena.Mine(tip, 90, kSignal);
    for (Mode mode : {Mode::FLAG_HEIGHT, Mode::SIGNALLED}) {
        Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
        p.qsave_activation_mode = mode;
        for (int h : {1, OPT, MAND, 100}) {
            CheckStage(At(tip, h, p, cache, /*loaded=*/false), false, false, Status::NO_PROFILE);
        }
    }
}

BOOST_AUTO_TEST_CASE(genesis_and_never_heights)
{
    VersionBitsCache cache;
    // The genesis block (no predecessor) under both modes.
    Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
    CheckStage(node::QSAVEActivationAfter(nullptr, p, cache, true), false, false, Status::UNDECIDED);
    p.qsave_activation_mode = Mode::FLAG_HEIGHT;
    CheckStage(node::QSAVEActivationAfter(nullptr, p, cache, true), false, false, Status::FLAG_HEIGHT);

    // The never-active heights under both modes, on a chain that signals in
    // every block.
    IndexArena arena;
    const CBlockIndex* tip{arena.Mine(nullptr, 200, kSignal)};
    for (Mode mode : {Mode::FLAG_HEIGHT, Mode::SIGNALLED}) {
        Consensus::Params never{SignalledParams(P, T, OPT, MAND)};
        never.qsave_activation_mode = mode;
        never.qsave_optional_spend_height = kNever;
        never.qsave_mandatory_height = kNever;
        for (int h : {1, 30, 45, 200}) {
            const node::QSAVEActivation a{At(tip, h, never, cache)};
            BOOST_CHECK(!a.stage.optional_active);
            BOOST_CHECK(!a.stage.mandatory_active);
        }
    }
    // A finite optional height with a never-active mandatory height: optional
    // stage only (the regtest default shape).
    Consensus::Params opt_only{SignalledParams(P, T, OPT, kNever)};
    IndexArena arena2;
    CBlockIndex* t2{arena2.Mine(nullptr, 10, kNoSignal)};
    t2 = arena2.Mine(t2, 190, kSignal);
    CheckStage(At(t2, 200, opt_only, cache), true, false, Status::ACTIVATED);
}

BOOST_AUTO_TEST_CASE(parameter_check_refuses_what_cannot_switch_on_together)
{
    std::string error;
    // The good set passes; FLAG_HEIGHT has nothing to check.
    BOOST_CHECK(QSAVE::CheckQSAVEActivationParams(SignalledParams(P, T, OPT, MAND), error));
    {
        Consensus::Params p{SignalledParams(P, 1, 7, 9)}; // nonsense for signalled, fine for flag
        p.qsave_activation_mode = Mode::FLAG_HEIGHT;
        BOOST_CHECK(QSAVE::CheckQSAVEActivationParams(p, error));
    }

    const auto refused = [&](Consensus::Params p, const std::string& expect) {
        std::string e;
        BOOST_CHECK(!QSAVE::CheckQSAVEActivationParams(p, e));
        BOOST_CHECK_MESSAGE(e.find(expect) != std::string::npos, "got: " + e + " / expected: " + expect);
    };
    // NEGATIVES, one per rule.
    {
        Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
        p.vDeployments[Consensus::DEPLOYMENT_QSAVE].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        refused(p, "needs a real signalling start");
        p.vDeployments[Consensus::DEPLOYMENT_QSAVE].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        refused(p, "needs a real signalling start");
    }
    {
        Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
        p.vDeployments[Consensus::DEPLOYMENT_QSAVE].nTimeout = 1900000000;
        refused(p, "takes no clock timeout");
    }
    refused(SignalledParams(P, 5, OPT, MAND), "must be more than half of the period");  // exactly half
    refused(SignalledParams(P, 4, OPT, MAND), "must be more than half of the period");
    refused(SignalledParams(P, 11, OPT, MAND), "must be more than half of the period"); // more than the period
    BOOST_CHECK(QSAVE::CheckQSAVEActivationParams(SignalledParams(P, 6, OPT, MAND), error)); // bare majority passes
    refused(SignalledParams(P, T, 35, MAND), "is not a multiple of the signalling period");
    refused(SignalledParams(P, T, 20, MAND), "is below three signalling periods");
    refused(SignalledParams(P, T, kNever, kNever), "needs a finite optional height");
    {
        Consensus::Params p{SignalledParams(P, T, OPT, MAND)};
        p.vDeployments[Consensus::DEPLOYMENT_QSAVE].min_activation_height = 40;
        refused(p, "must equal the optional height");
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// Mainnet: nothing can activate.
// ---------------------------------------------------------------------------

namespace {
//! Publish QSAVE args for the scope of a case and restore them after.
struct ArgsOverride {
    node::QSAVEArgs saved;
    explicit ArgsOverride(const node::QSAVEArgs& a) : saved{node::GetQSAVEArgs()} { node::SetQSAVEArgs(a); }
    ~ArgsOverride() { node::SetQSAVEArgs(saved); }
};

const std::vector<std::string> kEveryProfileName{
    "", "regtest-stk1-v06", "signet-stk1-v06", "testnet4-stk1-v06", "main-stk1-v06",
    "custom-stk1-v06", "regtest-stk1-v07", "custom-stk1-v07", "regtest-seedproof-v01",
    "regtest-recovery-v01", "regtest-qsave-lanes-v01", "regtest-qsave-default-v01", QSAVEDevnet::WITHDRAWN_PROFILE_NAME, QSAVEDevnet::PROFILE_NAME};
} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_mainnet_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mainnet_parameters_are_never_active)
{
    const auto main{CChainParams::Main()};
    const Consensus::Params& c{main->GetConsensus()};
    BOOST_CHECK_EQUAL(c.qsave_optional_spend_height, kNever);
    BOOST_CHECK_EQUAL(c.qsave_mandatory_height, kNever);
    BOOST_CHECK(c.qsave_activation_mode == Mode::FLAG_HEIGHT);
    BOOST_CHECK_EQUAL(c.vDeployments[Consensus::DEPLOYMENT_QSAVE].nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);

    // Version bits never starts the deployment, even on a chain where every
    // block signals for three whole mainnet periods.
    IndexArena arena;
    VersionBitsCache cache;
    const CBlockIndex* tip{arena.Mine(nullptr, 3 * 2016 + 10, kSignal)};
    BOOST_CHECK(!cache.IsActiveAfter(tip, c, Consensus::DEPLOYMENT_QSAVE));

    // The gate: no stage at any height, in either mode, even told a profile
    // is loaded.
    for (Mode mode : {Mode::FLAG_HEIGHT, Mode::SIGNALLED}) {
        Consensus::Params forced{c};
        forced.qsave_activation_mode = mode;
        for (int h : {1, 2016, 4032, 6048, tip->nHeight + 1}) {
            const node::QSAVEActivation a{At(tip, h, forced, cache)};
            BOOST_CHECK(!a.stage.optional_active);
            BOOST_CHECK(!a.stage.mandatory_active);
        }
    }
}

BOOST_AUTO_TEST_CASE(no_profile_loads_on_mainnet_under_any_arguments)
{
    const auto main{CChainParams::Main()};
    for (const std::string& name : kEveryProfileName) {
        for (node::QSAVEEnableMode mode : {node::QSAVEEnableMode::AUTO, node::QSAVEEnableMode::ON, node::QSAVEEnableMode::REQUIRED}) {
            for (const auto& [opt, mand] : std::vector<std::pair<std::optional<int>, std::optional<int>>>{
                     {std::nullopt, std::nullopt}, {1, 2}, {0, 0}, {60, 120}}) {
                node::QSAVEArgs a;
                a.mode = mode;
                a.profile_name = name;
                a.enabled = true; // as if every earlier check had been passed
                a.optional_height = opt;
                a.mandatory_height = mand;
                ArgsOverride guard{a};
                BOOST_CHECK_MESSAGE(!QSAVE::LoadQSAVEProfile(*main).has_value(),
                                    "a profile loaded on mainnet for name '" + name + "'");
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(startup_check_refuses_any_profile_on_mainnet)
{
    // A real, finalized profile (the regtest default) handed to the startup
    // check as if it were mainnet's.
    const auto regtest{CreateChainParams(ArgsManager{}, ChainType::REGTEST)};
    const std::optional<QSAVE::QSAVEProductionProfile> regtest_profile{QSAVE::LoadQSAVEProfile(*regtest)};
    BOOST_REQUIRE(regtest_profile.has_value());
    const auto main{CChainParams::Main()};
    std::string error;
    BOOST_CHECK(!QSAVE::StartupCheckQSAVEProfile(*main, regtest_profile, error));
    BOOST_CHECK_EQUAL(error, "QSAVE: no profile may be loaded on mainnet in this release; refusing to start");
}

BOOST_AUTO_TEST_CASE(mainnet_refuses_the_test_arguments)
{
    const auto throws_with = [](const std::vector<const char*>& argv_tail, const std::string& expect) {
        ArgsManager args;
        args.AddArg("-qsaveprofile", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        args.AddArg("-qsavetestdoubles", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        args.AddArg("-qsaveactivation", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        args.AddArg("-qsaveoptionalheight", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        args.AddArg("-qsavemandatoryheight", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        args.AddArg("-qsavestarkverifier", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        args.AddArg("-qsavetestkeylane", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        std::vector<const char*> argv{"test"};
        argv.insert(argv.end(), argv_tail.begin(), argv_tail.end());
        std::string parse_error;
        BOOST_REQUIRE(args.ParseParameters(argv.size(), argv.data(), parse_error));
        try {
            CreateChainParams(args, ChainType::MAIN);
            BOOST_ERROR("mainnet chain parameters were created with " + std::string{argv_tail.front()});
        } catch (const std::runtime_error& e) {
            BOOST_CHECK_MESSAGE(std::string{e.what()}.find(expect) != std::string::npos,
                                std::string{"got: "} + e.what());
        }
    };
    const std::string refused{"is refused on mainnet; no QSAVE profile may be loaded on mainnet in this release"};
    for (const char* arg : {"-qsaveprofile=signet-qsave-devnet-v01", "-qsaveprofile=signet-qsave-devnet-v02", "-qsaveprofile=main-stk1-v06",
                            "-qsaveprofile=custom-stk1-v06", "-qsaveprofile=regtest-recovery-v01", "-qsaveprofile=regtest-qsave-default-v01",
                            "-qsavetestdoubles=1", "-qsaveactivation=signalled", "-qsaveactivation=flag_height",
                            "-qsaveprofile=regtest-qsave-lanes-v01", "-qsaveprofile=regtest-stk1-v06", "-qsaveprofile=regtest-stk1-v07",
                            "-qsaveoptionalheight=10", "-qsavemandatoryheight=10", "-qsavestarkverifier=1", "-qsavetestkeylane=1"}) {
        throws_with({arg}, refused);
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// The development network (a custom signet).
// ---------------------------------------------------------------------------

BOOST_FIXTURE_TEST_SUITE(qsave_devnet_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(devnet_parameters_need_a_custom_challenge)
{
    const std::vector<uint8_t> custom{0x51};
    // Custom challenge and the devnet option: signalled, test heights.
    {
        CChainParams::SigNetOptions o;
        o.challenge = custom;
        o.qsave_devnet = true;
        const auto p{CChainParams::SigNet(o)};
        const Consensus::Params& c{p->GetConsensus()};
        BOOST_CHECK(c.qsave_activation_mode == Mode::SIGNALLED);
        BOOST_CHECK_EQUAL(c.qsave_optional_spend_height, QSAVEDevnet::OPTIONAL_HEIGHT);
        BOOST_CHECK_EQUAL(c.qsave_mandatory_height, QSAVEDevnet::ENFORCEMENT_HEIGHT);
        std::string error;
        BOOST_CHECK_MESSAGE(QSAVE::CheckQSAVEActivationParams(c, error), error);
    }
    // NEGATIVE: the default signet with the devnet option keeps never-active values.
    for (const std::optional<std::vector<uint8_t>>& challenge :
         {std::optional<std::vector<uint8_t>>{}, std::optional<std::vector<uint8_t>>{DefaultSignetChallenge()}}) {
        CChainParams::SigNetOptions o;
        o.challenge = challenge;
        o.qsave_devnet = true;
        const auto p{CChainParams::SigNet(o)};
        const Consensus::Params& c{p->GetConsensus()};
        BOOST_CHECK_EQUAL(c.qsave_optional_spend_height, kNever);
        BOOST_CHECK_EQUAL(c.qsave_mandatory_height, kNever);
        BOOST_CHECK(c.qsave_activation_mode == Mode::FLAG_HEIGHT);
    }
    // NEGATIVE: a custom signet without the devnet option is an ordinary signet.
    {
        CChainParams::SigNetOptions o;
        o.challenge = custom;
        const auto p{CChainParams::SigNet(o)};
        BOOST_CHECK_EQUAL(p->GetConsensus().qsave_optional_spend_height, kNever);
        node::QSAVEArgs a;
        a.profile_name = QSAVEDevnet::PROFILE_NAME;
        a.enabled = true;
        ArgsOverride guard{a};
        BOOST_CHECK(!QSAVE::LoadQSAVEProfile(*p).has_value());
    }
}

BOOST_AUTO_TEST_CASE(devnet_profile_loads_only_on_the_devnet_and_is_bound_to_the_challenge)
{
    const auto devnet = [](const std::vector<uint8_t>& challenge) {
        CChainParams::SigNetOptions o;
        o.challenge = challenge;
        o.qsave_devnet = true;
        return CChainParams::SigNet(o);
    };
    const auto load = [](const CChainParams& params, const std::string& name) {
        node::QSAVEArgs a;
        a.profile_name = name;
        a.enabled = true;
        a.optional_height = params.GetConsensus().qsave_optional_spend_height;
        a.mandatory_height = params.GetConsensus().qsave_mandatory_height;
        ArgsOverride guard{a};
        return QSAVE::LoadQSAVEProfile(params);
    };
    const auto net_a{devnet({0x51})};
    const auto net_b{devnet({0x52})};
    // The devnet profile is built on the real lanes and needs a
    // registry in force. NEGATIVE first: without one it does not load.
    QSAVE::registered::SetSignetIsQSAVEDevnet(true);
    BOOST_CHECK(!load(*net_a, QSAVEDevnet::PROFILE_NAME).has_value());
    {
        QSAVE::registered::Registry r{qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, /*cutoff_height=*/110)};
        r.network_id = 2; // signet
        r.hash = QSAVE::registered::RegistryHash(QSAVE::registered::EncodeRegistry(r));
        BOOST_REQUIRE(QSAVE::registered::SetActiveRegistry(ChainType::SIGNET, std::make_shared<const QSAVE::registered::Registry>(r)));
    }
    const auto prof_a{load(*net_a, QSAVEDevnet::PROFILE_NAME)};
    const auto prof_b{load(*net_b, QSAVEDevnet::PROFILE_NAME)};
    BOOST_REQUIRE(prof_a.has_value());
    BOOST_REQUIRE(prof_b.has_value());
    BOOST_CHECK(prof_a->loaded);
    BOOST_CHECK_EQUAL(prof_a->qsave_optional_spend_height, QSAVEDevnet::OPTIONAL_HEIGHT);
    BOOST_CHECK_EQUAL(prof_a->qsave_mandatory_height, QSAVEDevnet::ENFORCEMENT_HEIGHT);
    BOOST_CHECK(prof_a->recovery.has_value()); // recovery ships with the base rule
    // Two networks with different challenges have different identities.
    BOOST_CHECK(prof_a->network_id != prof_b->network_id);
    BOOST_CHECK(prof_a->recovery->conditional_profile_hash != prof_b->recovery->conditional_profile_hash);

    // NEGATIVE: no regtest profile name loads on the devnet, and the devnet
    // name loads on no other chain.
    for (const std::string& name : kEveryProfileName) {
        if (name == QSAVEDevnet::PROFILE_NAME) continue;
        BOOST_CHECK_MESSAGE(!load(*net_a, name).has_value(), "'" + name + "' loaded on the devnet");
    }
    BOOST_CHECK(!load(*CChainParams::TestNet4(), QSAVEDevnet::PROFILE_NAME).has_value());
    BOOST_CHECK(!load(*CChainParams::TestNet(), QSAVEDevnet::PROFILE_NAME).has_value());
    BOOST_CHECK(!load(*CChainParams::Main(), QSAVEDevnet::PROFILE_NAME).has_value());
    BOOST_CHECK(!load(*CChainParams::SigNet(CChainParams::SigNetOptions{}), QSAVEDevnet::PROFILE_NAME).has_value());
    BOOST_CHECK(!load(*CreateChainParams(ArgsManager{}, ChainType::REGTEST), QSAVEDevnet::PROFILE_NAME).has_value());

    // The profile pins only the real lanes (registered route 8, seed
    // families 9 to 11, Taproot 12) and the paired carrier; neither STK1 nor the fake
    // verifier.
    std::vector<uint16_t> ids;
    for (const QSAVE::ProofSystemProfile& ps : prof_a->proof_systems) ids.push_back(ps.proof_system_id);
    BOOST_CHECK((ids == std::vector<uint16_t>{8, 9, 10, 11, 12}));
    BOOST_CHECK(prof_a->carrier_kind == QSAVE::CarrierKind::PAIRED_PROOF_TX);

    QSAVE::registered::SetActiveRegistry(ChainType::SIGNET, nullptr);
    QSAVE::registered::SetSignetIsQSAVEDevnet(false);
}

BOOST_AUTO_TEST_SUITE_END()
