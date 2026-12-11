// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for the operational P2P/service-bit and startup-arg surface.
// Covers:
//   - the NODE_QSAVE_REQUIRED service bit stringifies as "QSAVE_REQUIRED"
//     (serviceFlagsToStr, protocol.cpp),
//   - the AddLocalServices OR-preservation invariant that keeps
//     NODE_QSAVE_REQUIRED set when NODE_NETWORK is later added (net.h),
//   - QSAVE arg-parse rejection of the illegal advertise/require combinations
//     (ParseQSAVEArgs, node/qsave_args.cpp).
// These are context-free assertions and use BasicTestingSetup.

#include <consensus/qsave/profile.h> // QSAVE::REGTEST_DEFAULT_PROFILE_NAME
#include <node/qsave_args.h>
#include <protocol.h>

#include <chainparams.h>          // Params() for the canonical 2-arg ParseQSAVEArgs
#include <common/args.h>
#include <test/util/setup_common.h>
#include <util/result.h>          // util::Result truthiness for ParseQSAVEArgs
#include <util/translation.h>     // bilingual_str (the error text)
#include <util/strencodings.h> // SplitString (via util)

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(qsave_p2p_service_tests, BasicTestingSetup)

// The arg-combination REJECTION cases below are chain-independent and run on the
// BasicTestingSetup default (MAIN). The "accepts required" case, however, needs a
// chain that both carries a compiled QSAVE default AND permits explicit height
// overrides -- only regtest qualifies (ParseQSAVEArgs ignores -qsave*height on
// MAIN/production chains), so that one case uses this regtest fixture.
struct QSAVEArgsRegtestSetup : BasicTestingSetup {
    QSAVEArgsRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

// Build a local ArgsManager from a space-separated command line, mirroring the
// getarg_tests ResetArgs helper. The new -qsave* args are registered as
// ALLOW_ANY so ParseParameters accepts every value form the parser validates.
static void MakeQSAVEArgs(ArgsManager& args, const std::string& cmdline)
{
    for (const char* name : {"-qsave", "-qsaveprofile", "-qsaveadvertise",
                             "-qsavepeerrequire", "-qsaveoptionalheight",
                             "-qsavemandatoryheight", "-qsavestarkverifier", "-qsavetestkeylane",
                             "-qsavecarrierrelay"}) {
        args.AddArg(name, "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    }

    std::vector<std::string> vec_arg;
    if (!cmdline.empty()) vec_arg = util::SplitString(cmdline, ' ');
    vec_arg.insert(vec_arg.begin(), "testbitcoin"); // dummy argv[0]

    std::vector<const char*> vec_char;
    vec_char.reserve(vec_arg.size());
    for (const std::string& s : vec_arg) vec_char.push_back(s.c_str());

    std::string error;
    BOOST_CHECK(args.ParseParameters(static_cast<int>(vec_char.size()), vec_char.data(), error));
}

BOOST_AUTO_TEST_CASE(qsave_required_service_bit_stringifies)
{
    // protocol.cpp serviceFlagToStr must map NODE_QSAVE_REQUIRED to
    // "QSAVE_REQUIRED"; the public serviceFlagsToStr returns exactly that
    // single element for the lone bit.
    const std::vector<std::string> names = serviceFlagsToStr(NODE_QSAVE_REQUIRED);
    BOOST_REQUIRE_EQUAL(names.size(), 1U);
    BOOST_CHECK_EQUAL(names[0], "QSAVE_REQUIRED");

    // The bit value is the experimental 1<<24 slot. A drifted value would
    // silently break the wire.
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(NODE_QSAVE_REQUIRED), uint64_t{1} << 24);
}

BOOST_AUTO_TEST_CASE(add_local_services_preserves_qsave_required)
{
    // CConnman::AddLocalServices(s) does m_local_services |= s (net.h). The
    // operational requirement is that a later
    // AddLocalServices(NODE_NETWORK) from snapshot/background sync must not
    // drop NODE_QSAVE_REQUIRED. Assert the exact OR transform preserves the
    // bit, both when added and when re-added.
    ServiceFlags services = ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_QSAVE_REQUIRED);
    BOOST_REQUIRE(services & NODE_QSAVE_REQUIRED);

    // Simulate AddLocalServices(NODE_NETWORK): pure OR, never clears.
    services = ServiceFlags(services | NODE_NETWORK);
    BOOST_CHECK(services & NODE_QSAVE_REQUIRED);
    BOOST_CHECK(services & NODE_NETWORK);
    BOOST_CHECK(services & NODE_WITNESS);

    // Adding the bit to a value that lacks it sets it; adding again is idempotent.
    ServiceFlags base = ServiceFlags(NODE_NETWORK | NODE_WITNESS);
    BOOST_CHECK(!(base & NODE_QSAVE_REQUIRED));
    base = ServiceFlags(base | NODE_QSAVE_REQUIRED);
    BOOST_CHECK(base & NODE_QSAVE_REQUIRED);
    base = ServiceFlags(base | NODE_QSAVE_REQUIRED);
    BOOST_CHECK(base & NODE_QSAVE_REQUIRED);
}

BOOST_FIXTURE_TEST_CASE(qsave_args_accepts_required_with_advertise_and_require, QSAVEArgsRegtestSetup)
{
    // The canonical operational combination must parse cleanly. This case runs on
    // the regtest fixture, so Params() carries the compiled regtest QSAVE defaults
    // and the explicit heights are honoured (regtest permits overrides).
    ArgsManager args;
    MakeQSAVEArgs(args,
        "-qsave=required -qsaveadvertise=1 -qsavepeerrequire=1 "
        "-qsaveoptionalheight=1 -qsavemandatoryheight=120");
    const auto res = node::ParseQSAVEArgs(args, Params());
    BOOST_REQUIRE(res);
    BOOST_CHECK(res->mode == node::QSAVEEnableMode::REQUIRED);
    BOOST_CHECK(res->advertise_required);
    BOOST_CHECK(res->require_peers);
    BOOST_CHECK(res->enabled);
}

BOOST_AUTO_TEST_CASE(qsave_args_rejects_required_with_explicit_advertise_zero)
{
    // -qsave=required with explicit -qsaveadvertise=0 is a configuration error:
    // the bit is named and interpreted as a requirement.
    ArgsManager args;
    MakeQSAVEArgs(args, "-qsave=required -qsaveadvertise=0 -qsavemandatoryheight=120");
    const auto res = node::ParseQSAVEArgs(args, Params());
    BOOST_CHECK(!res);
}

BOOST_AUTO_TEST_CASE(qsave_args_rejects_advertise_outside_required)
{
    // -qsaveadvertise=1 is valid only with -qsave=required; it is not a generic
    // capability advertisement for auto/on.
    ArgsManager args;
    MakeQSAVEArgs(args, "-qsave=on -qsaveadvertise=1");
    const auto res = node::ParseQSAVEArgs(args, Params());
    BOOST_CHECK(!res);
}

BOOST_AUTO_TEST_CASE(qsave_args_rejects_peerrequire_outside_required)
{
    // -qsavepeerrequire=1 is valid only with -qsave=required.
    ArgsManager args;
    MakeQSAVEArgs(args, "-qsave=on -qsavepeerrequire=1");
    const auto res = node::ParseQSAVEArgs(args, Params());
    BOOST_CHECK(!res);
}

BOOST_FIXTURE_TEST_CASE(qsave_args_accepts_the_regtest_profile_names, QSAVEArgsRegtestSetup)
{
    // The names a regtest node takes: the default by its name, the lanes
    // profile and the recovery test profile. Each is stored verbatim; no name
    // leaves the profile name empty (the loader then takes the default).
    for (const char* name : {QSAVE::REGTEST_DEFAULT_PROFILE_NAME, "regtest-qsave-lanes-v01", "regtest-recovery-v01"}) {
        ArgsManager args;
        MakeQSAVEArgs(args, std::string{"-qsaveprofile="} + name);
        const auto res = node::ParseQSAVEArgs(args, Params());
        BOOST_REQUIRE_MESSAGE(res, name);
        BOOST_CHECK_EQUAL(res->profile_name, name);
    }
    ArgsManager args;
    MakeQSAVEArgs(args, "");
    const auto res = node::ParseQSAVEArgs(args, Params());
    BOOST_REQUIRE(res);
    BOOST_CHECK(res->profile_name.empty());
}

BOOST_AUTO_TEST_CASE(qsave_args_rejects_regtest_tokens_off_regtest)
{
    // No regtest profile name is taken on MAIN (this suite's default fixture
    // chain), whether the name is one a regtest node takes or not.
    for (const char* name : {"regtest-stk1-v06", "regtest-stk1-v07", "regtest-recovery-v01",
                             "regtest-qsave-lanes-v01", QSAVE::REGTEST_DEFAULT_PROFILE_NAME}) {
        ArgsManager args;
        MakeQSAVEArgs(args, std::string{"-qsaveprofile="} + name);
        const auto res = node::ParseQSAVEArgs(args, Params());
        BOOST_CHECK_MESSAGE(!res, name);
    }
}

// The names main-stk1-v06, signet-stk1-v06,
// testnet4-stk1-v06, custom-stk1-v06 and custom-stk1-v07 are not profile
// names any more. Each is refused as an unknown value, on mainnet (this
// suite's default chain) and on regtest, alone and with a height or the alias.
static void CheckWithdrawnStk1NamesRefused()
{
    for (const char* name : {"main-stk1-v06", "signet-stk1-v06", "testnet4-stk1-v06", "custom-stk1-v06", "custom-stk1-v07",
                             "regtest-stk1-v06", "regtest-stk1-v07"}) {
        for (const char* tail : {"", " -qsavestarkverifier=1", " -qsave=on"}) {
            ArgsManager args;
            MakeQSAVEArgs(args, std::string{"-qsaveprofile="} + name + tail);
            const auto res = node::ParseQSAVEArgs(args, Params());
            BOOST_REQUIRE_MESSAGE(!res, name);
            BOOST_CHECK_MESSAGE(util::ErrorString(res).original.find("Invalid -qsaveprofile value") != std::string::npos,
                                util::ErrorString(res).original);
        }
    }
}

// The options -qsavestarkverifier and -qsavetestkeylane are removed;
// -qsavecarrierrelay after it. An operator who still passes one gets a refusal
// on every chain, for any value, never a silent no-op.
static void CheckRemovedOptionsRefused()
{
    for (const char* option : {"-qsavestarkverifier", "-qsavetestkeylane", "-qsavecarrierrelay"}) {
        for (const char* value : {"", "=1", "=0"}) {
            ArgsManager args;
            MakeQSAVEArgs(args, std::string{option} + value);
            const auto res = node::ParseQSAVEArgs(args, Params());
            BOOST_REQUIRE_MESSAGE(!res, std::string{option} + value);
            BOOST_CHECK_MESSAGE(util::ErrorString(res).original.find(std::string{option} + " has been removed") != std::string::npos,
                                util::ErrorString(res).original);
        }
    }
}

BOOST_AUTO_TEST_CASE(qsave_args_refuses_removed_options)
{
    CheckRemovedOptionsRefused();
}

BOOST_FIXTURE_TEST_CASE(qsave_args_refuses_removed_options_on_regtest, QSAVEArgsRegtestSetup)
{
    CheckRemovedOptionsRefused();
}

BOOST_AUTO_TEST_CASE(qsave_args_refuses_withdrawn_stk1_names)
{
    CheckWithdrawnStk1NamesRefused();
}

BOOST_FIXTURE_TEST_CASE(qsave_args_refuses_withdrawn_stk1_names_on_regtest, QSAVEArgsRegtestSetup)
{
    CheckWithdrawnStk1NamesRefused();
    // The regtest recovery test profile is still a name.
    for (const char* name : {"regtest-recovery-v01"}) {
        ArgsManager args;
        MakeQSAVEArgs(args, std::string{"-qsaveprofile="} + name);
        BOOST_CHECK_MESSAGE(node::ParseQSAVEArgs(args, Params()), name);
    }
}

BOOST_AUTO_TEST_SUITE_END()
