// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: loading the registered-route registry at startup
// (node/qsave_registry.h): the right artifact and hash on regtest, and every
// way of being wrong, each of which must refuse to start.

#include <chainparams.h>
#include <common/args.h>
#include <consensus/qsave/registered/registry.h>
#include <node/qsave_registry.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <memory>
#include <string>
#include <vector>

using namespace QSAVE::registered;
using qsave_registered_test::MakeRegistry;

namespace {
using Bytes = std::vector<unsigned char>;

struct StartupSetup : BasicTestingSetup {
    fs::path dir{m_args.GetDataDirBase() / "qsave_registry_startup"};
    StartupSetup() { fs::create_directories(dir); }
    ~StartupSetup() { SetActiveRegistry(ChainType::REGTEST, nullptr); }

    fs::path Write(const std::string& name, const Bytes& bytes)
    {
        const fs::path p = dir / fs::u8path(name);
        std::ofstream f{fs::PathToString(p), std::ios::binary | std::ios::trunc};
        f.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        return p;
    }

    //! Run the startup step for a chain with the given options (empty = not set).
    bool Start(ChainType chain, const std::string& file, const std::string& hash, std::string& error)
    {
        SetActiveRegistry(ChainType::REGTEST, nullptr);
        ArgsManager args;
        args.AddArg("-qsaveregistry=<file>", "", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
        args.AddArg("-qsaveregistryhash=<hex>", "", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
        if (!file.empty()) args.ForceSetArg("-qsaveregistry", file);
        if (!hash.empty()) args.ForceSetArg("-qsaveregistryhash", hash);
        const std::unique_ptr<const CChainParams> params = CreateChainParams(ArgsManager{}, chain);
        return node::StartupLoadQSAVERegistry(args, *params, error);
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_registered_startup_tests, StartupSetup)

BOOST_AUTO_TEST_CASE(regtest_loads_the_pinned_artifact)
{
    const Registry r = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
    const fs::path file = Write("good.bin", EncodeRegistry(r));
    std::string err;
    BOOST_REQUIRE_MESSAGE(Start(ChainType::REGTEST, fs::PathToString(file), r.hash.ToString(), err), err);
    const auto active = ActiveRegistry(ChainType::REGTEST);
    BOOST_REQUIRE(active);
    BOOST_CHECK(active->hash == r.hash);
    BOOST_CHECK_EQUAL(active->watermark_cutoff_height, 500);
    // No options: starts, with no registry.
    BOOST_CHECK(Start(ChainType::REGTEST, "", "", err));
    BOOST_CHECK(ActiveRegistry(ChainType::REGTEST) == nullptr);
}

BOOST_AUTO_TEST_CASE(every_wrong_thing_refuses_to_start)
{
    const Registry r = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
    const Bytes art = EncodeRegistry(r);
    const std::string good_file = fs::PathToString(Write("good.bin", art));
    const std::string good_hash = r.hash.ToString();
    int tried = 0, refused = 0;
    const auto refuse = [&](ChainType chain, const std::string& file, const std::string& hash, const std::string& must_contain, const std::string& what) {
        ++tried;
        std::string err;
        const bool started = Start(chain, file, hash, err);
        BOOST_CHECK_MESSAGE(!started, what + ": started");
        BOOST_CHECK_MESSAGE(err.find(must_contain) != std::string::npos, what + ": message was: " + err);
        BOOST_CHECK_MESSAGE(ActiveRegistry(ChainType::REGTEST) == nullptr, what + ": a registry was left in force");
        if (!started && err.find(must_contain) != std::string::npos) ++refused;
    };
    // Wrong hash.
    uint256 other = r.hash;
    *other.begin() ^= 1;
    refuse(ChainType::REGTEST, good_file, other.ToString(), "does not have the pinned hash", "wrong hash");
    refuse(ChainType::REGTEST, good_file, "", "-qsaveregistryhash (the hash the artifact must have) is missing", "no hash");
    refuse(ChainType::REGTEST, good_file, "abcd", "exactly 64 hexadecimal digits", "short hash");
    refuse(ChainType::REGTEST, good_file, std::string(64, 'z'), "exactly 64 hexadecimal digits", "hash that is not hex");
    // Missing artifact.
    refuse(ChainType::REGTEST, "", good_hash, "-qsaveregistry (the artifact file) is missing", "hash without a file");
    refuse(ChainType::REGTEST, fs::PathToString(dir / "absent.bin"), good_hash, "artifact file is missing", "file does not exist");
    refuse(ChainType::REGTEST, fs::PathToString(dir), good_hash, "artifact file is missing", "a directory");
    // An artifact that is another artifact, is damaged, is empty, or is too large (each with ITS OWN correct hash).
    {
        Bytes damaged = art;
        damaged[10] = 9; // unknown cutoff_rule
        refuse(ChainType::REGTEST, fs::PathToString(Write("damaged.bin", damaged)), RegistryHash(damaged).ToString(), "registry-unknown-cutoff-rule", "damaged artifact");
        refuse(ChainType::REGTEST, fs::PathToString(Write("damaged.bin", damaged)), good_hash, "does not have the pinned hash", "damaged artifact under the good hash");
        refuse(ChainType::REGTEST, fs::PathToString(Write("empty.bin", {})), RegistryHash({}).ToString(), "registry-truncated", "empty artifact");
        const Bytes big(node::MAX_QSAVE_REGISTRY_FILE_BYTES + 1, 0);
        refuse(ChainType::REGTEST, fs::PathToString(Write("big.bin", big)), RegistryHash(big).ToString(), "larger than", "over-long file");
    }
    // An artifact for another network.
    for (uint8_t net : {uint8_t{0}, uint8_t{1}, uint8_t{2}}) {
        Registry o = r;
        o.network_id = net;
        const Bytes a = EncodeRegistry(o);
        refuse(ChainType::REGTEST, fs::PathToString(Write("othernet.bin", a)), RegistryHash(a).ToString(), "for another network", "artifact for another network");
    }
    // Mainnet and the public test chains: refused whatever is supplied, including a registry made for that very network.
    const std::pair<ChainType, uint8_t> chains[] = {{ChainType::MAIN, 0}, {ChainType::TESTNET, 1}, {ChainType::TESTNET4, 1}, {ChainType::SIGNET, 2}};
    for (const auto& [chain, net] : chains) {
        Registry o = r;
        o.network_id = net;
        const Bytes a = EncodeRegistry(o);
        const std::string f = fs::PathToString(Write("own.bin", a));
        refuse(chain, f, RegistryHash(a).ToString(), "refused on this chain", "a valid registry for the chain's own network");
        refuse(chain, good_file, good_hash, "refused on this chain", "the regtest registry");
        refuse(chain, f, "", "refused on this chain", "file only");
        refuse(chain, "", good_hash, "refused on this chain", "hash only");
        // With no options those chains start, with no registry.
        std::string err;
        BOOST_CHECK(Start(chain, "", "", err));
        BOOST_CHECK(ActiveRegistry(chain) == nullptr);
    }
    BOOST_CHECK_EQUAL(tried, refused);
    BOOST_TEST_MESSAGE("STARTUP NEGATIVES tried=" << tried << " refused=" << refused);
}

// The enforcement height the startup step uses is the chain's mandatory height.
BOOST_AUTO_TEST_CASE(enforcement_gap_checked_at_startup)
{
    const Registry r = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
    const fs::path file = Write("good.bin", EncodeRegistry(r));
    ArgsManager args;
    args.AddArg("-qsaveregistry=<file>", "", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    args.AddArg("-qsaveregistryhash=<hex>", "", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    args.ForceSetArg("-qsaveregistry", fs::PathToString(file));
    args.ForceSetArg("-qsaveregistryhash", r.hash.ToString());
    for (const auto& [mandatory, ok] : {std::pair{506, true}, std::pair{505, false}, std::pair{500, false}, std::pair{100, false}}) {
        CChainParams::RegTestOptions opts;
        opts.qsave_mandatory_height = mandatory;
        const std::unique_ptr<const CChainParams> params = CChainParams::RegTest(opts);
        std::string err;
        BOOST_CHECK_EQUAL(node::StartupLoadQSAVERegistry(args, *params, err), ok);
        if (!ok) BOOST_CHECK(err.find("registry-enforcement-too-close-to-cutoff") != std::string::npos);
        BOOST_CHECK_EQUAL(ActiveRegistry(ChainType::REGTEST) != nullptr, ok);
        SetActiveRegistry(ChainType::REGTEST, nullptr);
    }
}

BOOST_AUTO_TEST_SUITE_END()
