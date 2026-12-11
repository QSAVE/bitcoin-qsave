// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>

#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <util/log.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <cassert>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <vector>

using util::SplitString;

void ReadSigNetArgs(const ArgsManager& args, CChainParams::SigNetOptions& options)
{
    if (!args.GetArgs("-signetseednode").empty()) {
        options.seeds.emplace(args.GetArgs("-signetseednode"));
    }
    if (!args.GetArgs("-signetchallenge").empty()) {
        const auto signet_challenge = args.GetArgs("-signetchallenge");
        if (signet_challenge.size() != 1) {
            throw std::runtime_error("-signetchallenge cannot be multiple values.");
        }
        const auto val{TryParseHex<uint8_t>(signet_challenge[0])};
        if (!val) {
            throw std::runtime_error(strprintf("-signetchallenge must be hex, not '%s'.", signet_challenge[0]));
        }
        options.challenge.emplace(*val);
    }
}

void ReadRegTestArgs(const ArgsManager& args, CChainParams::RegTestOptions& options)
{
    if (auto value = args.GetBoolArg("-fastprune")) options.fastprune = *value;
    if (HasTestOption(args, "bip94")) options.enforce_bip94 = true;

    // QSAVE: -testactivationheight handles buried deployments only. The QSAVE two-stage
    // heights (qsave_optional_spend_height / qsave_mandatory_height) live directly in
    // Consensus::Params (not the BuriedDeployment enum); regtest defaults are set in the
    // CRegTestParams constructor. qsave is therefore (correctly) rejected here as
    // an invalid -testactivationheight name.
    for (const std::string& arg : args.GetArgs("-testactivationheight")) {
        const auto found{arg.find('@')};
        if (found == std::string::npos) {
            throw std::runtime_error(strprintf("Invalid format (%s) for -testactivationheight=name@height.", arg));
        }

        const auto value{arg.substr(found + 1)};
        const auto height{ToIntegral<int32_t>(value)};
        if (!height || *height < 0 || *height >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%s) for -testactivationheight=name@height.", arg));
        }

        const auto deployment_name{arg.substr(0, found)};
        if (const auto buried_deployment = GetBuriedDeployment(deployment_name)) {
            options.activation_heights[*buried_deployment] = *height;
        } else {
            throw std::runtime_error(strprintf("Invalid name (%s) for -testactivationheight=name@height.", arg));
        }
    }

    // QSAVE: regtest override for the two-stage QSAVE enforcement heights so functional
    // tests can pin them low (e.g. mandatory at a low height to exercise mandatory enforcement).
    // These live directly in Consensus::Params, not the BuriedDeployment enum, so they are
    // threaded through RegTestOptions and applied in the CRegTestParams constructor.
    // On non-regtest chains the same two args are refused; that gate lives in
    // CreateChainParams below.
    // QSAVE: the -qsave{optional,mandatory}height regtest overrides.
    if (args.IsArgSet("-qsaveoptionalheight")) {
        const auto value{args.GetIntArg("-qsaveoptionalheight", 0)};
        if (value < 0 || value >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%d) for -qsaveoptionalheight.", value));
        }
        options.qsave_optional_spend_height = static_cast<int>(value);
    }
    if (args.IsArgSet("-qsavemandatoryheight")) {
        const auto value{args.GetIntArg("-qsavemandatoryheight", 0)};
        if (value < 0 || value >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%d) for -qsavemandatoryheight.", value));
        }
        options.qsave_mandatory_height = static_cast<int>(value);
    }

    // QSAVE: regtest-only switch for the activation mode.
    if (const auto mode{args.GetArg("-qsaveactivation")}) {
        if (*mode == "signalled") {
            options.qsave_signalled = true;
        } else if (*mode != "flag_height") {
            throw std::runtime_error(strprintf("Invalid -qsaveactivation value '%s'; must be flag_height or signalled.", *mode));
        }
    }

    for (const std::string& strDeployment : args.GetArgs("-vbparams")) {
        std::vector<std::string> vDeploymentParams = SplitString(strDeployment, ':');
        if (vDeploymentParams.size() < 3 || 4 < vDeploymentParams.size()) {
            throw std::runtime_error("Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]");
        }
        CChainParams::VersionBitsParameters vbparams{};
        const auto start_time{ToIntegral<int64_t>(vDeploymentParams[1])};
        if (!start_time) {
            throw std::runtime_error(strprintf("Invalid nStartTime (%s)", vDeploymentParams[1]));
        }
        vbparams.start_time = *start_time;
        const auto timeout{ToIntegral<int64_t>(vDeploymentParams[2])};
        if (!timeout) {
            throw std::runtime_error(strprintf("Invalid nTimeout (%s)", vDeploymentParams[2]));
        }
        vbparams.timeout = *timeout;
        if (vDeploymentParams.size() >= 4) {
            const auto min_activation_height{ToIntegral<int64_t>(vDeploymentParams[3])};
            if (!min_activation_height) {
                throw std::runtime_error(strprintf("Invalid min_activation_height (%s)", vDeploymentParams[3]));
            }
            vbparams.min_activation_height = *min_activation_height;
        } else {
            vbparams.min_activation_height = 0;
        }
        bool found = false;
        // QSAVE: name match below is generic over VersionBitsDeploymentInfo, so
        // -vbparams qsave:<start>:<timeout>[:<min_activation_height>] resolves to
        // DEPLOYMENT_QSAVE automatically. No QSAVE-specific branch needed.
        for (int j=0; j < (int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++j) {
            if (vDeploymentParams[0] == VersionBitsDeploymentInfo[j].name) {
                options.version_bits_parameters[Consensus::DeploymentPos(j)] = vbparams;
                found = true;
                LogInfo("Setting version bits activation parameters for %s to start=%ld, timeout=%ld, min_activation_height=%d",
                        vDeploymentParams[0], vbparams.start_time, vbparams.timeout, vbparams.min_activation_height);
                break;
            }
        }
        if (!found) {
            throw std::runtime_error(strprintf("Invalid deployment (%s)", vDeploymentParams[0]));
        }
    }
}

static std::unique_ptr<const CChainParams> globalChainParams;

const CChainParams &Params() {
    assert(globalChainParams);
    return *globalChainParams;
}

std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const ChainType chain)
{
    // QSAVE: nothing may activate on mainnet in this release. Every
    // argument that selects a profile, a height or a verifier is refused there,
    // so none of them can be given and silently do nothing.
    if (chain == ChainType::MAIN) {
        // Integration: the switches the carrier line and the seed lane added
        // are in the list too. (-qsaveregistry and -qsaveregistryhash are
        // refused on mainnet by the registry loader, with its own message:
        // node/qsave_registry.cpp.) -qsavestarkverifier and -qsavetestkeylane
        // are removed options: they stay in this list, and on every other
        // chain ParseQSAVEArgs refuses them (node/qsave_args.cpp).
        for (const char* arg : {"-qsaveprofile", "-qsaveoptionalheight", "-qsavemandatoryheight",
                                "-qsaveactivation", "-qsavetestdoubles", "-qsavestarkverifier",
                                "-qsavecarrierkind", "-qsavepairplacement", "-qsavetestkeylane",
                                "-qsaveoptionalmode", "-qsaveseedlane"}) {
            if (args.IsArgSet(arg)) {
                throw std::runtime_error(strprintf("QSAVE: %s is refused on mainnet; no QSAVE profile may be loaded on mainnet in this release.", arg));
            }
        }
    }
    // QSAVE: -qsaveoptionalheight / -qsavemandatoryheight override the compiled
    // chain default QSAVE heights. They are unconditionally honoured on regtest (applied
    // in ReadRegTestArgs -> CRegTestParams). On every other chain they are refused, so a
    // stray height argument cannot fork local consensus on main/testnet/testnet4/signet.
    // The development network's heights are compiled.
    if (chain != ChainType::REGTEST &&
        (args.IsArgSet("-qsaveoptionalheight") || args.IsArgSet("-qsavemandatoryheight"))) {
        throw std::runtime_error("-qsaveoptionalheight/-qsavemandatoryheight may only be set on regtest.");
    }
    // QSAVE: the activation-mode switch is a regtest test hook. The
    // devnet's mode is compiled; no other chain has one to switch.
    if (chain != ChainType::REGTEST && args.IsArgSet("-qsaveactivation")) {
        throw std::runtime_error("-qsaveactivation may only be set on regtest.");
    }
    // QSAVE development network: the profile name is valid only on a custom
    // signet.
    const bool qsave_devnet_selected{args.GetArg("-qsaveprofile", "") == QSAVEDevnet::PROFILE_NAME};
    if (qsave_devnet_selected && chain != ChainType::SIGNET) {
        throw std::runtime_error(strprintf("-qsaveprofile=%s may only be set on a custom signet.", QSAVEDevnet::PROFILE_NAME));
    }
    // QSAVE: the development network runs the real lanes and
    // the real release verifiers. The placeholder switch is gone, and so is
    // the first devnet profile, which needed it.
    if (args.IsArgSet("-qsavetestdoubles")) {
        throw std::runtime_error(strprintf("-qsavetestdoubles has been removed: the development network (-qsaveprofile=%s) runs the real verifiers only.", QSAVEDevnet::PROFILE_NAME));
    }
    if (args.GetArg("-qsaveprofile", "") == QSAVEDevnet::WITHDRAWN_PROFILE_NAME) {
        throw std::runtime_error(strprintf("-qsaveprofile=%s has been withdrawn (it pinned STK1 and placeholder recovery verifiers); the development network profile is %s.", QSAVEDevnet::WITHDRAWN_PROFILE_NAME, QSAVEDevnet::PROFILE_NAME));
    }
    switch (chain) {
    case ChainType::MAIN:
        return CChainParams::Main();
    case ChainType::TESTNET:
        return CChainParams::TestNet();
    case ChainType::TESTNET4:
        return CChainParams::TestNet4();
    case ChainType::SIGNET: {
        auto opts = CChainParams::SigNetOptions{};
        ReadSigNetArgs(args, opts);
        if (qsave_devnet_selected) {
            if (!opts.challenge || *opts.challenge == DefaultSignetChallenge()) {
                throw std::runtime_error(strprintf("-qsaveprofile=%s needs a custom -signetchallenge; it is refused on the default signet.", QSAVEDevnet::PROFILE_NAME));
            }
            opts.qsave_devnet = true;
        }
        return CChainParams::SigNet(opts);
    }
    case ChainType::REGTEST: {
        auto opts = CChainParams::RegTestOptions{};
        ReadRegTestArgs(args, opts);
        return CChainParams::RegTest(opts);
    }
    }
    assert(false);
}

void SelectParams(const ChainType chain)
{
    SelectBaseParams(chain);
    globalChainParams = CreateChainParams(gArgs, chain);
}
