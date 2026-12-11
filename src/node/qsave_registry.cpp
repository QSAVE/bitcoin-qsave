// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/qsave_registry.h>

#include <node/qsave_args.h>

#include <common/args.h>
#include <consensus/qsave/profile.h> // QSAVE: LoadQSAVEProfile (the registry belongs to a profile)
#include <consensus/qsave/registered/multisig_factor.h> // RegistryAdmitsMultisig
#include <consensus/qsave/registered/registry.h>
#include <kernel/chainparams.h>
#include <logging.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/readwritefile.h>

#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <utility>

namespace node {

bool StartupLoadQSAVERegistry(const ArgsManager& args, const CChainParams& chainparams, std::string& error)
{
    using namespace QSAVE::registered;
    const ChainType chain = chainparams.GetChainType();
    const bool have_file = args.IsArgSet("-qsaveregistry");
    const bool have_hash = args.IsArgSet("-qsaveregistryhash");
    // The development network is a signet whose chain
    // parameters were built for the devnet profile (a custom challenge,
    // signalled activation, finite heights: kernel/chainparams.cpp) and on
    // which that profile is selected. It may take a registry; the default
    // signet may not. (The devnet profile is built on the real lanes
    // and loads only once a registry is in force, so the profile cannot be
    // asked here; the same chain test LoadQSAVEProfile makes is used.)
    if (chain == ChainType::SIGNET) {
        const Consensus::Params& c{chainparams.GetConsensus()};
        SetSignetIsQSAVEDevnet(node::GetQSAVEArgs().enabled &&
                               node::GetQSAVEArgs().profile_name == QSAVEDevnet::PROFILE_NAME &&
                               c.signet_blocks && c.signet_challenge != DefaultSignetChallenge() &&
                               c.qsave_activation_mode == Consensus::Params::QSAVEActivationMode::SIGNALLED &&
                               c.qsave_optional_spend_height != std::numeric_limits<int>::max());
    }
    if (!have_file && !have_hash) {
        error.clear();
        return true; // no registry: the registered route is inactive
    }
    if (!ChainMayHaveRegistry(chain)) {
        error = strprintf("no registered-route registry is pinned for the %s chain, and one cannot be supplied: "
                          "-qsaveregistry and -qsaveregistryhash are refused on this chain", ChainTypeToString(chain));
        return false;
    }
    // The registered route is a lane of the QSAVE profile. With
    // no profile loaded there is no rule for a registry to belong to.
    // The profiles that load only once a registry is in force are the
    // exception to the order: they cannot be asked for here. They are the
    // lanes profile, the development network's, and the test profile
    // regtest-recovery-v01 (whose one proof system, unless it is given the
    // seed lane, is the registered lane). Startup refuses afterwards if the
    // profile did not load (init.cpp).
    const bool lanes_profile{node::GetQSAVEArgs().profile_name == "regtest-qsave-lanes-v01" ||
                             node::GetQSAVEArgs().profile_name == "regtest-recovery-v01" ||
                             node::GetQSAVEArgs().profile_name == QSAVEDevnet::PROFILE_NAME};
    if (!lanes_profile && !QSAVE::LoadQSAVEProfile(chainparams).has_value()) {
        error = "a registry needs a QSAVE profile on this chain and none is loaded (-qsave=off, or a profile that did not load)";
        return false;
    }
    if (!have_file) {
        error = "-qsaveregistryhash is set but -qsaveregistry (the artifact file) is missing";
        return false;
    }
    if (!have_hash) {
        error = "-qsaveregistry is set but -qsaveregistryhash (the hash the artifact must have) is missing";
        return false;
    }
    const std::string hash_hex = args.GetArg("-qsaveregistryhash", "");
    const std::optional<uint256> pinned = uint256::FromHex(hash_hex);
    if (!pinned) {
        error = "-qsaveregistryhash must be exactly 64 hexadecimal digits";
        return false;
    }
    const fs::path path = args.GetPathArg("-qsaveregistry");
    if (path.empty() || !fs::exists(path) || !fs::is_regular_file(path)) {
        error = strprintf("the registry artifact file is missing: %s", fs::PathToString(path));
        return false;
    }
    // Read one byte more than the limit so that an over-long file is seen as such.
    const auto [read_ok, contents] = ReadBinaryFile(path, MAX_QSAVE_REGISTRY_FILE_BYTES + 1);
    if (!read_ok) {
        error = strprintf("the registry artifact file cannot be read: %s", fs::PathToString(path));
        return false;
    }
    if (contents.size() > MAX_QSAVE_REGISTRY_FILE_BYTES) {
        error = strprintf("the registry artifact file is larger than %u bytes: %s", MAX_QSAVE_REGISTRY_FILE_BYTES, fs::PathToString(path));
        return false;
    }
    const std::span<const unsigned char> artifact{reinterpret_cast<const unsigned char*>(contents.data()), contents.size()};
    std::shared_ptr<const Registry> registry;
    std::string reason;
    // The enforcement height is the chain's mandatory height.
    if (!PinRegistryForChain(chain, artifact, *pinned, chainparams.GetConsensus().qsave_mandatory_height, registry, reason)) {
        if (reason == "registry-hash-mismatch") {
            error = strprintf("the registry artifact does not have the pinned hash (%s): artifact hash %s, -qsaveregistryhash %s", reason,
                              RegistryHash(artifact).ToString(), pinned->ToString());
        } else if (reason == "registry-wrong-network") {
            error = strprintf("the registry artifact is for another network (%s)", reason);
        } else {
            error = strprintf("the registry artifact was refused (%s)", reason);
        }
        return false;
    }
    // The shipping profiles' registries are
    // SLH-DSA-SHA2-128s. (The profile loader fails closed on the same.)
    // The regtest default (no -qsaveprofile, or its name) takes the same.
    const std::string& profile_name{node::GetQSAVEArgs().profile_name};
    const bool regtest_default{chain == ChainType::REGTEST &&
                               (profile_name.empty() || profile_name == QSAVE::REGTEST_DEFAULT_PROFILE_NAME)};
    if (IsShippingQSAVEProfileName(profile_name) || regtest_default) {
        for (const RegistryEntry& e : registry->entries) {
            if (e.parameter_set != QSAVE::SHIPPING_SLHDSA_PARAMETER_SET) {
                error = strprintf("-qsaveprofile=%s takes a registry of SLH-DSA-SHA2-128s entries only; entry %u names parameter set %u",
                                  regtest_default ? QSAVE::REGTEST_DEFAULT_PROFILE_NAME : profile_name, e.authority_profile, e.parameter_set);
                return false;
            }
        }
    }
    // The multisignature second factor is admitted. A registry entry that lists source profile 0x02
    // (multisignature signer records) is accepted under every profile, the
    // shipping profiles included, and the log says which the registry does.
    LogInfo("QSAVE registered-route registry: multisignature signer records (source profile 0x02) are %s\n",
            QSAVE::registered::RegistryAdmitsMultisig(*registry) ? "admitted by this registry" : "not listed by this registry");
    if (!SetActiveRegistry(chain, std::move(registry))) {
        error = "the registry could not be put in force on this chain";
        return false;
    }
    error.clear();
    return true;
}

} // namespace node
