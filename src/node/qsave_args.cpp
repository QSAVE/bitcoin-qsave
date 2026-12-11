// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/qsave_args.h>

#include <chainparams.h>
#include <kernel/chainparams.h> // QSAVEDevnet::PROFILE_NAME
#include <common/args.h>
#include <consensus/params.h>
#include <consensus/qsave/profile.h> // QSAVE::REGTEST_DEFAULT_PROFILE_NAME
#include <consensus/qsave/recovery/pool.h> // QSAVE: DecodePoolControl
#include <tinyformat.h>
#include <util/chaintype.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <cstdint>
#include <limits>
#include <optional>
#include <string>

using util::Error;
using util::Result;

namespace node {

bool IsShippingQSAVEProfileName(const std::string& name)
{
    return name == "regtest-qsave-lanes-v01" || name == QSAVEDevnet::PROFILE_NAME;
}

namespace {
//! Parse the -qsave enable-mode token. Returns std::nullopt for an unknown
//! value; the caller turns that into an operator-facing error.
std::optional<QSAVEEnableMode> ParseEnableMode(const std::string& value)
{
    if (value == "off") return QSAVEEnableMode::OFF;
    if (value == "auto") return QSAVEEnableMode::AUTO;
    if (value == "on") return QSAVEEnableMode::ON;
    if (value == "required") return QSAVEEnableMode::REQUIRED;
    return std::nullopt;
}

//! True iff the -qsaveprofile token is a profile name this node knows: the
//! two shipping profiles; the regtest default; the regtest test profile
//! regtest-recovery-v01; and the withdrawn regtest-seedproof-v01, kept so that
//! it is refused with its own message.
bool IsKnownProfileName(const std::string& value)
{
    if (IsShippingQSAVEProfileName(value)) return true;
    return value == QSAVE::REGTEST_DEFAULT_PROFILE_NAME ||
           value == "regtest-seedproof-v01" || // QSAVE: withdrawn; refused below with its own message
           value == "regtest-recovery-v01" ||  // QSAVE: protective recovery (regtest only)
           value == "regtest-qsave-lanes-v01" || // QSAVE integration: the real lanes only (regtest only)
           value == QSAVEDevnet::PROFILE_NAME; // QSAVE: development network (custom signet only)
}

//! The compiled-default profile token for a chain type (used for chain/profile
//! match). Only regtest has one; no other chain has a default profile.
std::string DefaultProfileNameForChain(ChainType chain)
{
    switch (chain) {
    case ChainType::REGTEST: return QSAVE::REGTEST_DEFAULT_PROFILE_NAME;
    case ChainType::SIGNET:
    case ChainType::TESTNET4:
    case ChainType::MAIN:
    case ChainType::TESTNET: return "";
    }
    return "";
}

//! The disabled sentinel for a compiled height; a finite height is < this value.
constexpr int kDisabledHeight = std::numeric_limits<int>::max();

//! Read a -qsave*height argument, validating the int32 profile-field range.
Result<std::optional<int>> ReadHeightArg(const ArgsManager& args, const std::string& arg_name)
{
    const auto value{args.GetIntArg(arg_name)};
    if (!value) return std::optional<int>{std::nullopt};
    if (*value < 0 || *value > std::numeric_limits<int32_t>::max()) {
        return Error{Untranslated(strprintf("%s (%d) is out of range; must be between 0 and %d", arg_name, *value, std::numeric_limits<int32_t>::max()))};
    }
    return std::optional<int>{static_cast<int>(*value)};
}
} // namespace

Result<QSAVEArgs> ParseQSAVEArgs(const ArgsManager& args, const CChainParams& chainparams)
{
    QSAVEArgs result;
    const ChainType chain = chainparams.GetChainType();
    const Consensus::Params& consensus = chainparams.GetConsensus();

    // -qsave=<off|auto|on|required>; unset -> AUTO (the struct default).
    if (const auto value{args.GetArg("-qsave")}) {
        const auto mode{ParseEnableMode(*value)};
        if (!mode) {
            return Error{Untranslated(strprintf("Invalid -qsave value '%s'; must be one of off, auto, on, required", *value))};
        }
        result.mode = *mode;
    }

    // -qsaveprofile=<name>; stored verbatim. Membership AND chain match are
    // both validated here (the CChainParams arg makes the chain available).
    if (const auto value{args.GetArg("-qsaveprofile")}) {
        if (!IsKnownProfileName(*value)) {
            return Error{Untranslated(strprintf("Invalid -qsaveprofile value '%s'; must be one of %s, regtest-qsave-lanes-v01, regtest-recovery-v01, %s", *value, QSAVE::REGTEST_DEFAULT_PROFILE_NAME, QSAVEDevnet::PROFILE_NAME))};
        }
        // regtest-seedproof-v01 is not selectable on any chain. Its verifier
        // (the STK2 scaffold, test/util/qsave_seed_stark.cpp, test only)
        // does not prove the seed derivation and draws its challenges from one
        // 64-bit field element. The node does not register that verifier
        // (init.cpp). The seed-derivation factor is -qsaveseedlane.
        if (*value == "regtest-seedproof-v01") { // QSAVE
            return Error{Untranslated("QSAVE: profile 'regtest-seedproof-v01' has been withdrawn: its verifier is a scaffold that does not prove the seed derivation. The seed-derivation factor is -qsaveseedlane with -qsavecarrierkind=pair.")}; // QSAVE
        } // QSAVE
        // Every token must match the active chain. Regtest accepts its
        // default, the test profile regtest-recovery-v01 and the lanes profile.
        const bool chain_match =
            (chain == ChainType::REGTEST && *value == DefaultProfileNameForChain(chain)) ||
            (chain == ChainType::REGTEST && (*value == "regtest-recovery-v01" || *value == "regtest-qsave-lanes-v01")) ||
            // The development-network profile: a custom signet only. The
            // chain parameters were built for it (CreateChainParams refuses
            // the name on the default signet), which is what the finite
            // compiled optional height shows.
            (chain == ChainType::SIGNET && *value == QSAVEDevnet::PROFILE_NAME &&
             consensus.qsave_optional_spend_height != kDisabledHeight);
        if (!chain_match) {
            return Error{Untranslated(strprintf("QSAVE: profile '%s' does not match the active chain '%s'.", *value, ChainTypeToString(chain)))};
        }
        result.profile_name = *value;
    }

    // Removed options.
    // They are still registered arguments (init.cpp), so that giving one is a
    // refusal with a message on every chain and never a silent no-op. Any
    // value refuses, =0 too. (On mainnet CreateChainParams has already refused
    // the first two by name.) After the -qsave and -qsaveprofile checks, where
    // the alias used to be read, so that an unknown profile name is still
    // reported as such.
    if (args.IsArgSet("-qsavestarkverifier")) {
        return Error{Untranslated("QSAVE: -qsavestarkverifier has been removed: the STK1 proof system and its profiles (regtest-stk1-v06, regtest-stk1-v07) are no longer in this node. Remove the option.")};
    }
    if (args.IsArgSet("-qsavetestkeylane")) {
        return Error{Untranslated("QSAVE: -qsavetestkeylane has been removed: this node has no test verifier, so there is no test lane for key-hash inputs. Remove the option.")};
    }
    if (args.IsArgSet("-qsavecarrierrelay")) {
        return Error{Untranslated("QSAVE: -qsavecarrierrelay has been removed: no profile had a carrier weight budget, so the option never changed what this node relays. Remove the option.")};
    }

    // The shipping profiles: the two built on the real lanes only. Their
    // carrier is the paired proof transaction and a malformed proof in the
    // optional window is invalid by consensus; neither is selectable for them.
    //
    // The regtest default takes the same fixed values.
    // It is the profile of a regtest node with no -qsaveprofile, or with its
    // name given. (It differs from regtest-qsave-lanes-v01 in one thing: it
    // loads with no registry.) `shipping_profile` below is "a profile with
    // the fixed values"; `fixed_name` is the name the messages print.
    const bool default_profile{chain == ChainType::REGTEST &&
                               (result.profile_name.empty() || result.profile_name == QSAVE::REGTEST_DEFAULT_PROFILE_NAME)};
    const bool shipping_profile{IsShippingQSAVEProfileName(result.profile_name) || default_profile};
    const std::string fixed_name{default_profile ? QSAVE::REGTEST_DEFAULT_PROFILE_NAME : result.profile_name};
    if (shipping_profile) result.carrier_pair = true;

    // The carrier switch, regtest only. The paired proof transaction is the
    // deployment carrier; the OP_RETURN carrier is
    // kept for tests of the base rule and is refused with a shipping profile.
    if (const auto value{args.GetArg("-qsavecarrierkind")}) {
        if (*value != "opreturn" && *value != "pair") {
            return Error{Untranslated(strprintf("Invalid -qsavecarrierkind value '%s'; must be opreturn or pair", *value))};
        }
        // Also on the development network (a custom signet with
        // the devnet profile; the profile check above already tied the name to
        // that chain). Refused on every other chain.
        const bool devnet{chain == ChainType::SIGNET && result.profile_name == QSAVEDevnet::PROFILE_NAME};
        if (*value == "pair" && chain != ChainType::REGTEST && !devnet) {
            return Error{Untranslated("QSAVE: -qsavecarrierkind=pair is for regtest and the development network only.")};
        }
        if (*value != "pair" && shipping_profile) {
            return Error{Untranslated(strprintf("QSAVE: -qsavecarrierkind=%s cannot be combined with -qsaveprofile=%s: its carrier is the paired proof transaction.", *value, fixed_name))};
        }
        result.carrier_pair = (*value == "pair");
    }
    if (const auto value{args.GetArg("-qsavepairplacement")}) {
        if (*value != "adjacent" && *value != "later") {
            return Error{Untranslated(strprintf("Invalid -qsavepairplacement value '%s'; must be adjacent or later", *value))};
        }
        if (!result.carrier_pair) {
            return Error{Untranslated("QSAVE: -qsavepairplacement is only valid with -qsavecarrierkind=pair.")};
        }
        // The placement of a profile with the
        // fixed values (the regtest default, regtest-qsave-lanes-v01 and the
        // development network's) is adjacent, and "later" is not one of its
        // values. It stays a switch of the test profile regtest-recovery-v01.
        if (*value == "later" && shipping_profile) {
            return Error{Untranslated(strprintf("QSAVE: -qsavepairplacement=later cannot be combined with -qsaveprofile=%s: its proof transaction is immediately after its spend (a fixed value of the profile). The option is honoured on -qsaveprofile=regtest-recovery-v01 only.", fixed_name))};
        }
        result.pair_placement_later = (*value == "later");
    }

    // The pool's control structure as data, regtest only (PROVISIONAL: none of
    // its values is fixed yet).
    if (const auto value{args.GetArg("-qsavepoolcontrol")}) {
        if (chain != ChainType::REGTEST) {
            return Error{Untranslated("QSAVE: -qsavepoolcontrol is regtest-only (the recovery pool's control structure is not yet fixed).")};
        }
        const auto bytes{TryParseHex<unsigned char>(*value)};
        if (!bytes || bytes->empty()) {
            return Error{Untranslated("QSAVE: -qsavepoolcontrol must be the hex of a pool control structure.")};
        }
        // In a shipping profile the pool's veto rule is option C and nothing
        // else: a veto lapses unless a second holder confirms it. Option A
        // (removal of a veto holder by the others, either variant) is refused,
        // alone or with C: a captured majority could disarm the honest
        // holders. So is option B and any other value. A structure that does not
        // decode is refused here too (fail closed). The period and the counts
        // stay data.
        if (shipping_profile) {
            const std::optional<QSAVE::recovery::PoolControl> control{QSAVE::recovery::DecodePoolControl(*bytes)};
            if (!control.has_value()) {
                return Error{Untranslated(strprintf("QSAVE: -qsavepoolcontrol for -qsaveprofile=%s does not decode as a pool control structure.", fixed_name))};
            }
            if (control->AnyRemoval()) {
                return Error{Untranslated(strprintf("QSAVE: -qsavepoolcontrol for -qsaveprofile=%s must not allow the removal of a veto holder by the others (option A is refused in a shipping profile; the veto rule is option C only).", fixed_name))};
            }
            if (!control->ShippingVetoRule()) {
                return Error{Untranslated(strprintf("QSAVE: -qsavepoolcontrol for -qsaveprofile=%s must use the confirmed veto and no other veto option (option C only: a veto lapses unless a second holder confirms it).", fixed_name))};
            }
            // An owner with a valid second
            // factor takes a coin back while a pool release of it is pending.
            // Required in a shipping profile.
            if (!control->ShippingOwnerRule()) {
                return Error{Untranslated(strprintf("QSAVE: -qsavepoolcontrol for -qsaveprofile=%s must have owner_beats_pending on (an owner with a valid second factor takes a coin back while a pool release of it is pending).", fixed_name))};
            }
        }
        result.pool_control = *bytes;
    }

    // The seed-derivation lane. Regtest and the development
    // network. The proof travels as witness data,
    // and a proof does not fit the OP_RETURN carrier's limits, so the lane is
    // taken only together with the paired carrier.
    if (args.GetBoolArg("-qsaveseedlane", false)) {
        const bool devnet{chain == ChainType::SIGNET && result.profile_name == QSAVEDevnet::PROFILE_NAME};
        if (chain != ChainType::REGTEST && !devnet) {
            return Error{Untranslated("QSAVE: -qsaveseedlane is for regtest and the development network only.")};
        }
        if (!result.carrier_pair) {
            return Error{Untranslated("QSAVE: -qsaveseedlane needs -qsavecarrierkind=pair (the seed proof travels as witness data).")};
        }
        result.seed_lane = true;
    }

    // The optional-stage mode as a switch, regtest only: between the optional
    // and the mandatory height the rules are consensus rules or relay policy only.
    if (const auto value{args.GetArg("-qsaveoptionalmode")}) {
        if (*value != "consensus" && *value != "relay") {
            return Error{Untranslated(strprintf("Invalid -qsaveoptionalmode value '%s'; must be consensus or relay", *value))};
        }
        if (*value == "relay" && chain != ChainType::REGTEST) {
            return Error{Untranslated("QSAVE: -qsaveoptionalmode=relay is regtest-only (a test switch; between the optional and the mandatory height the rules are consensus rules).")};
        }
        if (*value == "relay" && shipping_profile) {
            return Error{Untranslated(strprintf("QSAVE: -qsaveoptionalmode=relay cannot be combined with -qsaveprofile=%s: a malformed proof in the optional window is invalid by consensus.", fixed_name))};
        }
        result.optional_relay_only = (*value == "relay");
    }

    // Read the explicit height overrides (range-validated).
    std::optional<int> explicit_optional;
    std::optional<int> explicit_mandatory;
    if (auto height{ReadHeightArg(args, "-qsaveoptionalheight")}) {
        explicit_optional = *height;
    } else {
        return Error{util::ErrorString(height)};
    }
    if (auto height{ReadHeightArg(args, "-qsavemandatoryheight")}) {
        explicit_mandatory = *height;
    } else {
        return Error{util::ErrorString(height)};
    }

    // Resolve advertise_required / require_peers from the tri-state flags.
    // GetBoolArg(name) returns std::nullopt when unset, false when set to 0.
    const std::optional<bool> advertise{args.GetBoolArg("-qsaveadvertise")};
    const std::optional<bool> peer_require{args.GetBoolArg("-qsavepeerrequire")};
    const bool is_required{result.mode == QSAVEEnableMode::REQUIRED};

    // -qsaveadvertise rules.
    if (advertise.has_value()) {
        if (*advertise) {
            // -qsaveadvertise=1 is valid only with -qsave=required; the bit is
            // named and interpreted as a requirement, not a generic capability.
            if (!is_required) {
                return Error{Untranslated("QSAVE: -qsaveadvertise=1 is only valid with -qsave=required.")};
            }
            result.advertise_required = true;
        } else {
            // -qsaveadvertise=0 explicitly disables advertising. Pairing an
            // explicit 0 with -qsave=required is a configuration error.
            if (is_required) {
                return Error{Untranslated("QSAVE: -qsave=required cannot be combined with -qsaveadvertise=0; the NODE_QSAVE_REQUIRED service bit is a requirement and must be advertised.")};
            }
            result.advertise_required = false;
        }
    } else {
        // Unset: -qsave=required implies advertising; otherwise no advertising.
        result.advertise_required = is_required;
    }

    // -qsavepeerrequire rules: valid only with -qsave=required and
    // advertise_required=true.
    if (peer_require.value_or(false)) {
        if (!is_required) {
            return Error{Untranslated("QSAVE: -qsavepeerrequire=1 is only valid with -qsave=required.")};
        }
        if (!result.advertise_required) {
            // Defense-in-depth: implied by the rules above, kept explicit.
            return Error{Untranslated("QSAVE: -qsavepeerrequire=1 cannot be combined with -qsaveadvertise=0.")};
        }
        result.require_peers = true;
    }

    // Resolve `enabled`. Whether the active chain carries a compiled QSAVE default
    // is decided by its compiled optional height being finite (< sentinel).
    const bool chain_has_default{consensus.qsave_optional_spend_height != kDisabledHeight};
    switch (result.mode) {
    case QSAVEEnableMode::OFF:
        result.enabled = false;
        break;
    case QSAVEEnableMode::AUTO:
        result.enabled = chain_has_default;
        break;
    case QSAVEEnableMode::ON:
    case QSAVEEnableMode::REQUIRED:
        result.enabled = true;
        break;
    }

    // Resolve the heights. An explicit override is honoured on regtest only;
    // otherwise the compiled chain defaults are used. (The CreateChainParams
    // gate in src/chainparams.cpp refuses height args on every other chain; an
    // explicit value that reaches here on another chain is ignored.)
    const bool override_allowed{chain == ChainType::REGTEST};
    if (override_allowed && explicit_optional) {
        result.optional_height = explicit_optional;
    } else {
        result.optional_height = consensus.qsave_optional_spend_height;
    }
    if (override_allowed && explicit_mandatory) {
        result.mandatory_height = explicit_mandatory;
    } else {
        result.mandatory_height = consensus.qsave_mandatory_height;
    }

    // -qsave=required needs a finite mandatory height (explicit or compiled).
    if (is_required &&
        (!result.mandatory_height || *result.mandatory_height == kDisabledHeight)) {
        return Error{Untranslated("QSAVE: -qsave=required requires a finite mandatory height (set -qsavemandatoryheight or select a profile/chain with a compiled mandatory height).")};
    }

    // Ordering: a finite mandatory height must not be lower than the optional one.
    if (result.optional_height && result.mandatory_height &&
        *result.mandatory_height != kDisabledHeight &&
        *result.mandatory_height < *result.optional_height) {
        return Error{Untranslated(strprintf("QSAVE: mandatory height (%d) must not be lower than optional height (%d).", *result.mandatory_height, *result.optional_height))};
    }

    return result;
}

} // namespace node
