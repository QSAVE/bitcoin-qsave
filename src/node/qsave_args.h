// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: node startup configuration parser. Reads the operator-facing -qsave*
// arguments into a QSAVEArgs struct and resolves the advertise/require-peers
// booleans.
// Only argument-self-consistency rules are enforced here; chain-context checks
// (compiled default heights, chain/profile match, verifier auth-mode support,
// mandatory >= optional) are enforced later in src/init.cpp.

#ifndef BITCOIN_NODE_QSAVE_ARGS_H
#define BITCOIN_NODE_QSAVE_ARGS_H

#include <util/result.h>

#include <optional>
#include <string>
#include <vector>

class ArgsManager;
class CChainParams;

namespace node {

//! How QSAVE participation is configured at startup.
//! - OFF: no profile is loaded; QSAVE rules are not enforced locally.
//! - AUTO: use the compiled chain defaults (resolved here against chainparams).
//! - ON: the profile is loaded and QSAVE rules are enforced at configured
//!   heights, but peers are not required to advertise QSAVE.
//! - REQUIRED: QSAVE mandatory validation is configured and the node must
//!   advertise NODE_QSAVE_REQUIRED.
enum class QSAVEEnableMode {
    OFF,
    AUTO,
    ON,
    REQUIRED,
};

//! Parsed, validated, and RESOLVED -qsave* startup configuration. This is the
//! single process-wide QSAVE arg surface; ParseQSAVEArgs fills every field
//! (including the resolved enabled/heights) and SetQSAVEArgs publishes it.
struct QSAVEArgs {
    QSAVEEnableMode mode{QSAVEEnableMode::AUTO};
    //! Raw -qsaveprofile token: regtest-qsave-default-v01, regtest-qsave-lanes-v01
    //! or regtest-recovery-v01 (regtest), or the development network's profile
    //! (a custom signet). Empty when -qsaveprofile is unset (the loader then
    //! takes the chain default: regtest-qsave-default-v01 on regtest, none on
    //! any other chain).
    std::string profile_name;
    //! Resolved from -qsave/-qsaveadvertise: true iff the node advertises
    //! NODE_QSAVE_REQUIRED.
    bool advertise_required{false};
    //! Resolved from -qsavepeerrequire: true iff peers must advertise QSAVE.
    bool require_peers{false};
    //! Resolved: a profile should be loaded for the active chain. OFF => false;
    //! AUTO => true iff chainparams carries a compiled QSAVE default;
    //! ON/REQUIRED => true.
    bool enabled{false};
    //! Resolved optional activation height: the explicit -qsaveoptionalheight when
    //! an override is permitted, else the compiled chain default.
    std::optional<int> optional_height;
    //! Resolved mandatory activation height: the explicit -qsavemandatoryheight
    //! when an override is permitted, else the compiled chain default.
    std::optional<int> mandatory_height;
    //! PROVISIONAL. -qsavecarrierkind=opreturn|pair (regtest
    //! only): true selects the paired proof transaction; false, the default,
    //! is the OP_RETURN carrier.
    bool carrier_pair{false};
    //! -qsavepairplacement=adjacent|later (with -qsavecarrierkind=pair): true
    //! lets the proof transaction sit anywhere later in the block; false, the
    //! default, puts it immediately after its spend. "later" is honoured on
    //! regtest-recovery-v01 only: the profiles with the fixed values (the
    //! regtest default, regtest-qsave-lanes-v01, the development network's)
    //! refuse it at startup and do not load with it.
    bool pair_placement_later{false};
    //! -qsavepoolcontrol=<hex> (regtest only): the canonical bytes of a pool
    //! control structure (consensus/qsave/recovery/pool.h PoolControl::Encode)
    //! to load in place of the regtest profile's default. PROVISIONAL: no
    //! value of any structure is fixed yet. Empty: the default structure. The bytes are
    //! decoded and validated when the profile is loaded; a structure that
    //! does not validate refuses startup.
    std::vector<unsigned char> pool_control;
    //! The optional-stage mode as a switch. -qsaveoptionalmode=consensus|relay
    //! (regtest only): true makes the rules relay policy only before the
    //! mandatory height; false, the default, is consensus from the optional
    //! height.
    bool optional_relay_only{false};
    //! -qsaveseedlane (regtest and the development network; needs
    //! -qsavecarrierkind=pair): add the seed-derivation factor to the profile,
    //! one proof system per source family (P2WPKH, P2PKH, P2SH-P2WPKH, P2TR
    //! key path), pinned to the unified seed-proof verifier
    //! (consensus/qsave/seedproof/seedproof_adapter.h). The regtest default,
    //! the lanes profile and the development network's have the seed lanes
    //! always; the switch matters for regtest-recovery-v01.
    bool seed_lane{false};
};

//! THE ONE canonical parse signature. Parses the -qsave* arguments and performs
//! ALL validation inside it, against the active chain: the arg-combination
//! refusals (mode/advertise/peerrequire coherence), the chain/profile-match
//! refusal, and the mandatory >= optional ordering, returning an operator-facing
//! error string on any failure. It also RESOLVES `enabled` (OFF => false;
//! AUTO => true iff chainparams has a compiled QSAVE default; ON/REQUIRED =>
//! true) and resolves optional_height/mandatory_height from the explicit args
//! when permitted, otherwise from the compiled chain defaults.
//!
//! Returns an error (operator-facing) when the argument set is internally
//! inconsistent or inconsistent with the active chain:
//! - a removed option is given, with any value, on any chain
//!   (-qsavestarkverifier, -qsavetestkeylane, -qsavecarrierrelay),
//! - -qsave has an unknown value (not off|auto|on|required),
//! - -qsaveprofile has an unknown value,
//! - -qsaveprofile does not match the active chain,
//! - -qsave=required has no finite mandatory height (explicit arg or chain default),
//! - -qsave=required is paired with explicit -qsaveadvertise=0,
//! - -qsaveadvertise=1 is set while -qsave is not required,
//! - -qsavepeerrequire=1 is set while -qsave is not required, or while
//!   advertise_required is not true,
//! - a height argument is negative or exceeds the int32 profile field range,
//! - the resolved mandatory height is lower than the resolved optional height.
[[nodiscard]] util::Result<QSAVEArgs> ParseQSAVEArgs(const ArgsManager& args, const CChainParams& chainparams);

//! The shipping profiles: the two built on the real lanes only
//! (regtest-qsave-lanes-v01 and the development network's). These values
//! are fixed in them: the paired carrier, consensus rules from the optional
//! height, the confirmed veto (option C), SLH-DSA-SHA2-128s in their registries.
bool IsShippingQSAVEProfileName(const std::string& name);

//! Publish the process-wide resolved QSAVE args. Set once during init, before the
//! first LoadQSAVEProfile and before peer setup. Process-wide.
void SetQSAVEArgs(const QSAVEArgs& args);

//! Read the process-wide resolved QSAVE args published by SetQSAVEArgs. Until
//! init publishes the parsed value (every C++ unit/integration test path), this
//! returns the UNSET default {mode=AUTO, profile_name="", enabled=true} so the
//! loader preserves the legacy "regtest always loads a profile" test behaviour
//! (the LoadQSAVEProfile selector keeps non-regtest chains fail-closed). A real
//! node always calls SetQSAVEArgs in AppInitMain first. Process-wide.
const QSAVEArgs& GetQSAVEArgs();

//! Process-wide read of the resolved "require peers" flag
//! (GetQSAVEArgs().require_peers). Consumed by net_processing for peer
//! desirability and VERSION enforcement.
bool GetQSAVERequirePeers();

//! Process-wide read of the resolved "advertise required" flag
//! (GetQSAVEArgs().advertise_required). Consumed by net_processing's qsaveprofile
//! send/parse and by getqsaveinfo.
bool GetQSAVEAdvertiseRequired();

} // namespace node

#endif // BITCOIN_NODE_QSAVE_ARGS_H
