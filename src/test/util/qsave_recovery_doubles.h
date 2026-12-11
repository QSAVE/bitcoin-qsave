// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE unit-test doubles for the protective-recovery suites. TEST ONLY.
//
// Nothing here is compiled into bitcoind, the consensus library or the kernel
// library: this file is part of the test utility library only, and the
// doubles are registered from a test fixture (RecoveryDoublesScope), never at
// node startup.
//
// What is here:
//   - Route doubles: two recovery proof verifiers (route_iface.h) that accept
//     a fixed, publicly computable artifact. They exist so that the recovery
//     and pool state machines (release records, items, destinations, fees,
//     delays, vetoes) can be tested without making a real factor per case.
//     Route 1's double is the pre-committed-authority structure check with a
//     public stand-in for the proof of knowledge (qsave_route1_double.h);
//     route 2's double is Cx || TH(secret || Cx || release_message) with a
//     public secret. Neither proves anything about an owner.
//   - A native-path double: an output rule and executed-path rule for one
//     fixed witness-v2 program, with a spend-side verifier that refuses every
//     proof. It exists to exercise native-path CLASSIFICATION (no
//     node-loadable profile lists a native path).
//   - Builders for the unit-test profile: the regtest test profile
//     (regtest-recovery-v01's identifiers) with the registered route as its
//     proof system (a fixed test registry, put in force by the scope), and the
//     recovery extension with its routes pinned to the route doubles.

#ifndef BITCOIN_TEST_UTIL_QSAVE_RECOVERY_DOUBLES_H
#define BITCOIN_TEST_UTIL_QSAVE_RECOVERY_DOUBLES_H

#include <consensus/qsave/deployment.h>
#include <consensus/qsave/pair.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/pool.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/registered/registry.h>
#include <uint256.h>

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace qsave_test {

//! The height at which advance registration ends in the fixed test registry (one SLH-DSA-SHA2-128s entry).
inline constexpr int TEST_REGISTRY_CUTOFF{50};

//! The fixed test registry.
std::shared_ptr<const QSAVE::registered::Registry> TestRegistry();

//! Verifier ids the unit-test profile pins for routes 1 and 2.
uint256 Route1DoubleVerifierId();
uint256 Route2DoubleVerifierId();

//! The 64-byte artifact the route 2 double accepts for a release message.
std::vector<unsigned char> BuildRoute2DoubleArtifact(const uint256& cx, const uint256& release_message);

//! The native-path double (classification tests only; it authorizes nothing).
std::vector<unsigned char> NativeDoubleScriptPubKey();
std::vector<unsigned char> NativeDoubleLeaf();
QSAVE::QSAVENativePathEntry NativeDoubleEntry(const QSAVE::QSAVEProductionProfile& base);

//! Register the doubles (idempotent). Called by RecoveryDoublesScope.
void RegisterRecoveryDoubles();

//! Fixture member. Puts the test registry in force on regtest and registers
//! the doubles; on destruction no registry is in force.
struct RecoveryDoublesScope {
    std::shared_ptr<const QSAVE::registered::Registry> registry;
    RecoveryDoublesScope();
    ~RecoveryDoublesScope();
};

struct ProfileOptions {
    bool with_native{false};  //!< the native registry holds NativeDoubleEntry
    bool pair_carrier{false}; //!< the paired proof transaction as carrier
    QSAVE::PairPlacement placement{QSAVE::PairPlacement::IMMEDIATELY_AFTER};
    const QSAVE::recovery::PoolControl* control{nullptr}; //!< in place of the regtest default
    bool delay_variant{false}; //!< rapid_recovery_delay_blocks = 3
    //! true: routes 1 and 2 are pinned to the route doubles. false: as the
    //! node's loader pins them for this composition (route 1 the registered
    //! route's release verifier, route 2 the verifier that refuses everything).
    bool route_doubles{true};
};

//! The unit-test profile. Needs a RecoveryDoublesScope alive (the registered
//! lane is taken from the registry in force). nullopt if it does not validate.
std::optional<QSAVE::QSAVEProductionProfile> BuildRecoveryProfile(int optional_height, int mandatory_height,
                                                                  const ProfileOptions& options = {},
                                                                  std::string* error = nullptr);

//! The recovery extension of `base` with `options` applied (routes, native
//! entry, delay), hashes finalized. Not validated.
std::optional<QSAVE::recovery::QSAVERecoveryProfile> BuildRecoveryExtension(const QSAVE::QSAVEProductionProfile& base,
                                                                            const ProfileOptions& options = {});

} // namespace qsave_test

#endif // BITCOIN_TEST_UTIL_QSAVE_RECOVERY_DOUBLES_H
