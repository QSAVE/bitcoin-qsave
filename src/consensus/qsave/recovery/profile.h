// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: recovery-profile types and the pure REGTEST-only
// factory.
//
// Every pinned value here is regtest-only and TBD in the BIPs; the resolved
// derivations live in contrib/qsave-recovery/profile_pins.v1.json (generated
// by contrib/qsave-recovery/gen_profile_pins.py, an independent Python
// reimplementation). qsave_recovery_profile_cost_tests asserts that
// BuildRegtestRecoveryProfile reproduces that file byte-for-byte, including
// recovery_profile_hash over CanonicalEncode().

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_PROFILE_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_PROFILE_H

#include <consensus/qsave/deployment.h> // QSAVENativePathEntry
#include <consensus/qsave/recovery/pool.h>
#include <pubkey.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace QSAVE {

struct QSAVEProductionProfile; // fwd; consensus/qsave/profile.h

namespace recovery {

//! Universal input scope of the recovery profile (conditional-spending BIP
//! "Universal input scope"). v1 pins exactly one mode.
enum class RecoveryScopeMode : uint8_t {
    UNIVERSAL_UNMIGRATED = 1,
};

//! One establishment route pinned by the profile (recovery BIP "Destination
//! constraint on the pass-through path"). route_number is the BIP's route
//! ordinal (1 pre-committed, 2 release-proved); fallback
//! order is ascending. An id that does not resolve in the startup route
//! registry refuses startup (fail closed), never a transaction-time skip.
struct QSAVERecoveryRouteConfig {
    uint8_t route_number{0};
    uint256 route_rule_id;
    uint256 verifier_id;
    bool enabled{false};
};

//! One evidence-class row of the assessed-claim policy table (recovery BIP
//! "Actuarial recovery schedule" — example regtest values; final policy TBD).
//! The table NEVER applies to the owner path.
struct QSAVERecoveryPolicyRow {
    uint8_t evidence_class{0};
    uint16_t provisional_release_bps{0};
    uint16_t reserve_bps{0};
    uint32_t challenge_blocks{0};
    //! Blocks a RESERVE output of this class must age before a finality
    //! certificate may dispose of it (recovery BIP minimum_reserve_blocks).
    uint32_t reserve_blocks{0};
};

//! The recovery extension of a QSAVEProductionProfile. Every loaded profile
//! carries one; enforcement without it is refused.
struct QSAVERecoveryProfile {
    uint256 recovery_profile_id;
    uint256 recovery_profile_hash;   //!< TaggedHash("QSAVE/recovery/profile-hash/v2", CanonicalEncode())
    uint256 recovery_policy_id;
    //! Hash of the DEPLOYMENT profile (deployment.h) that this recovery
    //! profile belongs to. The deployment profile commits to
    //! recovery_profile_hash, so this field is derived after it and is NOT
    //! part of CanonicalEncode() (that would be circular). Recovery records
    //! carry it; ValidateRecoveryProfile recomputes it.
    uint256 conditional_profile_hash;
    //! Content hashes (deployment.h), recomputed by ValidateRecoveryProfile
    //! from the base profile's proof systems and from native_registry below.
    uint256 automatic_factor_registry_hash;
    uint256 mandatory_factor_policy_hash;
    uint256 post_quantum_native_registry_hash;
    RecoveryScopeMode scope_mode{RecoveryScopeMode::UNIVERSAL_UNMIGRATED};

    //! 16-byte recovery-record carrier magic: leading 16 bytes of
    //! TaggedHash("QSAVE/recovery/magic/v1", network_id||activation_id||
    //! recovery_profile_id). Distinct from spend_magic by construction; the
    //! spend-carrier scanner and factor messages never change.
    std::vector<unsigned char> recovery_magic;

    //! Owner-path delay in blocks from the recovery output's creation height.
    //! The regtest profile pins 0 (BIP open question; zero-delay vectors are
    //! normative); the delay-3 unit-test variant changes only this field.
    uint32_t rapid_recovery_delay_blocks{0};

    int64_t maximum_recovery_absolute_fee{0}; //!< sats; conditional BIP recovery fee rule
    int64_t maximum_recovery_fee_rate{0};     //!< sats per kWU, ceil rounding

    int64_t entry_record_cost{0};             //!< Phase-A cost row of a redirection, per input
    int64_t release_proof_cost_per_item{0};   //!< Phase-B cost row per release item
    int64_t governance_release_cost{0};       //!< Phase-B cost row per governance release
    uint32_t max_release_items_per_tx{0};

    //! The control structure of the pool (pool.h): groups, thresholds,
    //! levels with their delays, veto holders and the switches, with every
    //! holder's classical key and Profile S key hash. All of it is data, and
    //! PoolControlHash(control) is part of CanonicalEncode(). No threshold and
    //! no count is in code. PROVISIONAL: every value in it.
    PoolControl control;
    //! Which verifier checks the Profile S signatures of a pool action
    //! (pool.h GetPoolAuthVerifier). An id that resolves to nothing refuses
    //! startup and makes every pool action invalid.
    uint256 pq_quorum_verifier_id;

    std::vector<QSAVERecoveryRouteConfig> routes; //!< ascending route_number
    std::vector<QSAVERecoveryPolicyRow> policy_table;

    //! The POST_QUANTUM_NATIVE registry. An input
    //! is native only when its EXECUTED path matches an entry's rule; every
    //! other spendable input is UNMIGRATED_TWO_FACTOR_REQUIRED. The registry
    //! may be EMPTY (P2MR is deferred), and is empty in every
    //! node-loadable profile of this tree. At most 64 entries.
    std::vector<QSAVENativePathEntry> native_registry;

    //! The exact byte recipe hashed into recovery_profile_hash; mirrors the
    //! `enc` construction in gen_profile_pins.py field for field. Any change
    //! is a new profile, never an in-place edit (reviewed manifest diff +
    //! conformance entry required).
    std::vector<unsigned char> CanonicalEncode(const uint256& network_id,
                                               const uint256& activation_id) const;
};

//! Pure REGTEST-only factory: builds the pinned regtest-recovery-v01 recovery
//! extension for the given finalized base profile (which supplies network_id/
//! activation_id). Deterministic, no process-wide state, callable directly by
//! unit tests (they never mutate node::QSAVEArgs). Returns an unset optional
//! only on internal derivation failure (fail closed).
std::optional<QSAVERecoveryProfile> BuildRegtestRecoveryProfile(const QSAVEProductionProfile& base);

//! Unit-test and regtest variant: the regtest profile with `control` in place
//! of its control structure, hashes recomputed. This is how a structure other
//! than the default is put under test; on a regtest node the same is done by
//! -qsavepoolcontrol. NOT a mainnet path.
std::optional<QSAVERecoveryProfile> BuildRegtestRecoveryProfileWithControl(const QSAVEProductionProfile& base,
                                                                           const PoolControl& control);

//! The default control structure of regtest-recovery-v01: the protective-
//! recovery draft's two groups of five with three from each, both required,
//! no delay and no veto holder. One level. With this structure the recovery
//! script is byte for byte the script of the fixed 3-of-5 template it replaces.
PoolControl RegtestDefaultPoolControl();

//! The delay-3 unit-test variant: identical to BuildRegtestRecoveryProfile
//! except rapid_recovery_delay_blocks = 3, with recovery_profile_hash
//! recomputed. NOT a node-selectable profile.
std::optional<QSAVERecoveryProfile> BuildRegtestRecoveryDelayVariantForTest(const QSAVEProductionProfile& base);

//! TaggedHash("QSAVE/recovery/profile-hash/v2", rec.CanonicalEncode(...)) —
//! the pinned profile-hash recomputation, exported so tests and later phases
//! can re-pin a deliberately mutated profile variant instead of relying on
//! process-global registry state.
uint256 ComputeRecoveryProfileHash(const QSAVERecoveryProfile& rec,
                                   const uint256& network_id,
                                   const uint256& activation_id);

//! Recompute and store every derived hash of `rec`, in dependency order: the
//! three content hashes, recovery_profile_hash, then conditional_profile_hash
//! (the deployment-profile hash). The builders call this; tests call it to
//! re-pin a deliberately mutated variant.
void FinalizeRecoveryProfileHashes(QSAVERecoveryProfile& rec, const QSAVEProductionProfile& base);

//! Structural fail-closed validation (the registry-independent half): recomputed content hashes
//! (factor registry, mandatory policy, native registry, recovery profile and
//! deployment profile), a native registry of 0..64 well-formed entries, exact
//! 5+5 fully-valid unique keys (within and across groups), distinct PQ
//! commitments, thresholds in range, positive fee/cost caps, ascending
//! complete route ordinals with distinct rule ids, policy rows with
//! bps <= 10000 and non-zero challenge periods, 16-byte magic distinct from
//! the parent's spend magic. Registry/verifier resolvability is checked
//! separately at startup once registration ran. Returns false and sets
//! `error` on the first failure.
bool ValidateRecoveryProfile(const QSAVERecoveryProfile& rec,
                             const QSAVEProductionProfile& base,
                             std::string& error);

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_PROFILE_H
