// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: two-phase consensus validation pipeline.
//   Phase A (CheckQSAVEStructureAndCost): cheap, deterministic, no verifier.
//     Parses the carrier, validates layout / claim coverage / descriptor rules,
//     classifies prevout types via the live UTXO view, computes computed_cost,
//     and SNAPSHOTS each in-scope input's spent CTxOut. MUST run before
//     UpdateCoins (while the view still holds the coins; a timing
//     constraint). Never invokes IQSAVEVerifier.
//   Phase B (VerifyQSAVEProofs): expensive. Computes qsave_messages from the
//     Phase-A snapshot (NOT the live view), runs the script-witness cross-check,
//     and verifies aggregate proofs via the registry. Runs only after Phase A
//     passed and after first-factor script checks complete.

#ifndef BITCOIN_CONSENSUS_QSAVE_VERIFY_H
#define BITCOIN_CONSENSUS_QSAVE_VERIFY_H

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/recovery/release.h> // QSAVE protective recovery: PendingRecovery
#include <consensus/qsave/registered/lane.h> // QSAVE integration: LaneContext, LaneSnapshot
#include <primitives/transaction.h> // CTxOut

#include <cstdint>
#include <optional>
#include <vector>

class CCoinsViewCache;
class CTransaction;
class BlockValidationState;
class TxValidationState;

namespace QSAVE {

struct QSAVEProductionProfile; // profile.h
class IQSAVEVerifierRegistry;  // verifier_iface.h

//! Resolved QSAVE deployment state for the block/target height under evaluation
//! Always derived from the height being (re)validated, never the
//! chain tip.
struct DeploymentState {
    bool optional_active{false};
    bool mandatory_active{false};
};

//! Everything Phase B needs WITHOUT re-reading the live view:
//! the parsed bundle, the in-scope claim set, and a snapshot of each in-scope
//! input's spent CTxOut (one per in-scope input, in claim order). spent_outputs
//! is captured in Phase A while the coins are still unspent in the view.
struct PendingVerify {
    QSAVEBundle bundle;
    std::vector<QSAVEClaim> claims;     //!< in-scope claims (sorted by input_index)
    std::vector<CTxOut> spent_outputs;  //!< one per in-scope input, snapshotted in Phase A
    // QSAVE: one spent CTxOut per tx.vin, in vin order, snapshotted in Phase A for
    // ALL inputs (in-scope AND non-in-scope). The QSAVE protocol specification, "Shared Transaction Hashes"
    // (hash_amounts / hash_scriptpubkeys / hash_prevouts / hash_sequences) cover
    // EVERY spent output, not only the in-scope ones, so Phase B must hash this
    // full vin-ordered vector. Captured while the coins are still unspent.
    std::vector<CTxOut> spent_by_input; // QSAVE
    // QSAVE protective recovery: per-vin creation heights (MEMPOOL_HEIGHT already normalized to the
    // candidate height before the job is published) and coinbase flags, aligned
    // with spent_by_input; the recovery Phase-B job; and the normal-job
    // discriminator — a default-constructed QSAVEBundle must never be mistaken
    // for a real spend job by VerifyQSAVEProofs. Every existing
    // spend-bundle job construction sets has_normal_qsave_job = true;
    // entry-only / recovery-only jobs leave it false.
    std::vector<uint32_t> spent_heights;                       // QSAVE recovery
    std::vector<bool> spent_coinbase;                          // QSAVE recovery
    std::optional<recovery::PendingRecovery> recovery_items;   // QSAVE recovery
    bool has_normal_qsave_job{false};                          // QSAVE recovery
    //! QSAVE integration (registered route): set exactly when the bundle's
    //! proof system is the registered lane. Holds the registry and, per claim,
    //! the anchor Phase A read from the index while it held the chain state;
    //! Phase B verifies against this and never reads the index.
    std::optional<registered::LaneSnapshot> registered_lane;
};

//! Chain state beyond the coins that Phase A may read (see
//! CheckQSAVEStructureAndCost). Every pointer may be null.
struct ChainContext {
    //! The recovery pool state (recovery/pool_state.h).
    const recovery::PoolState* pool_state{nullptr};
    //! The registered route: the registry in force and
    //! the anchor index. Empty when no registry is in force.
    registered::LaneContext lane;
};

//! Script Type Authorization Table (body moved byte-identical out of the anon
//! namespace at verify.cpp:170-197; ZERO behavior change).
bool ValidateAuthModeForScriptType(PrevoutScriptType type, AuthMode mode);

//! The universal scope: every script class except PROVABLY_UNSPENDABLE,
//! enum-ascending (12 classes). No class is skipped; a class with no factor
//! takes the recovery path.
const std::vector<PrevoutScriptType>& UniversalScopeScriptTypes();

//! PHASE A — structural + cost. Cheap, deterministic, never
//! invokes IQSAVEVerifier. MUST run after CheckTxInputs and BEFORE UpdateCoins
//! so it can snapshot spent outputs from the still-unspent `view`.
//!
//! Behaviour:
//!  - !dep.optional_active: cost_out = 0, job_out = nullopt, return true.
//!  - carrier present: EnforceSingleLogicalBundle / ParseMinimalBundleHeader /
//!    reject unknown profile values / ParseCanonicalQSAVEBundle /
//!    ValidateCarrierLayout.
//!  - !dep.mandatory_active: optional structural rehearsal; emit cost_out + job.
//!  - mandatory: claim coverage, descriptor coverage, payload bijection,
//!    aggregation rules, auth-mode/script-type checks, per-tx cost ceiling
//!    (before any verify), then snapshot spent outputs and emit PendingVerify.
//! PROVISIONAL (the carrier may change): `proof_tx` is used only under a profile
//! whose carrier_kind is PAIRED_PROOF_TX (pair.h). It is the paired proof
//! transaction of `tx`, found by the caller; the bundle is read from its
//! witness. With no proof transaction, a `tx` that has a carrier output fails
//! with qsave-pair-proof-tx-missing. A proof transaction itself is never
//! passed as `tx`: it carries no value and is checked by the pairing rules.
//!
//! `chain` is what a caller that holds the chain state (block connection,
//! mempool acceptance) can give beyond the coins: the recovery pool state of
//! the chainstate `view` belongs to, and the registered route's registry and
//! anchor index (`lane`: read for a bundle of the registered lane and for a
//! release whose route is the registered one). Each is read only by a rule that is behind a switch; a rule
//! that needs one and finds none refuses the transaction (fail closed), so a
//! caller with no chain state (the wallet's local check, most unit tests)
//! passes nothing and loses nothing unless such a switch is on.
//!
//! On structural failure fills `state` with a QSAVE protocol specification reject reason and returns
//! false. On success cost_out holds computed_cost and job_out the Phase-B job
//! (nullopt when no proof verification is required).
bool CheckQSAVEStructureAndCost(const CTransaction& tx,
                               const CCoinsViewCache& view,
                               int height,
                               const DeploymentState& dep,
                               const QSAVEProductionProfile& profile,
                               TxValidationState& state,
                               std::optional<PendingVerify>& job_out,
                               int64_t& cost_out,
                               const CTransaction* proof_tx = nullptr,
                               const ChainContext* chain = nullptr);

//! Consensus: the per-block verify-cost ceiling
//! (profile.consensus_limits.max_verify_cost_per_block), applied by
//! ConnectBlock to the running sum of the Phase-A costs of the block's
//! transactions. On failure sets BLOCK_CONSENSUS / qsave-consensus-cost-exceeded.
bool CheckQSAVEBlockCost(int64_t block_cost,
                         const QSAVEProductionProfile& profile,
                         BlockValidationState& state);

//! Relay policy: the per-transaction verify-cost ceiling
//! (profile.policy_limits.max_verify_cost_per_tx), applied to the cost Phase A
//! computed. Mempool admission (single transaction and package) and the
//! boundary revalidation all use this one predicate.
//! On failure sets TX_MEMPOOL_POLICY / qsave-policy-cost-exceeded.
bool CheckQSAVEPolicyCost(int64_t cost,
                          const QSAVEProductionProfile& profile,
                          TxValidationState& state);

//! PHASE B — proof verification. Builds the normalized tx view
//! and per-input qsave_messages from job.spent_outputs (the snapshot, NOT the
//! live view), runs ValidateScriptWitnessCrossCheck against the live
//! witness in `tx`, and verifies aggregate proofs via `verifiers`. Runs only
//! after Phase A passed AND first-factor script checks are complete. On failure
//! fills `state` (e.g. qsave-proof-invalid / qsave-script-witness-mismatch) and
//! returns false.
//!
//! Nothing is thrown past this function. It is called on the block verifier threads,
//! where an exception that escapes ends the process, and on the threads that
//! admit transactions. An exception is turned into a refusal, of one of two
//! kinds:
//!  - an exception that says the input is bad (std::logic_error and what
//!    derives from it: length, range, argument; std::ios_base::failure): the
//!    proof is invalid, TX_CONSENSUS / qsave-proof-verifier-exception;
//!  - anything else (std::bad_alloc, std::system_error, an unknown
//!    exception): no verdict was reached. Returns false with
//!    TX_MEMPOOL_POLICY / qsave-proof-verifier-resources and, if
//!    `resource_failure` is given, sets it. A caller that validates a block
//!    must not mark the block invalid for this (see VerifyQsaveBlockJobs in
//!    validation.cpp); a caller that admits a transaction refuses it.
bool VerifyQSAVEProofs(const PendingVerify& job,
                      const CTransaction& tx,
                      const QSAVEProductionProfile& profile,
                      const IQSAVEVerifierRegistry& verifiers,
                      TxValidationState& state,
                      bool* resource_failure = nullptr) noexcept;

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_VERIFY_H
