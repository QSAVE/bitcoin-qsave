// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: reject-reason string constants.
// These are the exact byte strings passed to TxValidationState::Invalid()/
// BlockValidationState as the reject reason. They are part of the externally
// observable RPC surface (testmempoolaccept GetRejectReason()) and MUST match
// The QSAVE protocol specification verbatim; do not edit a string without a spec change.

#ifndef BITCOIN_CONSENSUS_QSAVE_ERRORS_H
#define BITCOIN_CONSENSUS_QSAVE_ERRORS_H

namespace QSAVE {
namespace errors {

// --- the QSAVE protocol specification, "Mempool Rejection Reasons" (consensus + policy) ---

//! NOT EMITTED. The pre-universal rule rejected an in-scope spend that carried
//! no bundle with this reason (a freeze for any class with no factor). The
//! universal classifier replaced it: such a spend
//! must take the recovery path, and a transaction that does neither rejects
//! with qsave-recovery-record-missing. The constant is kept only so callers
//! that match on old reject strings still compile.
inline const char* const MISSING_QSAVE_BUNDLE = "missing-qsave-bundle";

//! The QSAVE spend carrier output(s) are structurally malformed (bad magic,
//! chunk framing, duplicate/missing chunk_index, oversize chunk).
inline const char* const MALFORMED_QSAVE_CARRIER = "malformed-qsave-carrier";

//! The reassembled bundle fails canonical decode or a recomputed binding/
//! transport/layout hash does not match its header field.
inline const char* const MALFORMED_QSAVE_BUNDLE = "malformed-qsave-bundle";

//! A bundle references a profile value (proof_system_id, verifier_id,
//! activation_id, aggregation_mode, ...) not present in the active profile.
inline const char* const QSAVE_UNKNOWN_PROFILE_VALUE = "qsave-unknown-profile-value";

//! A claim uses an auth_mode not permitted for its prevout_script_type
//! (the QSAVE protocol specification, "Script Type Authorization Table").
inline const char* const QSAVE_UNSUPPORTED_AUTH_MODE = "qsave-unsupported-auth-mode";

//! An in-scope input has no covering claim.
inline const char* const QSAVE_CLAIM_MISSING = "qsave-claim-missing";

//! Two claims cover the same input_index.
inline const char* const QSAVE_CLAIM_DUPLICATE = "qsave-claim-duplicate";

//! A claim covers an input that is not in scope (extra/unexpected claim).
inline const char* const QSAVE_CLAIM_EXTRA = "qsave-claim-extra";

//! Proof descriptors leave a gap in the claim range.
inline const char* const QSAVE_DESCRIPTOR_GAP = "qsave-descriptor-gap";

//! Proof descriptor claim ranges overlap.
inline const char* const QSAVE_DESCRIPTOR_OVERLAP = "qsave-descriptor-overlap";
//! A bundle that reads, in an encoding other than the one a bundle has: a
//! script_matching the rules do not read, or proof payloads out of the order
//! of their descriptors.
inline const char* const QSAVE_BUNDLE_NONCANONICAL = "qsave-bundle-noncanonical";
//! Phase B ended in an exception that says the input is bad (a length or a
//! range error, a failed read): the proof is refused.
inline const char* const QSAVE_PROOF_VERIFIER_EXCEPTION = "qsave-proof-verifier-exception";
//! Phase B could not complete for a reason that is not in the input (out of
//! memory, a system error): no verdict was reached. Never a reason a block is
//! marked invalid for.
inline const char* const QSAVE_PROOF_VERIFIER_RESOURCES = "qsave-proof-verifier-resources";

//! A descriptor covers claims with differing auth_group_key values.
inline const char* const QSAVE_DESCRIPTOR_AUTH_GROUP_MISMATCH = "qsave-descriptor-auth-group-mismatch";

//! A production (post-mandatory) bundle uses a non-aggregate proof mode.
inline const char* const QSAVE_NON_AGGREGATE_PRODUCTION_PROOF = "qsave-non-aggregate-production-proof";

//! Aggregate proof verification failed.
inline const char* const QSAVE_PROOF_INVALID = "qsave-proof-invalid";

//! A spend-carrier output carries a value other than zero.
//! With carriers at zero and every other output bound by the
//! transaction message, the fee is fixed by the message.
inline const char* const QSAVE_CARRIER_VALUE_NONZERO = "qsave-carrier-value-nonzero";

//! The spend carriers are not in the one canonical arrangement: final outputs,
//! contiguous, in chunk order, binding data before proof payload, every chunk
//! but the last of its region full.
inline const char* const QSAVE_CARRIER_LAYOUT_NONCANONICAL = "qsave-carrier-layout-noncanonical";

//! A claim names an outpoint that is not the outpoint of the input it claims
//!.
inline const char* const QSAVE_CLAIM_PREVOUT_MISMATCH = "qsave-claim-prevout-mismatch";

//! computed_cost exceeded a consensus per-transaction or per-block ceiling.
inline const char* const QSAVE_CONSENSUS_COST_EXCEEDED = "qsave-consensus-cost-exceeded";

//! computed_cost exceeded the policy per-transaction ceiling
//! (profile.policy_limits.max_verify_cost_per_tx). Emitted at mempool
//! admission, single transaction and package alike, by CheckQSAVEPolicyCost
//!; RevalidateMempoolForQSAVE applies the same
//! predicate and evicts.
inline const char* const QSAVE_POLICY_COST_EXCEEDED = "qsave-policy-cost-exceeded";

//! Carrier/bundle exceeded a policy size ceiling.
inline const char* const QSAVE_POLICY_SIZE_EXCEEDED = "qsave-policy-size-exceeded";

//! Script revealed by the live witness/scriptSig disagrees with the QSAVE
//! claim's asserted script (the QSAVE protocol specification, "Witness Cross-Check For Script-Path Claims").
inline const char* const QSAVE_SCRIPT_WITNESS_MISMATCH = "qsave-script-witness-mismatch";

//! (The reason qsave-commitment-not-bound, of the cross-check's
//! SCRIPT_POLICY_ROOT arm, is removed with that arm.)

// --- protective recovery ---

//! Mandatory window, in-scope inputs, no spend bundle AND no recovery record
//! (conditional-spending BIP "Protective-redirection rule": the redirect needs
//! a canonical recovery record; with neither artifact the tx is invalid).
inline const char* const QSAVE_RECOVERY_RECORD_MISSING = "qsave-recovery-record-missing";

//! Mandatory window under a profile that carries no recovery profile. A spend
//! without a factor would have no valid form (a freeze), so the configuration
//! itself is refused: at startup by StartupCheckQSAVEProfile, and here by
//! consensus as the fail-closed backstop.
inline const char* const QSAVE_RECOVERY_PROFILE_MISSING = "qsave-recovery-profile-missing";

//! Recovery record fails strict canonical decode (duplicate/unknown/reordered/
//! trailing/overlong/non-minimal encoding, bad kind, bad framing).
inline const char* const MALFORMED_QSAVE_RECOVERY_RECORD = "malformed-qsave-recovery-record";

//! A transaction carries both a spend bundle and a recovery entry record
//! A transaction is either a normal spend, with
//! spender-selected outputs and a factor for every unmigrated input, or a
//! protective redirection, with recovery outputs and no factor. It is never
//! both, so a factor can not be attached to a redirection and a redirection
//! can not be made out of a transaction that carries one.
inline const char* const QSAVE_RECOVERY_BUNDLE_INVALID = "qsave-recovery-bundle-invalid";

//! An entry output claimed as recovery fails the five-condition recognition
//! battery (recovery BIP "Recovery profile recognition").
inline const char* const QSAVE_RECOVERY_OUTPUT_UNRECOGNIZED = "qsave-recovery-output-unrecognized";

//! The recovery record does not bind every spent prevout and every recovery
//! output (index/value/script) of this transaction.
inline const char* const QSAVE_RECOVERY_RECORD_BINDING_MISMATCH = "qsave-recovery-record-binding-mismatch";

//! Recomputed recovery_id / source_set_hash / source_classification_hash does
//! not match the committed value (recovery BIP recovery-identifier rule).
inline const char* const QSAVE_RECOVERY_ID_MISMATCH = "qsave-recovery-id-mismatch";

//! Entry/release fee exceeds maximum_recovery_absolute_fee or the weight-based
//! cap (conditional-spending BIP "Recovery fee rule").
inline const char* const QSAVE_RECOVERY_FEE_EXCEEDED = "qsave-recovery-fee-exceeded";

//! A protective transaction carries an ordinary spendable output; only
//! recognized recovery outputs and profile-permitted data outputs may appear.
inline const char* const QSAVE_RECOVERY_FORBIDDEN_OUTPUT = "qsave-recovery-forbidden-output";

//! A protective redirection does not pay exactly one recovery output for each
//! of its inputs. A coin cut into
//! several recovery outputs, of any values, is refused; so are several coins
//! paid into one output.
inline const char* const QSAVE_RECOVERY_ENTRY_OUTPUT_COUNT = "qsave-recovery-entry-output-count";

//! Output i of a protective redirection is not the recovery output of input
//! i: the recovery outputs are not in the order of the inputs, or one input's
//! output appears twice and another's not at all.
inline const char* const QSAVE_RECOVERY_ENTRY_OUTPUT_ORDER = "qsave-recovery-entry-output-order";

//! A recovery output of a protective redirection holds more than the input
//! it is the output of: value was moved from another input (no
//! merging).
inline const char* const QSAVE_RECOVERY_ENTRY_VALUE_MOVED = "qsave-recovery-entry-value-moved";
//! A transfer to recovery whose factorless inputs spend different scripts.
inline const char* const QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS = "qsave-recovery-entry-mixed-scripts";
//! A transfer to recovery in which the first satoshi of a factorless input
//! would not land in that input's own recovery output.
inline const char* const QSAVE_RECOVERY_ENTRY_FIRST_SATOSHI = "qsave-recovery-entry-first-satoshi";
//! A transfer to recovery spends a pay-to-anchor output.
inline const char* const QSAVE_RECOVERY_ENTRY_ANCHOR_INPUT = "qsave-recovery-entry-anchor-input";

//! One input of a protective redirection pays more than an equal share of the
//! largest fee the whole transaction may pay (each output is worth its
//! input less that input's share of the fee).
inline const char* const QSAVE_RECOVERY_ENTRY_FEE_SHARE_EXCEEDED = "qsave-recovery-entry-fee-share-exceeded";

//! A transaction that spends a recovery output also carries an ENTRY record.
//! The owner branch is exit-only and re-wrapping is a governance action
//! (recovery BIP "Re-redirection and re-wrapping"); an entry record can never
//! authorize spending a recovery output.
inline const char* const QSAVE_RECOVERY_REWRAP_FORBIDDEN = "qsave-recovery-rewrap-forbidden";

//! A recovery-output spend carries no canonical release/certificate record.
inline const char* const QSAVE_RELEASE_RECORD_MISSING = "qsave-release-record-missing";

//! Release witness grammar violation (non-canonical branch selector, stack
//! extras, or a revealed script that fails byte-exact template reconstruction).
inline const char* const MALFORMED_QSAVE_RELEASE_WITNESS = "malformed-qsave-release-witness";

//! Owner release before creation height + rapid_recovery_delay_blocks, or a
//! governance/reserve release before its committed earliest height.
inline const char* const QSAVE_RELEASE_TIMELOCK = "qsave-release-timelock";

//! Rapid release whose factors do not cover every source committed by the
//! recovery identifier (partial proof fails the whole owner path).
inline const char* const QSAVE_RELEASE_SOURCE_UNCOVERED = "qsave-release-source-uncovered";

//! Release names an establishment route not enabled/resolvable in the active
//! recovery profile's route registry (fail closed).
inline const char* const QSAVE_RELEASE_ROUTE_UNKNOWN = "qsave-release-route-unknown";

//! An establishment-route proof failed verification.
inline const char* const QSAVE_RELEASE_PROOF_INVALID = "qsave-release-proof-invalid";

//! A release destination fails the destination-shape rule,
//! on either branch: provably unspendable; a recovery template; a
//! P2WSH whose script is not disclosed or does not hash to its program; or a
//! script class that is neither post-quantum native nor one for which a
//! factor path exists.
inline const char* const QSAVE_RELEASE_DESTINATION_INVALID = "qsave-release-destination-invalid";

//! Governance release whose claim certificate is missing, malformed, or does
//! not bind this release (release_template_hash / policy / heights / amounts).
inline const char* const QSAVE_CLAIM_CERTIFICATE_INVALID = "qsave-claim-certificate-invalid";

//! A certificate declares the retired public-good disposition (value 5).
//! Recovered coins are held and are not disposed of.
inline const char* const QSAVE_DISPOSITION_NOT_PERMITTED = "qsave-disposition-not-permitted";

//! Governance release lacking a valid post-quantum quorum from each group
//! (>= 3 unique members per group; shared secrets / cross-group reuse reject).
inline const char* const QSAVE_CLAIM_PQ_QUORUM_MISSING = "qsave-claim-pq-quorum-missing";

// --- The recovery pool's control structure (recovery/pool.h). Thresholds,
// delays, veto holders and switches are profile values.

//! A certificate names a level the control structure does not have.
inline const char* const QSAVE_POOL_LEVEL_UNKNOWN = "qsave-pool-level-unknown";

//! The Profile S signatures of a pool action are missing: the transaction has
//! the classical signatures and no authorization record. This is the
//! cracked-key case. The coin stays where it is.
inline const char* const QSAVE_POOL_AUTH_MISSING = "qsave-pool-auth-missing";

//! A release that must pay a pending output (its level has a delay) does not,
//! a completing transaction does not pay exactly the committed destination
//! and amount, or a reserve output is not the reserve template.
inline const char* const QSAVE_PENDING_OUTPUT_INVALID = "qsave-pending-output-invalid";

//! A veto or a confirmation with a malformed record or witness.
inline const char* const QSAVE_VETO_RECORD_INVALID = "qsave-veto-record-invalid";

//! A veto whose outputs are anything but the outputs the coins came from, one
//! for one. A veto can only send coins back.
inline const char* const QSAVE_VETO_OUTPUT_NOT_RECOVERY = "qsave-veto-output-not-recovery";

//! A veto at or after the height at which the release became final.
inline const char* const QSAVE_VETO_TOO_LATE = "qsave-veto-too-late";

//! A veto whose Profile S signature is absent from, or not valid for, the
//! holder whose classical signature is in the witness.
inline const char* const QSAVE_VETO_AUTH_INVALID = "qsave-veto-auth-invalid";

//! A veto by a holder who may not veto here: an unknown or removed holder, a
//! confirmation by the holder who vetoed, or an action the profile's
//! captured-veto fix does not allow on this output.
inline const char* const QSAVE_VETO_HOLDER_INVALID = "qsave-veto-holder-invalid";

//! A release that leaves a veto holder out of its pending output without a
//! valid removal certificate for exactly the holders left out (captured-veto
//! fix A), or with a certificate where none is allowed.
inline const char* const QSAVE_VETO_REMOVAL_INVALID = "qsave-veto-removal-invalid";

//! A pool rule that reads the node's pool state (a recorded removal, the rate
//! limit) was reached by a caller that has no pool state to give. Fail closed.
inline const char* const QSAVE_POOL_STATE_MISSING = "qsave-pool-state-missing";

//! The value leaving the pool in the profile's window would exceed the
//! profile's rate limit (off by default).
inline const char* const QSAVE_POOL_RATE_LIMIT = "qsave-pool-rate-limit";

//! The owner's release of a pending output while the profile switch
//! owner_beats_pending is off.
inline const char* const QSAVE_PENDING_OWNER_PATH_DISABLED = "qsave-pending-owner-path-disabled";

// --- Paired proof transaction (witness-carrier design 2). PROVISIONAL: the
// carrier may change. These reasons exist only under a profile whose
// carrier_kind is PAIRED_PROOF_TX (pair.h). ---

//! An output paying the reserved carrier program has a value other than zero.
inline const char* const QSAVE_PAIR_CARRIER_VALUE_NONZERO = "qsave-pair-carrier-value-nonzero";

//! An output paying the reserved carrier program is not the transaction's
//! last output (so a second carrier output is refused by this too).
inline const char* const QSAVE_PAIR_CARRIER_NOT_LAST = "qsave-pair-carrier-not-last";

//! A coinbase transaction has a carrier output.
inline const char* const QSAVE_PAIR_CARRIER_IN_COINBASE = "qsave-pair-carrier-in-coinbase";

//! An output in the OP_RETURN spend-carrier namespace under a profile whose
//! bundle travels in a paired proof transaction.
inline const char* const QSAVE_PAIR_OPRETURN_CARRIER = "qsave-pair-opreturn-carrier";

//! A carrier output is not spent by a proof transaction in the same block
//! (in the mempool: the spend was offered without its proof transaction).
inline const char* const QSAVE_PAIR_PROOF_TX_MISSING = "qsave-pair-proof-tx-missing";

//! The transaction that spends a carrier output does not have the fixed
//! proof-transaction shape.
inline const char* const QSAVE_PAIR_PROOF_TX_SHAPE = "qsave-pair-proof-tx-shape";

//! The proof transaction is not where the placement rule puts it.
inline const char* const QSAVE_PAIR_PROOF_TX_ORDER = "qsave-pair-proof-tx-order";

//! The proof transaction's witness is not the one canonical encoding of a
//! bundle.
inline const char* const QSAVE_PAIR_WITNESS_NONCANONICAL = "qsave-pair-witness-noncanonical";

//! A proof transaction offered to the mempool without its spend.
inline const char* const QSAVE_PAIR_SPEND_MISSING = "qsave-pair-spend-missing";

// --- Integration: the registered route as a lane of the spend rule
// (consensus/qsave/registered/lane.h) ---

//! A registered-route factor was carried and is not PRESENT: one of the six
//! steps of QD5 section 5.5 failed, the bundle is not one factor per input, or
//! the node has no registry or anchor index to check it against. The debug
//! message names the step and the reason.
inline const char* const QSAVE_REGISTERED_FACTOR_INVALID = "qsave-registered-factor-invalid";

// --- package-only policy reason (not in the bare QSAVE protocol specification list) ---

//! Summed computed_cost over a relay package exceeded the per-package ceiling.
inline const char* const PACKAGE_QSAVE_COST_EXCEEDED = "package-qsave-cost-exceeded";

} // namespace errors
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_ERRORS_H
