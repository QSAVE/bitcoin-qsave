// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: recovery-output release validation.
//
// Owner path: atomic and threshold-free.
// Witness grammar pinned by template.h — owner selector is the single byte
// 0x01; a governance (empty) selector on the owner path is a STRUCTURED
// rejection (never a fall-through, never silent). A failed owner
// attempt invalidates only the attempting transaction; the output stays
// spendable forever (the branch does not expire).

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_RELEASE_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_RELEASE_H

#include <consensus/qsave/registered/lane.h> // QSAVE integration: LaneContext
#include <consensus/qsave/recovery/pool_state.h>
#include <consensus/qsave/recovery/pool.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/recovery/template.h>
#include <primitives/transaction.h>

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

class CCoinsViewCache;
class TxValidationState;

namespace QSAVE {

struct QSAVEProductionProfile;

namespace recovery {

//! One validated release item (aligned 1:1 with a recovery input and its
//! verified change output).
struct RecoveryReleaseItem {
    uint32_t release_input{0};
    COutPoint spent_outpoint;             //!< the recovery output released
    int64_t spent_amount{0};
    RecoveryScriptMetadata metadata;      //!< parsed from the SPENT script
    std::vector<SourceDescriptor> sources;//!< checked against the spent script
    uint256 expected_commitment;          //!< NULL: the node holds none (route_iface.h)
    std::vector<unsigned char> destination_spk;
    int64_t destination_amount{0};
    uint256 item_message;                 //!< per-item release binding
};

//! Per-transaction recovery Phase-B job payload. Filled by
//! CheckRecoveryReleaseStructure; consumed by VerifyQSAVEProofs' recovery
//! dispatch, which never reads the live view. A PendingVerify whose
//! recovery_items is set and whose has_normal_qsave_job is false must never
//! enter the normal Phase-B pipeline. `aggregate` (items.size() > 1) is
//! route-3-only; `verify_message` is the per-item message when single and the
//! ordered-item-list aggregate when aggregated, so item substitution,
//! omission, or reordering all change it and the single proof fails.
struct PendingRecovery {
    // Owner path (route-verified).
    std::vector<RecoveryReleaseItem> items;
    uint8_t route_number{0};
    uint256 route_rule_id;
    uint256 verifier_id;                  //!< the profile's verifier id for the route
    std::vector<unsigned char> route_artifact;
    bool aggregate{false};
    uint256 verify_message;
    //! The exact-transaction digest (both paths).
    uint256 tx_digest;

    // Pool actions: a release on evidence, a veto (or its confirmation), and
    // the completion of a pending release. `governance` is set for all three.
    bool governance{false};
    enum class PoolAction : uint8_t {
        NONE = 0,
        RELEASE = 1,  //!< keyholders of one level, under a certificate
        VETO = 2,     //!< one veto holder returns pending outputs
        COMPLETE = 3, //!< a pending release is completed after its delay; no signature
    };
    PoolAction pool_action{PoolAction::NONE};
    uint256 cert_hash;      //!< RELEASE: the certificate hash
    uint8_t pool_level{0};  //!< RELEASE: the level of the control structure
    uint8_t veto_holder{0}; //!< VETO: the holder named by the record
    //! VETO under the two-holder rule (option B): the second holder, above
    //! the first. 0xff when the veto has one holder.
    uint8_t veto_holder2{0xff};
    //! What the Profile S signatures sign: the certificate hash (RELEASE) or
    //! the veto message (VETO).
    uint256 pool_message;
    PoolAuth pool_auth;
    //! The classical signatures Phase B attributes to keys, per input:
    //! RELEASE has one entry with one signature list per group of the level;
    //! VETO has one entry per input with one list holding the one signature.
    struct ClassicalWitness {
        uint32_t input{0};
        std::vector<unsigned char> witness_script;
        std::vector<std::vector<std::vector<unsigned char>>> signatures;
    };
    std::vector<ClassicalWitness> classical;
    //! RELEASE under captured-veto fix A: the removal certificates presented,
    //! and the identity their messages are computed under.
    std::vector<RemovalCertificate> removals;
    uint256 network_id;
    uint256 activation_id;
    uint256 recovery_profile_hash;
    //! VETO: the veto holders the pending outputs exclude (one value for the
    //! whole transaction).
    uint16_t excluded_veto{0};
    //! What this transaction does to the node's pool state once its block has
    //! connected (pool_state.h): removals to record, value leaving the pool.
    PoolBlockEffects effects;
};

//! The rate limit over a whole block (PROVISIONAL; off by default): the value
//! that left the pool in the window before `height`, plus what the block's
//! transactions so far release, is within the profile's limit. True when the
//! profile has no limit. `block_effects` holds the block's transactions up to
//! and including the one just checked.
bool CheckPoolBlockRate(const QSAVERecoveryProfile& rec, const PoolState* pool_state, int height,
                        const PoolBlockEffects& block_effects);

//! Outcome of the destination-shape rule. Every
//! value other than OK rejects with qsave-release-destination-invalid; the
//! enumerator names which limb failed (carried in the debug message).
enum class DestinationShape : uint8_t {
    OK = 0,
    UNSPENDABLE,            //!< OP_RETURN-led, oversize, or empty script
    RECOVERY_TEMPLATE,      //!< a P2WSH whose disclosed script is a recovery template
    P2WSH_UNDISCLOSED,      //!< a P2WSH with no disclosed witness script
    DISCLOSURE_MISMATCH,    //!< disclosed script does not hash to the program
    DISCLOSURE_UNEXPECTED,  //!< a disclosure on a destination that is not P2WSH
    UNSUPPORTED_CLASS,      //!< neither post-quantum native nor a class with a factor path
};

//! The destination-shape rule, applied to the destination of every release
//! item on the owner branch and to the claimant output on the governance
//! branch. A destination is acceptable only if it is
//!   (a) byte-exactly a registered post-quantum native script, or
//!   (b) one of the script classes for which an activated factor path exists
//!       for its later spend: P2PKH, P2SH, P2WPKH, P2TR, or P2WSH;
//! and it is never provably unspendable and never a recovery template. A
//! P2WSH must come with its witness script (`disclosed_witness_script`),
//! which must hash to the program and must not parse as a recovery template
//! of this profile; that is the only way a node can tell a recovery template
//! from another P2WSH. This rule is about SHAPE only. It makes no claim about
//! who controls the destination: the owner's factor over the exact
//! transaction is the whole authorization.
DestinationShape CheckReleaseDestinationShape(const QSAVERecoveryProfile& rec,
                                              const CScript& destination_spk,
                                              const std::vector<unsigned char>& disclosed_witness_script);

//! Human-readable limb name for a DestinationShape (debug message).
const char* DestinationShapeName(DestinationShape shape);

//! The exact-transaction digest. The owner proof,
//! the claim certificate and the quorum all sign a message that commits to
//! it, so each of them authorizes one transaction and no other. It is the
//! tagged hash "PQRECOVERY/release-tx-digest/v1" of
//!   u32le version || u32le locktime ||
//!   u32le n_inputs ||
//!     n_inputs * ( txid(32) || u32le vout || u32le sequence ||
//!                  s64le spent_amount || SHA256(spent scriptPubKey) ) ||
//!   u32le n_plain_outputs ||
//!     n_plain_outputs * ( s64le amount || u32le script_len || script ) ||
//!   record_binding(32)
//! where the plain outputs are vout[0 .. n_plain_outputs-1] (the destinations
//! on the owner path; the claimant and reserve outputs on the governance
//! path) and record_binding is ReleaseRecordBinding or
//! ClaimCertificateBinding (record.h).
//!
//! The carrier outputs are not hashed directly, because they hold the proof
//! that signs this digest. They are fixed all the same: the canonical-carrier
//! rule (record.h CheckCanonicalRecordCarriers) leaves one valid arrangement
//! of carrier outputs for a given record, and record_binding fixes every byte
//! of the record except the proof. `spent_outputs` is aligned with tx.vin.
uint256 ComputeReleaseTxDigest(const CTransaction& tx,
                               const std::vector<CTxOut>& spent_outputs,
                               uint32_t n_plain_outputs,
                               const uint256& record_binding);

//! The frozen proof-interface view of an owner release job, built from the
//! Phase-A snapshot alone. `proof` refers into `pending.route_artifact`, so
//! `pending` must outlive the result.
RecoveryProofInputs BuildRecoveryProofInputs(const PendingRecovery& pending);

//! The ordered-item-list aggregate binding: TH over each item's per-item
//! message, in transaction input order.
uint256 ComputeAggregateReleaseMessage(const std::vector<RecoveryReleaseItem>& items);

//! The destination-list hash a PENDING or VETOED output commits when its
//! release divides the output between two or more destinations (a version 4
//! claim certificate): TaggedHash("PQRECOVERY/destination-list/v1",
//! u8 k || for each of the first k-1 outputs: s64le amount || u32le
//! script_len || script; for the last: u32le script_len || script). The LAST
//! destination's amount is not hashed: it is what is left of the state's
//! destination_amount (the sum) after the others, so that the fee of a veto
//! that lapses, which the vetoed state takes off that sum, falls on the last
//! destination and the same hash still opens. `outputs` are the k destination
//! outputs in order; the value of the last is ignored.
uint256 ComputeDestinationListHash(std::span<const CTxOut> outputs);

//! The transaction-binding hash a claim certificate commits (recovery BIP
//! "claim certificate is canonical and transaction-bound"), tag
//! "PQRECOVERY/claim-certificate/v3": the profile identity and HASH, the spent
//! output's recovery id, source set and kind, the spent outpoint, every field
//! of the certificate through its binding, the script and amount of vout[0]
//! and of the reserve output, and the exact-transaction digest. The keyholders'
//! Profile S signatures sign this hash.
uint256 ComputeCertificateHash(const uint256& network_id,
                               const uint256& activation_id,
                               const uint256& recovery_profile_hash,
                               const RecoveryScriptMetadata& meta,
                               const uint256& spent_txid_wire,
                               uint32_t spent_vout,
                               const uint256& certificate_binding,
                               const std::vector<unsigned char>& first_output_spk,
                               int64_t first_output_amount,
                               const std::vector<unsigned char>& reserve_spk,
                               int64_t reserve_amount,
                               const uint256& tx_digest);

//! Phase-A validation of a release on evidence: one RECOVERY input under a
//! CLAIM certificate, or one RESERVE input under a FINALITY certificate.
//!   witness      <the level's classical signatures and selectors> <empty> <script>
//!   records      CLAIM_CERT, then POOL_AUTH (purpose RELEASE)
//!   no delay     vout[0] the destination; vout[1] the RESERVE output of this
//!                instance (a claim, and a continued-reserve disposition;
//!                absent for every other disposition)
//!   a delay      vout[0] alone: the PENDING output of this instance, holding
//!                the claimant's part AND the reserve, and committing the
//!                destination, the amount it will receive, the reserve
//!                amount and class, the level and the claim hash. The
//!                completing transaction makes the reserve output; a veto
//!                returns the whole amount to the output it came from
//!   then         the canonical carriers of the two records, in that order
//! Checked here: the level exists; the witness has exactly the level's shape;
//! the authorization holds exactly as many Profile S signatures as the level
//! has classical ones; the recovery id; the evidence-class policy amounts (a
//! claim) and the fee cap; the challenge period (a claim) or the reserve
//! period (a finality certificate) from the spent output's creation height;
//! the destination shape. Phase B attributes the classical signatures to
//! keys and verifies the Profile S signatures of exactly those holders.
bool CheckRecoveryGovernanceRelease(const CTransaction& tx,
                                    const CCoinsViewCache& view,
                                    int height,
                                    const QSAVEProductionProfile& profile,
                                    const std::vector<uint32_t>& release_inputs,
                                    const std::vector<RecoveryCarrierPayload>& records,
                                    const std::vector<uint32_t>& record_vouts,
                                    TxValidationState& state,
                                    std::optional<PendingRecovery>& recovery_out,
                                    int64_t& cost_out,
                                    const CTransaction* proof_tx = nullptr,
                                    const PoolState* pool_state = nullptr,
                                    size_t n_fee_only = 0);

//! Phase-A validation of the completion of pending releases. Every input is a
//! PENDING output (or, under captured-veto fix C, a VETOED output whose veto
//! lapsed) spent by the owner limb [0x01, script]. There is no record and no
//! signature: anyone may complete, and the transaction can do one thing.
//!   outputs   for each input in order: a script with SHA256 = that input's
//!             destination_hash and value = its destination_amount; then, if
//!             its reserve_amount is not zero, the RESERVE output of its
//!             instance with exactly that value. Nothing else
//!   height    PENDING: at least creation height + the level's delay
//!             VETOED:  at least max(pending_height + the level's delay,
//!                      creation height + veto_confirm_blocks)
bool CheckPoolCompletion(const CTransaction& tx,
                         const CCoinsViewCache& view,
                         int height,
                         const QSAVEProductionProfile& profile,
                         const std::vector<uint32_t>& release_inputs,
                         TxValidationState& state,
                         std::optional<PendingRecovery>& recovery_out,
                         int64_t& cost_out,
                         const PoolState* pool_state = nullptr);

//! Phase-A validation of a veto. Every input is a PENDING output spent by the
//! veto limb with ONE classical signature; the records are VETO and POOL_AUTH
//! (one Profile S signature, by the holder the record names, for the whole
//! transaction). A veto can only send coins back:
//!   vout[i]   exactly the held output input i came from (OriginMetadata),
//!             value at most input i's; the fee is within both recovery caps
//!   height    below creation height + the level's delay
//! Under captured-veto fix C a veto pays a VETOED output instead, and a
//! second transaction of the same form by a DIFFERENT holder (action 2,
//! before the veto lapses) pays the held output. The VETOED output commits
//! the pending output's fields with destination_amount reduced by the fee the
//! veto took, so that it can still be completed if the veto lapses.
bool CheckPoolVeto(const CTransaction& tx,
                   const CCoinsViewCache& view,
                   int height,
                   const QSAVEProductionProfile& profile,
                   const std::vector<uint32_t>& release_inputs,
                   const std::vector<RecoveryCarrierPayload>& records,
                   const std::vector<uint32_t>& record_vouts,
                   TxValidationState& state,
                   std::optional<PendingRecovery>& recovery_out,
                   int64_t& cost_out,
                   const CTransaction* proof_tx = nullptr);

//! Phase B of a pool action, from the Phase-A snapshot: the classical signers
//! are worked out from the signatures in the witness, and the Profile S
//! signatures must come from exactly those holders, with keys the profile
//! names, over pending.pool_message. `spent_outputs` is aligned with tx.vin.
bool VerifyPoolAction(const PendingRecovery& pending,
                      const CTransaction& tx,
                      const std::vector<CTxOut>& spent_outputs,
                      const QSAVERecoveryProfile& rec,
                      TxValidationState& state);

//! The Phase-B binding for one release item: domain-separated over the
//! profile identity, the recovery identifier and source commitment from the
//! spent script, the SPENT RECOVERY OUTPOINT, the exact destination, and the
//! exact-transaction digest. The transaction id cannot be used in its place:
//! it would cover the record carrier that holds the artifact, which would
//! make construction circular. The digest covers everything else.
uint256 ComputeReleaseMessage(const uint256& network_id,
                              const uint256& activation_id,
                              const RecoveryScriptMetadata& meta,
                              const uint256& spent_txid_wire,
                              uint32_t spent_vout,
                              const std::vector<unsigned char>& destination_spk,
                              int64_t destination_amount,
                              const uint256& tx_digest);

//! QSAVE integration (registered route): when the route named by the
//! release is the registered route's (the profile pins
//! registered::LaneReleaseVerifierId for it) and `registered` gives the
//! registry and the anchor index, every item's expected_commitment is filled
//! from the index (registered/lane.h ExpectedCommitmentForRelease). In every
//! other case it stays NULL, as before.
//!
//! Phase-A validation of a transaction spending recognized recovery
//! output(s): witness grammar, RELEASE record decode, source-commitment and
//! recovery-id recomputation from carried descriptors, owner timelock from
//! the snapshotted creation height, one-verified-change-output rule, value
//! conservation and both fee caps, route resolution and artifact shape.
//! On success fills `recovery_out` and accumulates the release cost row.
bool CheckRecoveryReleaseStructure(const CTransaction& tx,
                                   const CCoinsViewCache& view,
                                   int height,
                                   const QSAVEProductionProfile& profile,
                                   const std::vector<uint32_t>& release_inputs,
                                   const std::vector<RecoveryCarrierPayload>& records,
                                   const std::vector<uint32_t>& record_vouts,
                                   TxValidationState& state,
                                   std::optional<PendingRecovery>& recovery_out,
                                   int64_t& cost_out,
                                   const CTransaction* proof_tx = nullptr,
                                   const registered::LaneContext* registered = nullptr,
                                   size_t n_fee_only = 0);

//! Fee-only inputs in a release. A
//! release by the owner (either route) or by the pool may hold, AFTER its
//! recovery inputs, inputs that each carry a valid second factor of their own
//! and have no output: all of their value is fee. The caller (verify.cpp)
//! names how many there are, having held each to every rule of an ordinary
//! spend; they are the last `n_fee_only` inputs. For the release itself
//! nothing changes: every destination is paid from its own recovery input
//! and no more, and what the recovery inputs pay as fee is inside both
//! recovery fee caps as before. In addition the fee of the WHOLE transaction,
//! the fee-only inputs' value included, is inside the same two caps (the
//! caps of the transaction are not relaxed). Returns false
//! with qsave-recovery-fee-exceeded otherwise. `recovery_fee` is what the
//! recovery inputs pay; `weight` the weight the caps are computed from.
bool CheckReleaseFeeOnlyValue(const CTransaction& tx,
                              const CCoinsViewCache& view,
                              const QSAVERecoveryProfile& rec,
                              size_t n_recovery_inputs,
                              int64_t recovery_fee,
                              int64_t weight);


} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_RELEASE_H
