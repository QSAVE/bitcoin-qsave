// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE integration: the registered route (QD5 Profile S) as a lane of the
// base spend rule.
//
// PROVISIONAL: the carrier is not fixed and may change. Nothing here depends on which
// carrier brings the bundle: the factor bytes are read from the parsed bundle,
// which Phase A obtained through the one carrier seam (verify.cpp
// ReadCarriedBundle; under the paired carrier, the witness of the proof
// transaction).
//
// How the lane sits in the base rule:
//   - The profile has one more proof system, id REGISTERED_LANE_PROOF_SYSTEM_ID,
//     present exactly when a registry is in force on the chain. Its verifier id
//     and proof shape id are hashes of the registry hash, so the deployment
//     profile hash commits to the registry, and a node with another registry
//     has another profile.
//   - A spend that uses it carries an ordinary bundle: one claim per in-scope
//     input (auth mode HD_WALLET_ROOT, commitment_id = the record's
//     commitment_root), one descriptor per claim, and as that descriptor's
//     proof payload the factor bytes of registered/spend_verifier.h.
//   - Phase A (while the chain state is held) reads each factor's record and
//     looks it up in the anchor index. Phase B calls CheckRegisteredInput for
//     each claim with the factor bytes from the bundle, the anchor Phase A
//     found, and the base rule's per-input transaction message
//     (message.h ComputeQSAVEMessages) as the signed message.
//   - PRESENT is the only passing verdict. Anything else invalidates the
//     transaction (qsave-registered-factor-invalid): as everywhere in the base
//     rule, a factor that is carried and does not verify never turns into a
//     redirection.
//
// The stage (is the rule in force for this block) is decided by the one stage
// gate (node/qsave_activation.h) before this code is reached. The registered
// line's own height test in CheckRegisteredInput is therefore given the
// spend height as its enforcement height, and a RULE_NOT_ACTIVE verdict is
// treated as a failure.

#ifndef BITCOIN_CONSENSUS_QSAVE_REGISTERED_LANE_H
#define BITCOIN_CONSENSUS_QSAVE_REGISTERED_LANE_H

#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/factor_carrier.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/registered/spend_verifier.h>
#include <consensus/qsave/scripttype.h> // PrevoutScriptType
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace QSAVE {

struct QSAVEBundle;            // bundle.h
struct ProofSystemProfile;     // profile.h
struct QSAVEProductionProfile; // profile.h

namespace registered {

//! The proof system id of the lane in every profile that has it.
inline constexpr uint16_t REGISTERED_LANE_PROOF_SYSTEM_ID{8};

//! TaggedHash("QSAVE/v1/registered-route/verifier-id", registry_hash).
uint256 LaneVerifierId(const uint256& registry_hash);
//! TaggedHash("QSAVE/v1/registered-route/proof-shape", registry_hash).
uint256 LaneProofShapeId(const uint256& registry_hash);

//! The largest verify_cost among the registry's entries: the per-claim cost
//! the profile's cost table charges for the lane. The entry a factor uses is
//! known only from its record, so the table charges the worst entry; the cost
//! is then known in Phase A before any hashing.
int64_t LanePerClaimCost(const Registry& registry);

//! Add the lane to an assembled, not yet finalized profile: the proof system,
//! its HD_WALLET_ROOT layout if the profile has none, its two cost rows (one
//! per aggregation mode: fixed 0, per claim LanePerClaimCost), and the
//! profile's watermark_cutoff_height, which becomes the registry's (the
//! value is not decided; it is a registry value and, through this
//! field, a deployment profile value).
void ApplyLane(QSAVEProductionProfile& profile, const Registry& registry);

//! Startup: if a registry is in force on `chain`, register under its lane
//! verifier id, in the spend-side verifier registry (verifier_iface.h), a
//! verifier whose Verify() always returns false and which declares
//! HD_WALLET_ROOT. No factor is ever verified through it (see the top of this
//! file). No-op when no registry is in force. Returns true iff it registered.
bool RegisterLaneGuardVerifier(ChainType chain);

// ---------------------------------------------------------------------------
// Release from recovery by the registered factor.
//
// The recovery proof interface (recovery/routes/route_iface.h) hands a
// verifier one `expected_commitment` per item and no database. For the
// registered route that commitment is the commitment_root of the anchored
// record:
//   - Phase A of a release (recovery/release.cpp), which holds the chain
//     state, reads the record at the head of the release artifact, looks it
//     up, applies the registry's cutoff_rule and requires the anchor to be below the
//     release height, and only then fills `expected_commitment`.
//   - The verifier below is stateless. It accepts one item with one source,
//     refuses a null commitment, requires the record's commitment_root to
//     equal it, and runs the other steps of the factor against the SOURCE
//     script (the coin that was redirected) with the release message as the
//     signed message. That message binds the exact release transaction
//     (release.h ComputeReleaseTxDigest). No destination proof.
// The recovery profile pins this verifier for route 1 (the pre-committed
// route) exactly when the profile has the registered lane.
// ---------------------------------------------------------------------------

struct LaneContext; // below

//! TaggedHash("QSAVE/v1/registered-route/release-verifier-id", registry_hash).
uint256 LaneReleaseVerifierId(const uint256& registry_hash);

//! Phase A helper: the commitment to expect for a release whose artifact is
//! `artifact`, at `release_height`, or null. Null when the artifact has no
//! framed record, the record is not in the index, its anchor is not within advance
//! registration, or its anchor is not below the release height.
uint256 ExpectedCommitmentForRelease(const LaneContext& ctx, std::span<const unsigned char> artifact, int release_height);

//! Startup: if a registry is in force on `chain`, register the release
//! verifier for it in the recovery proof verifier registry under
//! LaneReleaseVerifierId. Returns true iff it registered.
bool RegisterLaneReleaseVerifier(ChainType chain);

//! The id of a release verifier that refuses every release. Every recovery
//! profile is built with both routes pinned to it (profile.cpp, recovery
//! BuildImpl). The loader moves route 1 to the lane's release verifier when
//! the profile has the registered lane, and route 2 to the seed-proof
//! release verifier when it has the seed lanes; a route whose lane the
//! profile does not have stays here, and nothing can be released by it.
uint256 LaneReleaseGuardVerifierId();

//! Startup, regtest only: register the refusing release verifier under
//! LaneReleaseGuardVerifierId in the recovery proof verifier registry.
//! Returns true iff it registered. Regtest only because no profile that loads
//! on another chain can pin it: the development network's profile needs a
//! registry in force and always has the seed lanes, so both of its routes
//! are on the real release verifiers.
bool RegisterLaneReleaseGuardVerifier(ChainType chain);

//! True iff `ps` is the lane of `registry`.
bool IsLaneOf(const ProofSystemProfile& ps, const Registry& registry);

//! What a caller that holds the chain state gives Phase A: the registry in
//! force on the chain and that chainstate's anchor index.
struct LaneContext {
    std::shared_ptr<const Registry> registry;
    const AnchorIndex* anchors{nullptr};
};

//! What Phase A leaves for Phase B: the registry, and for each claim (claim
//! order) the anchor the index held for its factor's record, if any.
struct LaneSnapshot {
    std::shared_ptr<const Registry> registry;
    std::vector<std::optional<Anchor>> anchors;
    //! The multisignature second factor:
    //! for each claim, the anchor of every signer record of a factor
    //! that frames as a multisignature factor (record id -> what the index
    //! held). Empty for a claim whose factor does not frame as one.
    std::vector<std::map<uint256, std::optional<Anchor>>> multisig_anchors;
    int spend_height{0};
};

//! The multisignature second factor. True iff a claim of this script type is answered by
//! a MULTISIGNATURE factor in the lane: a P2WSH or a legacy P2SH output. (The
//! factor itself then requires the script to be "m <keys> n OP_CHECKMULTISIG";
//! any other script of these types has no factor and follows protective
//! recovery. Bare multisignature is not carried by a bundle: its claim would
//! exceed the base rule's script encoding ceiling.)
bool IsLaneMultisigType(PrevoutScriptType type);

//! The carrier of the lane: the factor bytes for an input are the proof
//! payload of the descriptor that covers the claim for that input in the
//! transaction's bundle. The bundle must outlive the carrier.
class BundleFactorCarrier final : public FactorCarrier
{
public:
    explicit BundleFactorCarrier(const QSAVEBundle& bundle) : m_bundle{bundle} {}
    std::optional<std::vector<unsigned char>> FactorBytes(const CTransaction& tx, unsigned int input_index) const override;

private:
    const QSAVEBundle& m_bundle;
};

//! Phase A. Requires one descriptor per claim (a factor authorizes one
//! input), then reads each factor's record by framing and looks it up. Fails
//! (false, `reason` set) on a bundle that is not one descriptor per claim, or
//! when no context was supplied (fail closed: a caller that cannot read the
//! index cannot accept a registered spend).
//! `extra_cost` (pool branch) receives what the profile's cost table did not
//! charge: the table charges one verification a claim, and a multisignature
//! factor of c entries has c. Known here from framing alone, before any hashing.
bool SnapshotLane(const QSAVEBundle& bundle, const ProofSystemProfile& ps, const LaneContext* ctx,
                  int spend_height, LaneSnapshot& out, const char*& reason, int64_t* extra_cost = nullptr);

//! Phase B, one claim. `message` is the base rule's per-input transaction
//! message for the claim; `spent_output` the output the claim's input spends.
//! Also requires claim.commitment_id to equal the record's commitment_root.
//! `debug` receives "step N: reason" on failure.
//! `all_spent_outputs` (pool branch) is one output per input of `tx`: a
//! multisignature claim needs them all to work out which keys signed.
bool VerifyLaneClaim(const LaneSnapshot& snapshot, const QSAVEBundle& bundle, const CTransaction& tx,
                     uint32_t claim_index, const CTxOut& spent_output, const uint256& message,
                     std::string& debug, const std::vector<CTxOut>* all_spent_outputs = nullptr);

} // namespace registered
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_REGISTERED_LANE_H
