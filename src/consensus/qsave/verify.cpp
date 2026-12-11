// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: two-phase consensus validation pipeline.
// See verify.h. Phase A is cheap, deterministic, and never invokes a verifier;
// it parses the carrier, validates layout/claim-coverage/descriptor rules,
// classifies prevout types via the live UTXO view, computes computed_cost, and
// SNAPSHOTS each in-scope input's spent CTxOut into a PendingVerify job. Phase B
// is the only place IQSAVEVerifier is invoked; it computes qsave_messages from
// the Phase-A snapshot (never the live view), runs the script-witness
// cross-check, and dispatches aggregate-proof verification via the registry.

#include <consensus/qsave/registered/multisig_factor.h> // QSAVE pool branch: RegistryAdmitsMultisig
#include <consensus/qsave/verify.h>

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <consensus/qsave/cost.h>
#include <consensus/qsave/crosscheck.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/message.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>  // QSAVE protective recovery
#include <consensus/qsave/recovery/record.h>   // QSAVE protective recovery
#include <consensus/qsave/recovery/redirect.h> // QSAVE protective recovery
#include <consensus/qsave/recovery/release.h>  // QSAVE protective recovery
#include <consensus/qsave/recovery/routes/route_iface.h> // QSAVE protective recovery
#include <consensus/qsave/recovery/source.h>   // QSAVE protective recovery
#include <consensus/qsave/recovery/template.h> // QSAVE protective recovery
#include <consensus/qsave/scripttype.h>
#include <consensus/qsave/verifier_iface.h>
#include <consensus/validation.h>
#include <coins.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <ios>
#include <stdexcept>
#include <exception>
#include <algorithm>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace QSAVE {

namespace {

// =====================================================================
// Phase-A helpers (all cheap, deterministic; never invoke a verifier).
// =====================================================================

//! The QSAVE protocol specification, "RejectUnknownProfileValues": the bundle's profile-selected values
//! (proof_system_id, activation_id, aggregation_mode) must be present in the
//! active profile. verifier_id/proof_shape_id resolution is checked per
//! descriptor in EnforceAggregationRules / the cost table. Returns false with
//! `reason` (qsave-unknown-profile-value) when a value is unknown.
bool RejectUnknownProfileValues(const QSAVEBundle& bundle,
                                const QSAVEProductionProfile& profile,
                                const char*& reason)
{
    if (bundle.activation_id != profile.activation_id) {
        reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
        return false;
    }
    const ProofSystemProfile* ps = profile.FindProofSystem(bundle.proof_system_id);
    if (ps == nullptr) {
        reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
        return false;
    }
    const bool mode_supported = std::find(ps->aggregation_modes.begin(),
                                          ps->aggregation_modes.end(),
                                          bundle.aggregation_mode) != ps->aggregation_modes.end();
    if (!mode_supported) {
        reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
        return false;
    }
    return true;
}

//! The QSAVE protocol specification ValidateClaimCoverage: exactly one claim per in-scope input, claims
//! sorted by input_index, no extra/duplicate. Sets `reason` to the matching
//! qsave-claim-* constant on failure and returns false.
bool ValidateClaimCoverage(const std::vector<QSAVEClaim>& claims,
                           const std::vector<uint32_t>& in_scope,
                           const char*& reason)
{
    // Claims must be sorted strictly ascending by input_index (canonical order)
    // and carry no duplicates. QSAVE: the QSAVE protocol specification's "Mempool Rejection
    // Reasons" has NO dedicated "claims-not-sorted" reason, so a non-ascending
    // (descending or equal) pair — both of which mean a non-canonical claim set —
    // maps to the closest reason, qsave-claim-duplicate. This is an intentional,
    // spec-conformant mapping, not a true index collision in the strictly-less case.
    for (size_t i = 1; i < claims.size(); ++i) {
        if (claims[i].input_index < claims[i - 1].input_index) {
            reason = errors::QSAVE_CLAIM_DUPLICATE; // not sorted -> non-canonical set (no QSAVE protocol specification unsorted reason)
            return false;
        }
        if (claims[i].input_index == claims[i - 1].input_index) {
            reason = errors::QSAVE_CLAIM_DUPLICATE; // true duplicate index
            return false;
        }
    }

    // Every claim must cover an in-scope input (no extra claims).
    const std::vector<uint32_t>& scope = in_scope; // ascending by construction
    for (const QSAVEClaim& claim : claims) {
        if (!std::binary_search(scope.begin(), scope.end(), claim.input_index)) {
            reason = errors::QSAVE_CLAIM_EXTRA;
            return false;
        }
    }

    // Every in-scope input must have a covering claim (no missing claims).
    if (claims.size() != scope.size()) {
        // Either a missing claim (fewer claims than in-scope inputs) or, given
        // the extra-claim check above already passed, a duplicate collapsed.
        reason = errors::QSAVE_CLAIM_MISSING;
        return false;
    }
    // Sizes equal + every claim in-scope + strictly ascending => bijection.
    return true;
}

// QSAVE: The QSAVE protocol specification, "Claim": every v1 claim MUST carry the canonical
// empty claim_metadata_hash; non-empty per-claim metadata is invalid in v1. The
// field is attacker-supplied on the wire (bundle.h:126/142) and folded into both
// qsave_message (message.cpp:134) and claims_root (ClaimsRoot), so a non-empty
// value would otherwise pass structurally while silently diverging the signer's
// committed inputs. Reject any claim whose claim_metadata_hash !=
// EmptyClaimMetadataHash() with malformed-qsave-bundle.
bool ValidateClaimMetadata(const std::vector<QSAVEClaim>& claims, const char*& reason) // QSAVE
{ // QSAVE
    for (const QSAVEClaim& claim : claims) { // QSAVE
        if (claim.claim_metadata_hash != EmptyClaimMetadataHash()) { // QSAVE
            reason = errors::MALFORMED_QSAVE_BUNDLE; // QSAVE
            return false; // QSAVE
        } // QSAVE
    } // QSAVE
    return true; // QSAVE
} // QSAVE

} // namespace

// The Script Type Authorization Table and the universal-scope class list are
// EXPORTED (declared in verify.h) so the startup coverage guard and the wallet
// recompute from the SAME table instead of a drifting copy. The anon namespace
// reopens after the two exports.

//! The QSAVE protocol specification, "Script Type Authorization Table": each in-scope claim's auth_mode must
//! be permitted for its (live-view-classified) prevout_script_type. The claim
//! also asserts a prevout_script_type; it must equal the classified type. Sets
//! `reason` (qsave-unsupported-auth-mode) on failure.
bool ValidateAuthModeForScriptType(PrevoutScriptType type, AuthMode mode)
{
    switch (type) {
    case PrevoutScriptType::P2PKH:
    case PrevoutScriptType::P2WPKH:
    case PrevoutScriptType::P2SH_P2WPKH:
        return mode == AuthMode::HD_WALLET_ROOT || mode == AuthMode::ACCOUNT_ROOT;
    case PrevoutScriptType::P2TR:
        return mode == AuthMode::HD_WALLET_ROOT || mode == AuthMode::ACCOUNT_ROOT ||
               mode == AuthMode::SCRIPT_POLICY_ROOT;
    case PrevoutScriptType::P2SH_LEGACY_SCRIPT:
    case PrevoutScriptType::P2WSH:
    case PrevoutScriptType::P2SH_P2WSH:
        return mode == AuthMode::SCRIPT_POLICY_ROOT;
    // BARE_MULTISIG / BARE_SCRIPT are IN scope (universal classifier)
    // but no factor exists for them: their prevout exceeds the
    // SCRIPT_POLICY_ROOT encoding ceiling (MAX_SPK_LEN). No auth mode is valid,
    // so a spend of one carries no bundle and takes the recovery path.
    case PrevoutScriptType::BARE_MULTISIG:
    case PrevoutScriptType::BARE_SCRIPT:
    // P2PK is in scope and has no automatic factor: P2PK is not one of the
    // single-key source families, and no verifier takes a P2PK script. No
    // auth mode is valid, so a P2PK claim is refused in Phase A and the
    // mandatory-factor-policy hash commits no pair for the class.
    case PrevoutScriptType::P2PK:
    // No auth mode is valid for unspendable / unknown prevout types.
    case PrevoutScriptType::PROVABLY_UNSPENDABLE:
    case PrevoutScriptType::UNKNOWN_STANDARD:
    case PrevoutScriptType::UNKNOWN_NONSTANDARD:
        return false;
    }
    return false;
}

//! The universal scope: every script class except
//! PROVABLY_UNSPENDABLE. Enum-ascending. An input of any of these classes is
//! in scope unless its executed path is a registered post-quantum native path
//! (recovery::ClassifyRecoveryInput decides that per input; this list is the
//! class-level statement). There is no skipped class: a class with no factor
//! takes the recovery path. Locked per class by qsave_universal_classifier_tests.
const std::vector<PrevoutScriptType>& UniversalScopeScriptTypes()
{
    static const std::vector<PrevoutScriptType> kInScope{
        PrevoutScriptType::P2PK,
        PrevoutScriptType::P2PKH,
        PrevoutScriptType::P2SH_LEGACY_SCRIPT,
        PrevoutScriptType::P2WPKH,
        PrevoutScriptType::P2WSH,
        PrevoutScriptType::P2TR,
        PrevoutScriptType::BARE_MULTISIG,
        PrevoutScriptType::BARE_SCRIPT,
        PrevoutScriptType::UNKNOWN_STANDARD,
        PrevoutScriptType::UNKNOWN_NONSTANDARD,
        PrevoutScriptType::P2SH_P2WPKH,
        PrevoutScriptType::P2SH_P2WSH,
    };
    return kInScope;
}

namespace {

//! Classify each in-scope input from the live view, confirm the claim's
//! asserted prevout_script_type matches, and enforce the Script Type
//! Authorization Table. `claims` is in claim order, aligned 1:1 with `in_scope`
//! after a successful ValidateClaimCoverage (both sorted ascending by input).
bool ValidateAuthModes(const std::vector<QSAVEClaim>& claims,
                       const CTransaction& tx,
                       const CCoinsViewCache& view,
                       const char*& reason,
                       const ProofSystemProfile& ps,
                       bool lane_multisig = false)
{
    for (const QSAVEClaim& claim : claims) {
        // A claim's auth mode must be one the bundle's proof system declares.
        // The table below says which modes a
        // script class may take under some proof system; this says which the
        // proof system in hand takes. Without this rule a claim of a mode the
        // system does not declare would pass Phase A and be refused by the
        // verifier in Phase B.
        if (std::find(ps.direct_auth_modes.begin(), ps.direct_auth_modes.end(), claim.auth_mode) ==
            ps.direct_auth_modes.end()) {
            reason = errors::QSAVE_UNSUPPORTED_AUTH_MODE;
            return false;
        }
        const Coin& coin = view.AccessCoin(tx.vin[claim.input_index].prevout);
        if (coin.IsSpent()) {
            reason = errors::QSAVE_CLAIM_EXTRA; // claim references a non-existent/spent input
            return false;
        }
        const PrevoutScriptType classified = ClassifyPrevout(coin.out, tx.vin[claim.input_index]);
        if (claim.prevout_script_type != classified) {
            reason = errors::QSAVE_UNSUPPORTED_AUTH_MODE;
            return false;
        }
        // The multisignature second factor. ONE MORE ROW, for a bundle of the registered lane
        // under a registry that admits multisignature signer records, and for
        // nothing else: a P2WSH or legacy P2SH output may carry an
        // HD_WALLET_ROOT claim. The table itself is unchanged, so under every
        // other proof system these types still take SCRIPT_POLICY_ROOT only.
        // The lane then accepts such a claim only with a multisignature
        // factor (registered/lane.h), which requires the script to be a
        // plain OP_CHECKMULTISIG policy.
        const bool lane_row = lane_multisig && claim.auth_mode == AuthMode::HD_WALLET_ROOT &&
                              registered::IsLaneMultisigType(classified);
        if (!lane_row && !ValidateAuthModeForScriptType(classified, claim.auth_mode)) {
            reason = errors::QSAVE_UNSUPPORTED_AUTH_MODE;
            return false;
        }
    }
    return true;
}

//! Compute the auth_group_key for a single claim (the QSAVE protocol specification, "Auth Group Key"), which
//! requires the aggregation_domain (the QSAVE protocol specification, "Domain Constants"). Both are derived
//! from the active profile's proof-system entry. claim.policy_id participates
//! per spec. Returns the 32-byte key.
uint256 AuthGroupKeyForClaim(const QSAVEBundle& bundle,
                             const QSAVEClaim& claim,
                             const QSAVEProductionProfile& profile,
                             const ProofSystemProfile& ps)
{
    const uint256 aggregation_domain = AggregationDomain(
        profile.network_id, profile.activation_id, bundle.proof_system_id,
        ps.verifier_id, ps.proof_shape_id, bundle.aggregation_mode);
    return AuthGroupKey(bundle.proof_system_id, claim.auth_mode, claim.policy_id,
                        ps.verifier_id, ps.proof_shape_id, aggregation_domain);
}

//! The QSAVE protocol specification, "Descriptor coverage rules". Validates (against bundle.claims, already
//! coverage-checked): every claim in exactly one descriptor, contiguous ranges
//! sorted by first_claim_index, no overlap, no gap, descriptor aggregation_mode
//! equals the bundle mode, each descriptor covers only claims with one
//! auth_group_key. Sets `reason` (qsave-descriptor-*) on failure.
bool ValidateDescriptorCoverage(const QSAVEBundle& bundle,
                                const QSAVEProductionProfile& profile,
                                const ProofSystemProfile& ps,
                                const char*& reason)
{
    const uint32_t claim_count = static_cast<uint32_t>(bundle.claims.size());
    const auto& descriptors = bundle.proof_descriptors;

    // Descriptors must be sorted by first_claim_index and form a contiguous,
    // gap-free, non-overlapping tiling of [0, claim_count).
    uint32_t expected_next = 0;
    for (size_t d = 0; d < descriptors.size(); ++d) {
        const QSAVEProofDescriptor& desc = descriptors[d];

        if (desc.aggregation_mode != bundle.aggregation_mode) {
            reason = errors::QSAVE_DESCRIPTOR_AUTH_GROUP_MISMATCH;
            return false;
        }
        if (desc.first_claim_index < expected_next) {
            reason = errors::QSAVE_DESCRIPTOR_OVERLAP;
            return false;
        }
        if (desc.first_claim_index > expected_next) {
            reason = errors::QSAVE_DESCRIPTOR_GAP;
            return false;
        }
        if (desc.claim_count == 0) {
            reason = errors::QSAVE_DESCRIPTOR_GAP;
            return false;
        }
        // Guard against overflow / range escaping the claim set.
        if (desc.first_claim_index > claim_count ||
            desc.claim_count > claim_count - desc.first_claim_index) {
            reason = errors::QSAVE_DESCRIPTOR_OVERLAP;
            return false;
        }

        // All claims in this descriptor's range must share one auth_group_key.
        const uint256 group0 = AuthGroupKeyForClaim(bundle, bundle.claims[desc.first_claim_index], profile, ps);
        for (uint32_t c = 1; c < desc.claim_count; ++c) {
            const uint256 group = AuthGroupKeyForClaim(
                bundle, bundle.claims[desc.first_claim_index + c], profile, ps);
            if (group != group0) {
                reason = errors::QSAVE_DESCRIPTOR_AUTH_GROUP_MISMATCH;
                return false;
            }
        }

        expected_next = desc.first_claim_index + desc.claim_count;
    }

    // Tiling must cover every claim exactly once (no trailing gap).
    if (expected_next != claim_count) {
        reason = errors::QSAVE_DESCRIPTOR_GAP;
        return false;
    }
    return true;
}

//! A claim's script_matching has one encoding. The witness cross-check
//! (crosscheck.cpp) reads it for the script-revealing claims only (legacy
//! P2SH script, P2WSH, P2SH-P2WSH, and a P2TR claim under SCRIPT_POLICY_ROOT),
//! and reads the Taproot fields for the last of these only. Whatever it does
//! not read must be absent or empty: the registered route's signature does not
//! cover these bytes, so anyone could otherwise add them to another person's proof
//! transaction and the pair would stay valid. The claim's asserted script type is compared with the spent output
//! afterwards (ValidateAuthModes), so a claim cannot choose its own row here.
bool ValidateScriptMatchingCanonical(const std::vector<QSAVEClaim>& claims, const char*& reason)
{
    for (const QSAVEClaim& claim : claims) {
        const ScriptMatchingAssertion& sm = claim.script_matching;
        const bool taproot_policy = claim.prevout_script_type == PrevoutScriptType::P2TR &&
                                    claim.auth_mode == AuthMode::SCRIPT_POLICY_ROOT;
        const bool read = taproot_policy ||
                          claim.prevout_script_type == PrevoutScriptType::P2SH_LEGACY_SCRIPT ||
                          claim.prevout_script_type == PrevoutScriptType::P2WSH ||
                          claim.prevout_script_type == PrevoutScriptType::P2SH_P2WSH;
        if (!read) {
            if (sm.present) {
                reason = errors::QSAVE_BUNDLE_NONCANONICAL;
                return false;
            }
            continue;
        }
        if (sm.present && !taproot_policy &&
            (!sm.merkle_root.IsNull() || !sm.internal_key.empty() || !sm.output_key.empty() ||
             !sm.taproot_leaf_script.empty() || sm.taproot_leaf_version != 0)) {
            reason = errors::QSAVE_BUNDLE_NONCANONICAL;
            return false;
        }
    }
    return true;
}

//! The QSAVE protocol specification, "proof_payload_index values across descriptors must be a bijection with
//! [0, proof_payload_count); unused/duplicate proof payloads are invalid". Also
//! enforces transport_header.proof_payload_count == bundle.proofs.size().
bool ValidateProofPayloadBijection(const QSAVEBundle& bundle, const char*& reason)
{
    const uint16_t payload_count = bundle.transport_header.proof_payload_count;
    if (payload_count != bundle.proofs.size()) {
        reason = errors::MALFORMED_QSAVE_BUNDLE;
        return false;
    }
    if (bundle.proof_descriptors.size() != payload_count) {
        // Bijection of descriptors->payloads requires equal cardinality.
        reason = errors::QSAVE_DESCRIPTOR_OVERLAP;
        return false;
    }
    // One order: the payload of descriptor i is payload i. A bijection alone
    // leaves the order of the payloads free, and nothing a factor signs covers it, so
    // anyone could permute a proof transaction's witness into other valid
    // bytes. The bijection checks below stay; they cannot fail first.
    for (size_t i = 0; i < bundle.proof_descriptors.size(); ++i) {
        if (bundle.proof_descriptors[i].proof_payload_index != i) {
            reason = errors::QSAVE_BUNDLE_NONCANONICAL;
            return false;
        }
    }
    std::vector<bool> seen(payload_count, false);
    for (const QSAVEProofDescriptor& desc : bundle.proof_descriptors) {
        if (desc.proof_payload_index >= payload_count) {
            reason = errors::QSAVE_DESCRIPTOR_GAP; // index escapes the payload set
            return false;
        }
        if (seen[desc.proof_payload_index]) {
            reason = errors::QSAVE_DESCRIPTOR_OVERLAP; // duplicate payload reference
            return false;
        }
        seen[desc.proof_payload_index] = true;
    }
    // Every payload referenced exactly once (no unused payloads).
    for (bool s : seen) {
        if (!s) {
            reason = errors::QSAVE_DESCRIPTOR_GAP;
            return false;
        }
    }
    return true;
}

//! The QSAVE protocol specification, "Proof Aggregation": after mandatory activation, production bundles must
//! use an aggregate mode. PER_AUTH_GROUP is allowed only when at least two
//! claims differ in auth_group_key; if all claims share one group, the bundle
//! must use PER_TRANSACTION, and PER_TRANSACTION must use exactly one descriptor
//! covering every claim. Sets `reason` (qsave-non-aggregate-production-proof)
//! when the production aggregation requirement is violated.
bool EnforceAggregationRules(const QSAVEBundle& bundle,
                             const QSAVEProductionProfile& profile,
                             const ProofSystemProfile& ps,
                             const char*& reason)
{
    if (ps.production_aggregation_required) {
        if (bundle.aggregation_mode == AggregationMode::PER_TRANSACTION) {
            // Exactly one descriptor covering every claim.
            if (bundle.proof_descriptors.size() != 1 ||
                bundle.proof_descriptors[0].first_claim_index != 0 ||
                bundle.proof_descriptors[0].claim_count != bundle.claims.size()) {
                reason = errors::QSAVE_NON_AGGREGATE_PRODUCTION_PROOF;
                return false;
            }
        } else if (bundle.aggregation_mode == AggregationMode::PER_AUTH_GROUP) {
            // Allowed only when at least two claims have different auth_group_key.
            bool has_distinct = false;
            if (!bundle.claims.empty()) {
                const uint256 group0 = AuthGroupKeyForClaim(bundle, bundle.claims[0], profile, ps);
                for (size_t i = 1; i < bundle.claims.size(); ++i) {
                    if (AuthGroupKeyForClaim(bundle, bundle.claims[i], profile, ps) != group0) {
                        has_distinct = true;
                        break;
                    }
                }
            }
            if (!has_distinct) {
                reason = errors::QSAVE_NON_AGGREGATE_PRODUCTION_PROOF;
                return false;
            }
        }
    }
    return true;
}

//! The QSAVE protocol specification Transport Header expected_proof_length: every actual proof byte length
//! must equal the profile's published expected_proof_length for its descriptor
//! (qsave-non-fix-point check). Wrong-length payloads are rejected before any
//! verifier is handed a payload. Sets `reason` on mismatch.
bool ValidateExpectedProofLengths(const QSAVEBundle& bundle,
                                  const ProofSystemProfile& ps,
                                  const char*& reason)
{
    // QSAVE: a NULL expected_proof_length marks a VARIABLE-LENGTH proof system
    // (e.g. a ZK-STARK). Such systems are not subject to the fixed-length
    // equality check; their length is bound by the consensus max_bundle_bytes
    // limit and committed (as the actual length) in ValidateCarrierLayout's
    // expected_proof_payload_lengths_hash.
    const bool variable_length_proof = (ps.expected_proof_length == nullptr);
    for (const QSAVEProofDescriptor& desc : bundle.proof_descriptors) {
        // QSAVE: the descriptor's verifier_id/proof_shape_id are
        // used for the cost-table lookup (cost.cpp) and fold into the PPIH, but
        // Phase B dispatches the verifier by the ACTIVE proof system's
        // ps.verifier_id. Bind them equal here so the cost-accounted, PPIH-bound,
        // and executed identities cannot diverge (e.g. on a multi-row cost table).
        if (desc.verifier_id != ps.verifier_id || desc.proof_shape_id != ps.proof_shape_id) {
            reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
            return false;
        }
        if (desc.proof_payload_index >= bundle.proofs.size()) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
        if (variable_length_proof) {
            continue; // length bound + committed in ValidateCarrierLayout
        }
        const uint64_t expected = ps.expected_proof_length(
            ps.verifier_id, ps.proof_shape_id, desc.aggregation_mode, desc.claim_count);
        if (bundle.proofs[desc.proof_payload_index].size() != expected) {
            reason = errors::MALFORMED_QSAVE_BUNDLE;
            return false;
        }
    }
    return true;
}

//! Run the structural carrier pipeline shared by the optional rehearsal and the
//! mandatory path: EnforceSingleLogicalBundle,
//! ParseMinimalBundleHeader, RejectUnknownProfileValues,
//! ParseCanonicalQSAVEBundle, ValidateCarrierLayout. On success fills `bundle`.
bool ParseAndValidateCarrier(const std::vector<QSAVECarrier>& carriers,
                             const QSAVEProductionProfile& profile,
                             QSAVEBundle& bundle,
                             const char*& reason)
{
    if (!EnforceSingleLogicalBundle(carriers, reason)) return false;

    uint16_t version = 0;
    uint16_t proof_system_id = 0;
    uint256 activation_id;
    AggregationMode aggregation_mode = AggregationMode::PER_TRANSACTION;
    if (!ParseMinimalBundleHeader(carriers, version, proof_system_id, activation_id,
                                  aggregation_mode, reason)) {
        return false;
    }

    // Reject unknown profile values early (before full reassembly) using the
    // minimally-parsed header fields.
    QSAVEBundle header_probe;
    header_probe.proof_system_id = proof_system_id;
    header_probe.activation_id = activation_id;
    header_probe.aggregation_mode = aggregation_mode;
    if (!RejectUnknownProfileValues(header_probe, profile, reason)) return false;

    if (!ParseCanonicalQSAVEBundle(carriers, bundle, reason)) return false;
    if (!ValidateCarrierLayout(bundle, carriers, profile, reason)) return false;
    return true;
}

//! Snapshot every in-scope input's spent CTxOut from the still-unspent live
//! view. In claim order (== in_scope ascending order).
std::vector<CTxOut> SnapshotSpentOutputs(const CTransaction& tx,
                                         const CCoinsViewCache& view,
                                         const std::vector<uint32_t>& in_scope)
{
    std::vector<CTxOut> spent;
    spent.reserve(in_scope.size());
    for (uint32_t idx : in_scope) {
        const Coin& coin = view.AccessCoin(tx.vin[idx].prevout);
        spent.push_back(coin.out); // AccessCoin returns a live ref; copy the CTxOut
    }
    return spent;
}

// QSAVE: Snapshot EVERY input's spent CTxOut from the still-unspent live view,
// one per tx.vin in vin order (in-scope AND non-in-scope). The QSAVE protocol specification, "Shared
// Transaction Hashes" (hash_amounts / hash_scriptpubkeys / hash_prevouts /
// hash_sequences) are computed over ALL spent outputs, so Phase
// B needs each input's real spent amount/scriptPubKey, not just the in-scope
// subset. A coin that is somehow absent (should be impossible after CheckTxInputs)
// yields a default CTxOut for that slot.
std::vector<CTxOut> SnapshotAllSpentOutputs(const CTransaction& tx, // QSAVE
                                            const CCoinsViewCache& view) // QSAVE
{
    std::vector<CTxOut> spent; // QSAVE
    spent.resize(tx.vin.size()); // QSAVE: one slot per input, in vin order
    for (size_t i = 0; i < tx.vin.size(); ++i) { // QSAVE
        const Coin& coin = view.AccessCoin(tx.vin[i].prevout); // QSAVE
        if (!coin.IsSpent()) spent[i] = coin.out; // QSAVE: copy the live CTxOut
    } // QSAVE
    return spent; // QSAVE
}

// =====================================================================
// Height/coinbase snapshots, the normal-spend tail, and the universal
// dispatch.
// =====================================================================

//! Coin::nHeight sentinel used by CCoinsViewMemPool for unconfirmed parents
//! (txmempool MEMPOOL_HEIGHT). Normalized to the candidate height before a
//! job is published so Phase B and release timelocks never see the sentinel.
constexpr uint32_t QSAVE_MEMPOOL_COIN_HEIGHT = 0x7FFFFFFF;

//! Per-vin creation heights (normalized) and coinbase flags, aligned with
//! SnapshotAllSpentOutputs.
void SnapshotHeightsAndCoinbase(const CTransaction& tx,
                                const CCoinsViewCache& view,
                                int candidate_height,
                                std::vector<uint32_t>& heights,
                                std::vector<bool>& coinbase)
{
    heights.assign(tx.vin.size(), 0);
    coinbase.assign(tx.vin.size(), false);
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const Coin& coin = view.AccessCoin(tx.vin[i].prevout);
        if (coin.IsSpent()) continue;
        heights[i] = (coin.nHeight == QSAVE_MEMPOOL_COIN_HEIGHT)
                         ? static_cast<uint32_t>(std::max(candidate_height, 0))
                         : coin.nHeight;
        coinbase[i] = coin.IsCoinBase();
    }
}

//! The mandatory-window normal-spend tail (steps 6.5–11), run against the
//! UNIVERSAL in-scope list.
bool FinishNormalSpendPipeline(const CTransaction& tx,
                               const CCoinsViewCache& view,
                               int candidate_height,
                               const QSAVEBundle& bundle,
                               const std::vector<uint32_t>& in_scope,
                               const QSAVEProductionProfile& profile,
                               TxValidationState& state,
                               std::optional<PendingVerify>& job_out,
                               int64_t& cost_out,
                               const registered::LaneContext* lane_ctx)
{
    const char* reason = nullptr;

    const ProofSystemProfile* ps = profile.FindProofSystem(bundle.proof_system_id);
    if (ps == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_UNKNOWN_PROFILE_VALUE);
    }

    // Step 7: claim coverage (one claim per in-scope input, bijection).
    if (!ValidateClaimCoverage(bundle.claims, in_scope, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }

    // claim.prevout is hashed into the transaction message; it must be the
    // outpoint of the input the claim names.
    // Coverage above established input_index < tx.vin.size().
    for (const QSAVEClaim& claim : bundle.claims) {
        if (claim.input_index >= tx.vin.size() ||
            tx.vin[claim.input_index].prevout != claim.prevout) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_CLAIM_PREVOUT_MISMATCH);
        }
    }

    // QSAVE: per-claim claim_metadata_hash MUST equal the canonical empty
    // value.
    if (!ValidateClaimMetadata(bundle.claims, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }
    // One encoding of script_matching.
    if (!ValidateScriptMatchingCanonical(bundle.claims, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }

    // Step 8: descriptor coverage, proof-payload bijection, aggregation rules.
    if (!ValidateDescriptorCoverage(bundle, profile, *ps, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }
    if (!ValidateProofPayloadBijection(bundle, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }
    if (!EnforceAggregationRules(bundle, profile, *ps, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }

    // Wrong-length proof payloads are rejected before any verify.
    if (!ValidateExpectedProofLengths(bundle, *ps, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }

    // Step 9: Script Type Authorization Table (with the lane's one more row,
    // see ValidateAuthModes).
    const bool lane_multisig = ps->proof_system_id == registered::REGISTERED_LANE_PROOF_SYSTEM_ID &&
                               lane_ctx != nullptr && lane_ctx->registry != nullptr &&
                               registered::IsLaneOf(*ps, *lane_ctx->registry) &&
                               registered::RegistryAdmitsMultisig(*lane_ctx->registry);
    if (!ValidateAuthModes(bundle.claims, tx, view, reason, *ps, lane_multisig)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }

    // Step 10: per-tx cost ceiling (before any verify).
    if (!ComputedCost(bundle, profile, cost_out)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_UNKNOWN_PROFILE_VALUE);
    }
    if (cost_out > profile.consensus_limits.max_verify_cost_per_tx) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_CONSENSUS_COST_EXCEEDED);
    }

    // QSAVE integration (registered route). A bundle of the registered lane
    // carries one factor per claim. While the chain state is held, read each
    // factor's record and look it up in the anchor index; Phase B verifies the
    // six steps against that answer (registered/lane.h).
    std::optional<registered::LaneSnapshot> lane_snapshot;
    if (ps->proof_system_id == registered::REGISTERED_LANE_PROOF_SYSTEM_ID) {
        registered::LaneSnapshot snap;
        int64_t lane_extra_cost = 0;
        if (!registered::SnapshotLane(bundle, *ps, lane_ctx, candidate_height, snap, reason, &lane_extra_cost)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, reason,
                                 "registered lane: no registry or anchor index for this profile, or not one factor per claim");
        }
        // Pool branch: the verifications of a multisignature factor beyond
        // the one a claim is charged, still before any hashing.
        cost_out += lane_extra_cost;
        if (cost_out > profile.consensus_limits.max_verify_cost_per_tx) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_CONSENSUS_COST_EXCEEDED);
        }
        lane_snapshot = std::move(snap);
    }

    // Step 11: snapshot spent outputs and emit the Phase-B job.
    PendingVerify job;
    job.registered_lane = std::move(lane_snapshot);
    job.bundle = bundle;
    job.claims = bundle.claims;
    job.spent_outputs = SnapshotSpentOutputs(tx, view, in_scope);
    job.spent_by_input = SnapshotAllSpentOutputs(tx, view); // QSAVE: all inputs for shared tx hashes
    SnapshotHeightsAndCoinbase(tx, view, candidate_height, job.spent_heights, job.spent_coinbase);
    job.has_normal_qsave_job = true; // QSAVE recovery (normal-job discriminator)
    job_out = std::move(job);
    return true;
}

//! THE CARRIER SEAM. Phase A reads a transaction's factor bundle through this
//! one function and nowhere else. Under the OP_RETURN carrier the bundle is
//! carried in OP_RETURN outputs of the transaction itself. The seed proof
//! travels as witness data, under the paired carrier (pair.h; its seam is
//! below). Under either carrier the rest of Phase A and all of Phase B are
//! the same apart from the transaction-message view, which blanks the
//! carrier outputs (message.cpp, BuildQSAVETransactionView).
//!
//! Returns false with `reason` when the transaction is invalid because of its
//! carrier: an output in the reserved spend namespace that is not a canonical
//! carrier (conditional-spending draft, "Normal-spend rule"),
//! in the optional window as in the mandatory one; a bundle that does not parse; or carriers that are not in
//! their one canonical arrangement (zero value, final outputs, canonical
//! split). `bundle_out` is empty when the transaction carries no bundle.
bool ReadBundleFromOutputCarrier(const CTransaction& tx,
                                 const QSAVEProductionProfile& profile,
                                 std::optional<QSAVEBundle>& bundle_out,
                                 const char*& reason)
{
    bundle_out.reset();
    std::vector<QSAVECarrier> carriers;
    if (!ScanQSAVECarriers(tx, profile.spend_magic, carriers, reason)) return false;
    if (carriers.empty()) return true;
    QSAVEBundle bundle;
    if (!ParseAndValidateCarrier(carriers, profile, bundle, reason)) return false;
    if (!ValidateCanonicalCarrierPlacement(tx, carriers, profile.consensus_limits, reason)) return false;
    bundle_out = std::move(bundle);
    return true;
}

//! THE Phase-A state machine. There is one mandatory path: the universal
//! classifier. Every non-coinbase transaction at or
//! after the optional height comes through here, whatever the profile.
//! PROVISIONAL (the carrier may change): the same seam for witness-carrier design
//! 2. The bundle of `tx` is the witness of its paired proof transaction
//! (pair.h). `proof_tx` is that transaction, which the caller found by the
//! pairing rules (the block's pairing in ConnectBlock, the package in the
//! mempool), or null when the caller has none.
//!
//!  - rule 1 on the outputs of `tx` (reasons in pair.h);
//!  - a carrier output with no proof transaction: qsave-pair-proof-tx-missing;
//!  - a proof transaction that does not have the fixed shape:
//!    qsave-pair-proof-tx-shape;
//!  - a witness that is not one canonical bundle: malformed-qsave-carrier or
//!    qsave-pair-witness-noncanonical, then the same bundle and layout checks
//!    the OP_RETURN carrier runs.
//! A proof transaction handed in for a transaction with no carrier output is
//! a caller error and fails closed with qsave-pair-proof-tx-shape.
bool ReadBundleFromPairedProofTx(const CTransaction& tx,
                                 const CTransaction* proof_tx,
                                 const QSAVEProductionProfile& profile,
                                 std::optional<QSAVEBundle>& bundle_out,
                                 const char*& reason)
{
    bundle_out.reset();
    bool has_carrier_out = false;
    if (!CheckPairCarrierOutputs(tx, profile, has_carrier_out, reason)) return false;
    if (!has_carrier_out) {
        if (proof_tx != nullptr) {
            reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
            return false;
        }
        return true;
    }
    if (proof_tx == nullptr) {
        reason = errors::QSAVE_PAIR_PROOF_TX_MISSING;
        return false;
    }
    const COutPoint carrier_outpoint{tx.GetHash(), static_cast<uint32_t>(tx.vout.size() - 1)};
    if (!HasPairProofTxShape(*proof_tx, carrier_outpoint, *profile.pair)) {
        reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
        return false;
    }
    std::vector<QSAVECarrier> carriers;
    if (!ReadPairWitnessCarriers(*proof_tx, profile.spend_magic, profile.consensus_limits, carriers, reason)) {
        return false;
    }
    QSAVEBundle bundle;
    if (!ParseAndValidateCarrier(carriers, profile, bundle, reason)) return false;
    bundle_out = std::move(bundle);
    return true;
}

//! The one place Phase A reads a bundle, whichever carrier the profile names.
bool ReadCarriedBundle(const CTransaction& tx,
                       const CTransaction* proof_tx,
                       const QSAVEProductionProfile& profile,
                       std::optional<QSAVEBundle>& bundle_out,
                       const char*& reason)
{
    switch (profile.carrier_kind) {
    case CarrierKind::OUTPUT_OP_RETURN:
        return ReadBundleFromOutputCarrier(tx, profile, bundle_out, reason);
    case CarrierKind::PAIRED_PROOF_TX:
        return ReadBundleFromPairedProofTx(tx, proof_tx, profile, bundle_out, reason);
    }
    reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
    return false;
}

bool CheckUniversalStructureAndCost(const CTransaction& tx,
                                    const CCoinsViewCache& view,
                                    int height,
                                    const DeploymentState& dep,
                                    const QSAVEProductionProfile& profile,
                                    TxValidationState& state,
                                    std::optional<PendingVerify>& job_out,
                                    int64_t& cost_out,
                                    const CTransaction* proof_tx,
                                    const ChainContext* chain)
{
    const char* reason = nullptr;
    const recovery::PoolState* const pool_state = chain != nullptr ? chain->pool_state : nullptr;
    // QSAVE integration (registered route): null when the caller gave no chain
    // state or no registry is in force; a bundle of the lane is then refused.
    const registered::LaneContext* const lane_ctx = (chain != nullptr && chain->lane.registry) ? &chain->lane : nullptr;

    // Template inputs first (recovery/template.h): a transaction that spends
    // one is a pool transaction, and what its carrier holds is recovery
    // records, never a spend bundle. Recognition needs the live view and the
    // transaction alone. The release rules apply from the OPTIONAL height, so a recovery
    // output cannot be spent without a release record in the optional window
    // either. Entry stays voluntary until the mandatory height. Before the
    // optional height (and on a chain that does not enforce) nothing is
    // recognised: that is the soft-fork property, documented, not fixed.
    //
    // The template has four kinds. A HELD output (RECOVERY, RESERVE) leaves
    // by an owner release or a release on evidence; a WAITING output
    // (PENDING, VETOED) by completion, by a veto, or, when the profile says
    // so, by the owner's release.
    std::vector<uint32_t> release_inputs;
    bool any_held = false;
    bool any_waiting = false;
    if ((dep.optional_active || dep.mandatory_active) && profile.recovery.has_value()) {
        const recovery::QSAVERecoveryProfile& template_profile = *profile.recovery;
        for (uint32_t i = 0; i < tx.vin.size(); ++i) {
            const Coin& coin = view.AccessCoin(tx.vin[i].prevout);
            if (coin.IsSpent()) continue;
            const CScript& spk = coin.out.scriptPubKey;
            if (spk.size() != 34 || spk[0] != OP_0 || spk[1] != 0x20) continue;
            const auto& stack = tx.vin[i].scriptWitness.stack;
            if (stack.empty()) continue;
            const std::optional<recovery::RecoveryScriptMetadata> template_meta =
                recovery::ParseRecoveryWitnessScript(stack.back(), template_profile);
            if (template_meta.has_value()) {
                release_inputs.push_back(i);
                const bool waiting = template_meta->kind == recovery::TemplateKind::PENDING ||
                                     template_meta->kind == recovery::TemplateKind::VETOED;
                (waiting ? any_waiting : any_held) = true;
            }
        }
    }
    const bool pool_tx_on_pair = !release_inputs.empty() && profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX;

    // The factor bundle, from whatever carries it. Everything below this call
    // sees only the parsed bundle. (Under the paired carrier a pool
    // transaction's proof transaction holds recovery records; it is read
    // through the record side of the carrier interface just below.)
    std::optional<QSAVEBundle> carried;
    if (!pool_tx_on_pair && !ReadCarriedBundle(tx, proof_tx, profile, carried, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }
    std::vector<recovery::RecoveryCarrierPayload> records;
    std::vector<uint32_t> record_vouts;
    if (pool_tx_on_pair) {
        recovery::CarriedRecords carried_records;
        if (!recovery::ReadCarriedRecords(tx, proof_tx, profile, carried_records, reason)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
        }
        records = std::move(carried_records.records);
        record_vouts = std::move(carried_records.record_vouts);
        // After the records, the proof transaction of a release
        // may hold the factor bundle of the release's fee-only inputs, in the
        // one canonical chunk form. What it may claim is decided in the
        // release rows below.
        if (!carried_records.bundle_items.empty()) {
            std::vector<QSAVECarrier> carriers;
            if (!ReadPairWitnessItems(carried_records.bundle_items, profile.spend_magic, profile.consensus_limits, carriers, reason)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
            }
            QSAVEBundle release_bundle;
            if (!ParseAndValidateCarrier(carriers, profile, release_bundle, reason)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
            }
            carried = std::move(release_bundle);
        }
    }
    const bool has_carrier = carried.has_value();
    const QSAVEBundle bundle = has_carrier ? std::move(*carried) : QSAVEBundle{};
    if (pool_tx_on_pair) {
        // read above
    } else if (profile.recovery.has_value() &&
               !recovery::ExtractRecoveryCarriers(tx, profile.recovery->recovery_magic, records,
                                                  record_vouts, reason)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, reason);
    }
    if (!pool_tx_on_pair) {
        // The record kind that exists only as witness data has no place in outputs.
        for (const recovery::RecoveryCarrierPayload& p : records) {
            if (p.kind == recovery::RecordKind::RELEASE_ARTIFACT) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::MALFORMED_QSAVE_RECOVERY_RECORD);
            }
        }
    }

    // Optional window (consensus from the optional
    // height). No input is yet REQUIRED to carry a factor, and recovery records
    // carry no consensus meaning before the mandatory height. A bundle that is
    // present is held to every rule of a normal spend for the inputs it
    // claims: the scope here is the claimed set, so nothing is "missing", and
    // every other structural, authorization, cost and proof rule applies.
    // A transaction that spends a recovery-template output is the exception:
    // it falls through to the template rows below,
    // which need a release (owner, evidence, veto or completion) exactly as
    // in the mandatory window.
    //
    // A transaction that carries an ENTRY record is the second exception.
    // From the optional height a wallet may
    // redirect a coin to recovery, and the release rules above already
    // recognise the output it makes. An entry record that was not checked
    // could name outputs that no release rule recognises, and the coin would
    // be stranded. So a transaction with an entry record falls through to the
    // rows of the mandatory window: the record is decoded, a factor carrier
    // beside it is refused, and the redirection is held to every entry rule.
    // A transaction that carries neither a bundle nor an entry record is
    // untouched, so entry stays voluntary below the mandatory height.
    const bool carries_entry_record = std::any_of(records.begin(), records.end(),
        [](const recovery::RecoveryCarrierPayload& p) { return p.kind == recovery::RecordKind::ENTRY; });
    if (!dep.mandatory_active && release_inputs.empty() && !carries_entry_record) {
        if (has_carrier) {
            std::vector<uint32_t> claimed;
            claimed.reserve(bundle.claims.size());
            for (const QSAVEClaim& claim : bundle.claims) {
                if (claim.input_index >= tx.vin.size()) {
                    return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                         errors::QSAVE_CLAIM_EXTRA);
                }
                claimed.push_back(claim.input_index);
            }
            // Coverage needs an ascending scope; an unsorted or repeated claim
            // list is caught by coverage itself against the sorted unique set.
            std::sort(claimed.begin(), claimed.end());
            claimed.erase(std::unique(claimed.begin(), claimed.end()), claimed.end());
            return FinishNormalSpendPipeline(tx, view, height, bundle, claimed, profile,
                                             state, job_out, cost_out, lane_ctx);
        }
        return true;
    }

    // Mandatory window. Enforcement without a recovery profile would leave a
    // factorless spend with no valid form at all. Startup refuses
    // that configuration (StartupCheckQSAVEProfile); consensus fails closed on
    // it as well rather than fall back to a second, narrower rule set.
    if (!profile.recovery.has_value()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_PROFILE_MISSING);
    }
    const recovery::QSAVERecoveryProfile& rec = *profile.recovery;

    // Release/cert record kinds without a recovery input are a kind mismatch.
    const recovery::RecoveryCarrierPayload* entry_payload = nullptr;
    bool has_release_record = false;
    bool has_claim_cert = false;
    bool has_veto_record = false;
    for (const recovery::RecoveryCarrierPayload& p : records) {
        if (p.kind == recovery::RecordKind::ENTRY) {
            entry_payload = &p;
        } else if (p.kind == recovery::RecordKind::RELEASE) {
            has_release_record = true;
        } else if (p.kind == recovery::RecordKind::CLAIM_CERT) {
            has_claim_cert = true;
        } else if (p.kind == recovery::RecordKind::VETO) {
            has_veto_record = true;
        }
        // Any non-ENTRY kind without a recovery input is a kind mismatch. (The
        // earlier form rejected only FINALITY_CERT here and let a stray
        // RELEASE or CLAIM_CERT record ride on an ordinary transaction.)
        if (p.kind != recovery::RecordKind::ENTRY && release_inputs.empty()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RECOVERY_RECORD);
        }
    }

    // Template-input dispatch rows. ONE table
    // (extended for the pool's control structure):
    //   any template input + ENTRY record                       -> reject
    //   held and waiting inputs in one transaction              -> reject
    //   any template input + RELEASE record                     -> owner branch
    //   held input    + CLAIM_CERT (+ POOL_AUTH)                -> release on evidence
    //   held input    + anything else, or no record             -> reject
    //   waiting input + VETO (+ POOL_AUTH)                      -> veto or confirmation
    //   waiting input + no record                               -> completion
    //   waiting input + anything else                           -> reject
    // A held output leaves recovery only through a release. An ENTRY
    // record never authorizes spending one: the owner branch is exit-only and
    // re-wrapping is a governance action carried by the governance branch's own
    // reserve output, never by an entry record. The former fall-through into
    // the entry rows let anyone holding nothing but the branch selector
    // ([0x01, script] satisfies the script's owner limb) re-wrap a recovery
    // output, resetting its height and re-binding it to a new identifier.
    //
    // There is no row for "classical signatures alone". A transaction that
    // satisfies a template script with every classical key and carries no
    // Profile S authorization matches no accepting row: the coin stays where
    // it is, on the same terms, which is all a cracked key can do to it.
    if (!release_inputs.empty()) {
        if (entry_payload != nullptr) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_REWRAP_FORBIDDEN);
        }
        if (any_held && any_waiting) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RELEASE_WITNESS, "held and waiting inputs together");
        }
        // Fee-only inputs in a release. A release by the owner (a RELEASE record) or by the pool (a
        // claim certificate on a held output) may hold, after its recovery
        // inputs, inputs that pay only the fee. They are exactly the inputs
        // the bundle in the proof transaction claims: every input that is not
        // a recovery input, and nothing else. Each is held to every rule of
        // an ordinary spend by the pipeline below, and Phase B verifies its
        // factor over the message of THIS transaction. So an input without a
        // valid factor of its own is never fee-only, and a release with such
        // an input has no valid form. A veto and a completion take no bundle.
        // Nothing here lets anyone release: the release rows still need the
        // owner's factor or the keyholders' signatures, which sign every
        // input through the exact-transaction digest.
        std::vector<uint32_t> release_fee_only;
        std::optional<PendingVerify> fee_only_job;
        if (has_carrier) {
            const bool takes_fee_only = has_release_record || (any_held && has_claim_cert);
            const size_t r = release_inputs.size();
            bool leading = takes_fee_only && profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX && r < tx.vin.size();
            for (size_t k = 0; leading && k < r; ++k) leading = release_inputs[k] == k;
            if (!leading) {
                // A bundle on a veto or a completion, a bundle with no input
                // left to claim, or a recovery input after another input.
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::MALFORMED_QSAVE_RELEASE_WITNESS, "fee-only inputs follow the recovery inputs of a release");
            }
            for (const QSAVEClaim& claim : bundle.claims) release_fee_only.push_back(claim.input_index);
            std::sort(release_fee_only.begin(), release_fee_only.end());
            release_fee_only.erase(std::unique(release_fee_only.begin(), release_fee_only.end()), release_fee_only.end());
            // The claimed set is every input after the recovery inputs.
            bool exact = release_fee_only.size() == tx.vin.size() - r;
            for (size_t k = 0; exact && k < release_fee_only.size(); ++k) exact = release_fee_only[k] == r + k;
            if (!exact) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::MALFORMED_QSAVE_RELEASE_WITNESS, "the bundle claims exactly the inputs after the recovery inputs");
            }
            // Each is an input a factor is for (not a keyless anchor, not a
            // native path): as in an ordinary spend, a claim names an
            // in-scope input.
            for (uint32_t i : release_fee_only) {
                const Coin& coin = view.AccessCoin(tx.vin[i].prevout);
                if (coin.IsSpent() ||
                    recovery::ClassifyRecoveryInput(rec, coin.out, tx.vin[i]) != recovery::RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED) {
                    return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_CLAIM_EXTRA);
                }
            }
            if (!FinishNormalSpendPipeline(tx, view, height, bundle, release_fee_only, profile,
                                           state, fee_only_job, cost_out, lane_ctx)) {
                return false;
            }
        }
        std::optional<recovery::PendingRecovery> pending;
        if (has_release_record) {
            if (!recovery::CheckRecoveryReleaseStructure(tx, view, height, profile,
                                                         release_inputs, records, record_vouts,
                                                         state, pending, cost_out, proof_tx,
                                                         chain != nullptr ? &chain->lane : nullptr,
                                                         release_fee_only.size())) {
                return false;
            }
        } else if (any_held) {
            if (!has_claim_cert) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_RELEASE_RECORD_MISSING);
            }
            if (!recovery::CheckRecoveryGovernanceRelease(tx, view, height, profile,
                                                          release_inputs, records, record_vouts,
                                                          state, pending, cost_out, proof_tx, pool_state,
                                                          release_fee_only.size())) {
                return false;
            }
        } else if (has_veto_record) {
            if (!recovery::CheckPoolVeto(tx, view, height, profile, release_inputs, records,
                                         record_vouts, state, pending, cost_out, proof_tx)) {
                return false;
            }
        } else if (records.empty()) {
            if (!recovery::CheckPoolCompletion(tx, view, height, profile, release_inputs,
                                               state, pending, cost_out, pool_state)) {
                return false;
            }
        } else {
            // A certificate or a lone authorization on a waiting output.
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RECOVERY_RECORD);
        }
        if (cost_out > profile.consensus_limits.max_verify_cost_per_tx) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_CONSENSUS_COST_EXCEEDED);
        }
        if (fee_only_job.has_value()) {
            // One job with both parts. Phase B verifies the fee-only
            // inputs' factors, then the release.
            fee_only_job->recovery_items = std::move(pending);
            job_out = std::move(fee_only_job);
            return true;
        }
        PendingVerify job;
        job.spent_by_input = SnapshotAllSpentOutputs(tx, view);
        SnapshotHeightsAndCoinbase(tx, view, height, job.spent_heights, job.spent_coinbase);
        job.recovery_items = std::move(pending);
        job.has_normal_qsave_job = false;
        job_out = std::move(job);
        return true;
    }

    // Universal in-scope selection: every input classified
    // UNMIGRATED_TWO_FACTOR_REQUIRED under the recovery profile — bare,
    // unknown and future shapes included; only exact registered PQ-native
    // paths are outside enforcement.
    std::vector<uint32_t> universal_scope;
    for (uint32_t i = 0; i < tx.vin.size(); ++i) {
        const Coin& coin = view.AccessCoin(tx.vin[i].prevout);
        if (coin.IsSpent()) continue;
        if (recovery::ClassifyRecoveryInput(rec, coin.out, tx.vin[i]) ==
            recovery::RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED) {
            universal_scope.push_back(i);
        }
    }

    std::optional<recovery::RecoveryRecord> entry_record;
    if (entry_payload != nullptr) {
        entry_record = recovery::DecodeEntryRecord(entry_payload->payload);
        if (!entry_record.has_value()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::MALFORMED_QSAVE_RECOVERY_RECORD);
        }
    }

    // The four no-recovery-input dispatch rows:
    //   no bundle, no entry record -> valid only if no input is in scope
    //   bundle, no entry record    -> normal spend, a claim for EVERY in-scope input
    //   bundle and entry record    -> redirection with fee-only inputs (paired carrier), else reject
    //   entry record, no bundle    -> protective redirection
    // A transaction pays spender-selected outputs (a normal spend) or it is
    // a redirection, never both. Removing or corrupting a factor therefore
    // leaves spender-selected outputs with no valid form (rows 1 and 2), and
    // it can not turn into a redirection, which needs different outputs and
    // a record that binds them. One factorless in-scope input fails row 2's
    // coverage, so a mixed transaction has only the redirection forms: row 4,
    // everything to recovery; or row 3, where the inputs that do carry
    // a factor pay only the fee and every factorless input goes to recovery.
    // In neither does any output go where the spender chooses.
    if (!has_carrier && !entry_record.has_value()) {
        if (universal_scope.empty()) return true;
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_RECORD_MISSING);
    }
    if (has_carrier && !entry_record.has_value()) {
        return FinishNormalSpendPipeline(tx, view, height, bundle, universal_scope,
                                         profile, state, job_out, cost_out, lane_ctx);
    }
    // Row 3: fee-only inputs. A
    // redirection may hold, beside its factorless inputs, inputs that carry a
    // valid second factor and pay only the fee. They are the inputs the
    // bundle claims, and nothing else makes an input fee-only. Each is held
    // to every rule of an ordinary spend: the pipeline below runs over
    // exactly that set, and Phase B verifies each factor over the message of
    // this transaction (its txid, under the pair). So an input without a
    // valid factor of its own is never fee-only: it is factorless, and the
    // redirection check gives it its own recovery output and its capped
    // share of the fee, or the transaction is invalid. Built for the paired
    // proof transaction only; under the OP_RETURN carrier the row is refused
    // as it was (the spend carriers are outputs, which a redirection has no
    // place for).
    std::vector<uint32_t> fee_only;
    if (has_carrier) {
        if (profile.carrier_kind != CarrierKind::PAIRED_PROOF_TX || !profile.pair.has_value()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_BUNDLE_INVALID);
        }
        fee_only.reserve(bundle.claims.size());
        for (const QSAVEClaim& claim : bundle.claims) {
            if (claim.input_index >= tx.vin.size()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_CLAIM_EXTRA);
            }
            fee_only.push_back(claim.input_index);
        }
        // Ascending and unique for the redirection check; a repeated or
        // unsorted claim list is refused by coverage in the pipeline, against
        // this set.
        std::sort(fee_only.begin(), fee_only.end());
        fee_only.erase(std::unique(fee_only.begin(), fee_only.end()), fee_only.end());
        // A claim names an in-scope input or it is one claim too many, as in
        // an ordinary spend.
        for (uint32_t i : fee_only) {
            if (!std::binary_search(universal_scope.begin(), universal_scope.end(), i)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_CLAIM_EXTRA);
            }
        }
        // With no factorless input left there is nothing to redirect: a
        // normal spend does not carry an entry record.
        if (fee_only.empty() || fee_only.size() == tx.vin.size()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_BUNDLE_INVALID);
        }
        if (!FinishNormalSpendPipeline(tx, view, height, bundle, fee_only, profile,
                                       state, job_out, cost_out, lane_ctx)) {
            job_out.reset();
            return false;
        }
    }
    if (!recovery::CheckProtectiveRedirection(tx, view, profile, *entry_record,
                                              record_vouts, state, cost_out,
                                              fee_only, /*pair_carrier_last=*/has_carrier)) {
        job_out.reset();
        return false;
    }
    if (cost_out > profile.consensus_limits.max_verify_cost_per_tx) {
        job_out.reset();
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_CONSENSUS_COST_EXCEEDED);
    }
    return true;
}

} // namespace

// =====================================================================
// PHASE A — structural + cost.
// =====================================================================

bool CheckQSAVEStructureAndCost(const CTransaction& tx,
                                const CCoinsViewCache& view,
                                int height,
                                const DeploymentState& dep,
                                const QSAVEProductionProfile& profile,
                                TxValidationState& state,
                                std::optional<PendingVerify>& job_out,
                                int64_t& cost_out,
                                const CTransaction* proof_tx,
                                const ChainContext* chain)
{
    cost_out = 0;
    job_out = std::nullopt;

    // Step 1: pre-optional — QSAVE has no spend semantics; nothing to do.
    if (!dep.optional_active) {
        return true;
    }

    // One state machine for every profile. `height`
    // is the candidate height the caller resolved dep against; it
    // normalizes mempool-parent coin heights.
    return CheckUniversalStructureAndCost(tx, view, height, dep, profile, state, job_out, cost_out, proof_tx, chain);
}

bool CheckQSAVEBlockCost(int64_t block_cost,
                         const QSAVEProductionProfile& profile,
                         BlockValidationState& state)
{
    if (block_cost > profile.consensus_limits.max_verify_cost_per_block) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             errors::QSAVE_CONSENSUS_COST_EXCEEDED, "too much QSAVE verify cost");
    }
    return true;
}

bool CheckQSAVEPolicyCost(int64_t cost,
                          const QSAVEProductionProfile& profile,
                          TxValidationState& state)
{
    if (cost > profile.policy_limits.max_verify_cost_per_tx) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             errors::QSAVE_POLICY_COST_EXCEEDED,
                             "QSAVE verify cost above the per-transaction policy ceiling");
    }
    return true;
}

// =====================================================================
// PHASE B — proof verification. Never reads the live view.
// =====================================================================

//! QSAVE protective recovery: Phase-B route-proof verification for a recovery job, from the
//! Phase-A snapshot alone (never the live view).
static bool VerifyRecoveryItems(const PendingVerify& job,
                                const CTransaction& tx,
                                const recovery::QSAVERecoveryProfile& recovery_profile,
                                TxValidationState& state)
{
    const recovery::PendingRecovery& pending = *job.recovery_items;
    if (pending.items.empty()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_PROOF_INVALID);
    }

    // Pool actions (a release on evidence, a veto, a completion). The
    // classical signatures are enforced by the script interpreter as the first
    // lock; this is the second: Profile S signatures from exactly the holders
    // whose classical signatures are in the witness (recovery/pool.h).
    if (pending.governance) {
        return recovery::VerifyPoolAction(pending, tx, job.spent_by_input, recovery_profile, state);
    }

    // Dispatch on the profile's verifier id, snapshotted by Phase A.
    const recovery::IRecoveryProofVerifier* verifier =
        recovery::GetRecoveryProofVerifier(pending.verifier_id);
    if (verifier == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RELEASE_ROUTE_UNKNOWN);
    }
    // One proof over verify_message (per-item when single, the ordered
    // item-list aggregate when aggregated — substitution/omission/reorder all
    // change it, so a stale or forged aggregate proof releases nothing). The
    // verifier sees the frozen RecoveryProofInputs, built from the snapshot.
    if (!verifier->Verify(recovery::BuildRecoveryProofInputs(pending))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RELEASE_PROOF_INVALID);
    }
    return true;
}

//! Phase B itself. May throw; VerifyQSAVEProofs below is the only caller.
static bool VerifyQSAVEProofsMayThrow(const PendingVerify& job,
                                      const CTransaction& tx,
                                      const QSAVEProductionProfile& profile,
                                      const IQSAVEVerifierRegistry& verifiers,
                                      TxValidationState& state)
{
    // QSAVE protective recovery (normal-job discriminator): a recovery-only job must
    // never parse the default-constructed bundle as a normal spend job; a job
    // with neither component is an upstream programming error — fail closed.
    if (!job.has_normal_qsave_job) {
        if (!job.recovery_items.has_value() || !profile.recovery.has_value()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_PROOF_INVALID);
        }
        return VerifyRecoveryItems(job, tx, *profile.recovery, state);
    }

    const QSAVEBundle& bundle = job.bundle;

    const ProofSystemProfile* ps = profile.FindProofSystem(bundle.proof_system_id);
    if (ps == nullptr) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_UNKNOWN_PROFILE_VALUE);
    }

    // Step 1: build the normalized transaction view (blanks scriptSig/witness,
    // substitutes carrier headers). Uses the live tx only for structure; spent
    // amounts/scriptPubKeys come from the Phase-A snapshot below.
    const QSAVETransactionView tx_view = BuildQSAVETransactionView(
        tx, bundle.proof_system_id, bundle.activation_id, bundle.binding_header,
        bundle.transport_header, profile.spend_magic);

    // Step 2: per-claim qsave_messages from the snapshot (never the live
    // view). ComputeQSAVEMessages expects one CTxOut per transaction input in
    // input order. The QSAVE protocol specification, "Shared Transaction Hashes" (hash_amounts /
    // hash_scriptpubkeys / hash_prevouts / hash_sequences) cover
    // ALL spent outputs, not only the in-scope subset, so we use the Phase-A
    // job.spent_by_input snapshot (one CTxOut per tx.vin, in vin order, captured
    // for every input). The earlier in-scope-only rebuild produced default
    // CTxOuts (nValue=-1, empty spk) for non-in-scope inputs, diverging from the
    // signer/prover's message for any mixed-input transaction. (QSAVE: fix.)
    const std::vector<CTxOut>& spent_by_input = job.spent_by_input; // QSAVE

    const std::vector<uint256> messages = ComputeQSAVEMessages(
        tx_view, tx, spent_by_input, job.claims,
        ConsensusDomain(profile.network_id, profile.activation_id,
                        profile.canonical_encoding_id, profile.carrier_format_id,
                        profile.cost_table_id),
        profile.network_id, profile.activation_id, bundle.version,
        bundle.proof_system_id, bundle.aggregation_mode,
        SpendTxidBindingForCarrier(profile.carrier_kind)); // the txid, under the pair

    // Step 3: script-witness cross-check (uses the live witness in `tx` + the
    // Phase-A snapshot for prevout data). Sets state on mismatch.
    if (!ValidateScriptWitnessCrossCheck(job.claims, tx, job.spent_outputs, state)) {
        return false;
    }

    // Step 4: verify each aggregate proof via the registry (the only place a
    // verifier is invoked). messages are addressed by claim index, which equals
    // the descriptor's [first_claim_index, first_claim_index+claim_count) range.
    // QSAVE integration (registered route): a bundle of the registered lane is
    // not handed to an IQSAVEVerifier. Its factors are checked below by
    // CheckRegisteredInput (registered/lane.h), which needs what that
    // interface does not carry: the anchor Phase A read and the spend height.
    // A lane bundle without its Phase-A snapshot fails closed.
    const bool registered_lane = ps->proof_system_id == registered::REGISTERED_LANE_PROOF_SYSTEM_ID;
    if (registered_lane != job.registered_lane.has_value()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_REGISTERED_FACTOR_INVALID,
                             "registered lane: Phase A snapshot and proof system disagree");
    }
    const IQSAVEVerifier* verifier = registered_lane ? nullptr : verifiers.GetQSAVEVerifier(ps->verifier_id);
    if (verifier == nullptr && !registered_lane) {
        // Fail closed: an unresolved verifier_id (e.g. production verifier off
        // regtest) is treated as an unknown profile value.
        return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_UNKNOWN_PROFILE_VALUE);
    }

    for (const QSAVEProofDescriptor& desc : bundle.proof_descriptors) {
        if (desc.proof_payload_index >= bundle.proofs.size()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::MALFORMED_QSAVE_BUNDLE);
        }
        // Guard the descriptor range against the messages vector (Phase A
        // already validated coverage, but Phase B must not read out of bounds).
        if (desc.first_claim_index > messages.size() ||
            desc.claim_count > messages.size() - desc.first_claim_index) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::MALFORMED_QSAVE_BUNDLE);
        }
        // The same range must be a valid slice of bundle.claims (coverage in Phase
        // A guarantees this; re-guard before slicing for the descriptor-scoped
        // claims_root recompute below).
        if (desc.first_claim_index > bundle.claims.size() || // QSAVE
            desc.claim_count > bundle.claims.size() - desc.first_claim_index) { // QSAVE
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::MALFORMED_QSAVE_BUNDLE); // QSAVE
        } // QSAVE

        // QSAVE: bind ALL three descriptor-scoped roots to the actual
        // claims/messages (the QSAVE protocol specification, "Proof Public Inputs Hash"). The
        // descriptor carries an attacker-supplied claims_root / qsave_messages_root
        // / proof_public_inputs_hash; consensus MUST recompute each over the
        // descriptor's contiguous [first_claim_index, first_claim_index+claim_count)
        // range (in bundle.claims order) and reject a mismatch, otherwise these
        // committed roots are inert. Now that the wire-serialized script_matching
        // (folded into ClaimsRoot via QSAVEClaim, bundle.h:133/143) and the
        // descriptor-scoped DirectAuthorizationPublicInputsRoot()/
        // DirectStarkAuthorizationProofsRoot() helpers exist, the full PPIH is
        // consensus-recomputable from on-wire data and is bound here.
        const std::vector<QSAVEClaim> claims_subrange( // QSAVE
            bundle.claims.begin() + desc.first_claim_index, // QSAVE
            bundle.claims.begin() + desc.first_claim_index + desc.claim_count); // QSAVE
        const uint256 cr = ClaimsRoot(claims_subrange); // QSAVE
        if (cr != desc.claims_root) { // QSAVE
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::MALFORMED_QSAVE_BUNDLE); // QSAVE
        } // QSAVE
        const std::vector<uint256> messages_subrange( // QSAVE
            messages.begin() + desc.first_claim_index, // QSAVE
            messages.begin() + desc.first_claim_index + desc.claim_count); // QSAVE
        const uint256 mr = QsaveMessagesRoot(messages_subrange); // QSAVE
        if (mr != desc.qsave_messages_root) { // QSAVE
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::MALFORMED_QSAVE_BUNDLE); // QSAVE
        } // QSAVE

        // QSAVE (#PPIH): recompute proof_public_inputs_hash over the descriptor's
        // claim/message subrange and the v1 direct-STARK fixed roots, then bind it
        // (the QSAVE protocol specification, "Proof Public Inputs Hash"). authorization_proofs_root
        // is the fixed empty-list value for the v1 direct-STARK family
        // (DirectStarkAuthorizationProofsRoot); direct_authorization_public_inputs_root
        // is the descriptor-scoped DirectAuthorizationPublicInputsRoot over the claim
        // subrange (which now includes wire script_matching). A mismatch means the
        // descriptor's committed PPIH disagrees with the actual public inputs ->
        // reject so the aggregate STARK (which binds to this PPIH) cannot be fed a
        // tampered descriptor.
        const uint256 dar = DirectAuthorizationPublicInputsRoot(claims_subrange); // QSAVE
        const uint256 apr = DirectStarkAuthorizationProofsRoot(); // QSAVE
        const uint256 ppih = ProofPublicInputsHash( // QSAVE
            profile.network_id, bundle.activation_id, bundle.proof_system_id, // QSAVE
            desc.verifier_id, desc.proof_shape_id, desc.aggregation_mode, // QSAVE
            desc.first_claim_index, desc.claim_count, cr, mr, apr, dar); // QSAVE
        if (ppih != desc.proof_public_inputs_hash) { // QSAVE
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::MALFORMED_QSAVE_BUNDLE); // QSAVE
        } // QSAVE

        // QSAVE integration (registered route): the factor for this claim. The
        // signed message is the base rule's per-input transaction message for
        // the claim (messages[k]), the same value the descriptor's
        // qsave_messages_root and proof_public_inputs_hash were just checked
        // against. PRESENT or the transaction is invalid.
        if (registered_lane) {
            const uint32_t k = desc.first_claim_index;
            if (desc.claim_count != 1 || k >= job.spent_outputs.size() || k >= messages.size()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_REGISTERED_FACTOR_INVALID,
                                     "registered lane: a descriptor must cover exactly one claim");
            }
            std::string lane_debug;
            if (!registered::VerifyLaneClaim(*job.registered_lane, bundle, tx, k, job.spent_outputs[k], messages[k], lane_debug, &spent_by_input)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_REGISTERED_FACTOR_INVALID, lane_debug);
            }
            continue;
        }

        QSAVEProofVerifyInputs inputs;
        inputs.descriptor = &desc;
        inputs.proof_bytes = &bundle.proofs[desc.proof_payload_index];
        inputs.messages.assign(messages.begin() + desc.first_claim_index,
                               messages.begin() + desc.first_claim_index + desc.claim_count);
        inputs.proof_system_id = bundle.proof_system_id;
        inputs.activation_id = bundle.activation_id;
        inputs.network_id = profile.network_id;
        // QSAVE: bind the verifier to the consensus-recomputed proof_public_inputs_hash
        // (the full public-input commitment). The STARK adapter derives its proof
        // binding from this value, so any claim/message/script-matching tamper —
        // already rejected above by the ppih equality check — would also break the
        // STARK binding. Set from the `ppih` recomputed for this descriptor above.
        inputs.proof_public_inputs_hash = ppih; // QSAVE

        // QSAVE: supply the SPENT prevout scriptPubKeys + amounts for this
        // descriptor's claims (claim order). job.spent_outputs[k] is the spent
        // CTxOut for claim k (aligned 1:1 with job.claims / in-scope order). A
        // STARK verifier requires proof.spk_data/amounts == these, binding the
        // proof's secret to the UTXO being authorized (authorization gap fix).
        for (uint32_t k = desc.first_claim_index;
             k < desc.first_claim_index + desc.claim_count && k < job.spent_outputs.size(); ++k) { // QSAVE
            const CTxOut& sp = job.spent_outputs[k]; // QSAVE
            // QSAVE: the spent amount comes from the Phase-A UTXO
            // snapshot (already MoneyRange-valid when the coin was created), but the
            // STARK feeds it into the field as a scalar; re-assert MoneyRange here so
            // any upstream corruption fails CLOSED rather than reducing an
            // out-of-range nValue mod p into a different field element.
            if (!MoneyRange(sp.nValue)) { // QSAVE
                return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_PROOF_INVALID); // QSAVE
            } // QSAVE
            inputs.spent_scriptpubkeys.emplace_back(sp.scriptPubKey.begin(), sp.scriptPubKey.end()); // QSAVE
            inputs.spent_amounts.push_back(sp.nValue); // QSAVE
        } // QSAVE
        // QSAVE: the per-claim commitment_id (the consensus authorization commitment,
        // committed by claims_root -> ppih). A STARK verifier requires the proof's
        // Cx == commitment_id, so the prover cannot substitute an arbitrary secret/Cx
        // over the victim's scriptPubKey.
        // For a seed lane this is the Cx the SPENDER names in the claim. The
        // node compares it with no registration and has no expected
        // commitment of its own. There is no
        // registered-commitment rule; the seed proof
        // stands alone, showing that one seed gives both that Cx and the key
        // of the spent script.
        for (uint32_t k = desc.first_claim_index;
             k < desc.first_claim_index + desc.claim_count && k < job.claims.size(); ++k) { // QSAVE
            inputs.expected_commitments.push_back(job.claims[k].commitment_id); // QSAVE
            inputs.auth_modes.push_back(static_cast<int>(job.claims[k].auth_mode)); // QSAVE: for fail-closed HD/account-root gate
        } // QSAVE

        if (!verifier->Verify(inputs)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_PROOF_INVALID);
        }
    }

    // QSAVE protective recovery: a job carrying BOTH components (reserved for
    // future voluntary-entry shapes) verifies its recovery items after the
    // normal pipeline succeeded.
    if (job.recovery_items.has_value()) {
        if (!profile.recovery.has_value()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, errors::QSAVE_PROOF_INVALID);
        }
        return VerifyRecoveryItems(job, tx, *profile.recovery, state);
    }

    return true;
}

bool VerifyQSAVEProofs(const PendingVerify& job,
                       const CTransaction& tx,
                       const QSAVEProductionProfile& profile,
                       const IQSAVEVerifierRegistry& verifiers,
                       TxValidationState& state,
                       bool* resource_failure) noexcept
{
    if (resource_failure != nullptr) *resource_failure = false;
    // The refusals below build a state from string literals and what(); if
    // even that throws, the function ends without a verdict (false, and
    // resource_failure set) rather than let the exception out.
    const auto refuse = [&](TxValidationResult result, const char* reason, const char* what, bool resources) noexcept {
        if (resources && resource_failure != nullptr) *resource_failure = true;
        try {
            state = TxValidationState{};
            state.Invalid(result, reason, what);
        } catch (...) {
            if (resource_failure != nullptr) *resource_failure = true;
        }
        return false;
    };
    try {
        return VerifyQSAVEProofsMayThrow(job, tx, profile, verifiers, state);
    } catch (const std::ios_base::failure& e) {
        // A failed read of the proof or the bundle. (It derives from
        // std::system_error, so it is caught before the resource cases.)
        return refuse(TxValidationResult::TX_CONSENSUS, errors::QSAVE_PROOF_VERIFIER_EXCEPTION, e.what(), /*resources=*/false);
    } catch (const std::logic_error& e) {
        return refuse(TxValidationResult::TX_CONSENSUS, errors::QSAVE_PROOF_VERIFIER_EXCEPTION, e.what(), /*resources=*/false);
    } catch (const std::exception& e) {
        return refuse(TxValidationResult::TX_MEMPOOL_POLICY, errors::QSAVE_PROOF_VERIFIER_RESOURCES, e.what(), /*resources=*/true);
    } catch (...) {
        return refuse(TxValidationResult::TX_MEMPOOL_POLICY, errors::QSAVE_PROOF_VERIFIER_RESOURCES, "unknown exception", /*resources=*/true);
    }
}

} // namespace QSAVE
