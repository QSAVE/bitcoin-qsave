// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: pluggable, fail-closed aggregate-proof verifier interface and registry
// IQSAVEVerifier abstracts the proof verification slot of a proof system.
// The concrete verifiers are the unified seed-proof verifier
// (consensus/qsave/seedproof/seedproof_adapter.h) and the registered lane's
// guard (consensus/qsave/registered/lane.h).
// Only the interface + registry are defined here. A verifier_id that
// does not resolve to a registered verifier is fatal (qsave-unknown-profile-
// value) on any non-regtest chain. The registry is keyed by verifier_id and is
// fail-closed: GetQSAVEVerifier returns nullptr for unknown ids.

#ifndef BITCOIN_CONSENSUS_QSAVE_VERIFIER_IFACE_H
#define BITCOIN_CONSENSUS_QSAVE_VERIFIER_IFACE_H

#include <consensus/qsave/bundle.h>
#include <uint256.h>

#include <cstdint>
#include <vector>

namespace QSAVE {

//! Inputs handed to the verifier for a single proof descriptor. The verifier
//! never receives the live transaction or the UTXO view: Phase B has already
//! reduced everything to public-input commitments and the per-claim messages
//! This keeps the verifier a pure function of public data.
struct QSAVEProofVerifyInputs {
    const QSAVEProofDescriptor* descriptor{nullptr}; //!< the descriptor being verified
    const std::vector<unsigned char>* proof_bytes{nullptr}; //!< bundle.proofs[descriptor->proof_payload_index]
    //! Per-claim qsave_message values for this descriptor's contiguous range,
    //! in claim order (==[first_claim_index, first_claim_index+claim_count)).
    std::vector<uint256> messages;
    // QSAVE: the descriptor-scoped the QSAVE protocol specification proof_public_inputs_hash (TaggedHash
    // QSAVE: "QSAVE/v1/proof-public-inputs" over network_id, activation_id,
    // QSAVE: proof_system_id, verifier_id, proof_shape_id, aggregation_mode,
    // QSAVE: first_claim_index, claim_count, claims_root, qsave_messages_root,
    // QSAVE: authorization_proofs_root, direct_authorization_public_inputs_root)
    // QSAVE: that Phase B recomputed for this descriptor. A real verifier binds
    // QSAVE: its proof to THIS value, so any claim/message/script-matching
    // QSAVE: tamper yields a different hash and the proof is rejected.
    uint256 proof_public_inputs_hash; // QSAVE: set by consensus-binding agent, read by stark-rebind agent
    uint16_t proof_system_id{0};
    uint256 activation_id;
    uint256 network_id;
    //! QSAVE: the SPENT prevout scriptPubKeys and amounts for this descriptor's
    //! claims, in claim order (one per claim in [first_claim_index, +claim_count)).
    //! These are the actual UTXOs being spent (from the Phase-A snapshot). A STARK
    //! verifier requires the proof's spk_data/amounts to equal these, binding the
    //! proof's secret to the UTXO being authorized (closes the authorization gap):
    //! an attacker's own secret derives keys that commit to DIFFERENT scriptPubKeys
    //! and cannot satisfy the AIR for a victim's UTXO.
    std::vector<std::vector<unsigned char>> spent_scriptpubkeys; // QSAVE
    std::vector<int64_t> spent_amounts;                          // QSAVE
    //! QSAVE: the per-claim commitment_id values for this descriptor's claims, in
    //! claim order. This is the consensus-visible authorization commitment (on the
    //! wire in the claim, committed by claims_root -> proof_public_inputs_hash). A
    //! STARK verifier requires the proof's Cx (the secret's Poseidon commitment) to
    //! EQUAL this, so the prover cannot substitute their own Cx: the proof must be
    //! for the exact commitment the bundle named for this UTXO. (This removes the
    //! arbitrary-secret-over-victim-spk residual; the deeper
    //! "commitment_id descends from the protected BIP32/account root" binding is a
    //! further AIR/root-derivation circuit — see qsave_stark_adapter.cpp.)
    std::vector<uint256> expected_commitments; // QSAVE
    //! QSAVE: the per-claim auth_mode for this descriptor's claims, in claim order.
    //! The STARK verifier FAILS CLOSED for HD_WALLET_ROOT / ACCOUNT_ROOT claims:
    //! their soundness requires proving that commitment_id descends from the
    //! protected BIP32/account ROOT controlling the spent UTXO (the QSAVE protocol specification HD/account
    //! root-derivation relation), which the current AIR does NOT prove. Without it,
    //! a spender can set commitment_id == their own Cx for a victim UTXO and pass
    //! every check (the root-derivation gap) — the second factor would
    //! add no security. Until the root-derivation circuit exists, only
    //! SCRIPT_POLICY_ROOT (whose authorization is the on-wire script_matching +
    //! spk_data binding) is accepted by the STARK verifier.
    std::vector<int> auth_modes; // QSAVE: AuthMode underlying values, claim order
};

//! Abstract aggregate-proof verifier. Implementations are stateless and
//! deterministic. All methods are const so a single instance can be shared.
class IQSAVEVerifier
{
public:
    virtual ~IQSAVEVerifier() = default;

    //! Verify the aggregate proof for one descriptor against its public inputs.
    //! Returns true iff the proof is valid. Must be deterministic and must fail
    //! closed on any malformed/wrong-length payload (callers also pre-check
    //! length via ExpectedProofLength).
    virtual bool Verify(const QSAVEProofVerifyInputs& inputs) const = 0;

    //! Deterministic expected serialized proof length for a descriptor with the
    //! given parameters (the QSAVE protocol specification Transport Header "expected_proof_length"): a pure
    //! function of (verifier_id, proof_shape_id, aggregation_mode, claim_count).
    //! NOTE: the CONSENSUS length pre-check (verify.cpp
    //! ValidateExpectedProofLengths) consults the PROFILE's `ps.expected_proof_
    //! length` function pointer, not this method; this is the per-verifier
    //! equivalent kept for verifiers that pin a fixed length (the STARK returns 0
    //! = variable-length). It is not currently invoked on the consensus path.
    virtual uint64_t ExpectedProofLength(const uint256& verifier_id,
                                        const uint256& proof_shape_id,
                                        AggregationMode aggregation_mode,
                                        uint32_t claim_count) const = 0;

    //! The AuthMode values this verifier can actually prove sound.
    //! StartupCheckQSAVEProfile cross-checks the profile's declared
    //! direct_auth_modes against this set when a real mandatory height is pinned,
    //! so a profile cannot enable mandatory enforcement for an auth mode the
    //! pinned verifier cannot satisfy (no spend of that class could then
    //! present the factor). Implementations MUST advertise only modes they
    //! truly verify.
    virtual std::vector<AuthMode> SupportedAuthModes() const = 0;
};

//! Registry of verifiers keyed by verifier_id.
class IQSAVEVerifierRegistry
{
public:
    virtual ~IQSAVEVerifierRegistry() = default;

    //! Return the verifier for `verifier_id`, or nullptr if none is registered
    //! (fail closed -> caller maps to qsave-unknown-profile-value).
    virtual const IQSAVEVerifier* GetQSAVEVerifier(const uint256& verifier_id) const = 0;
};

//! Process-wide registry accessor. The registry is fail-closed by default
//! (empty): no verifier is registered unless RegisterQSAVEVerifier is called.
IQSAVEVerifierRegistry& GetGlobalQSAVEVerifierRegistry();

//! Register a verifier under `verifier_id` in the global registry. Ownership is
//! caller-managed; the pointer must outlive the registry's use (verifiers are
//! typically static singletons). Re-registering the same id replaces it. Used
//! at startup by the registered lane's guard and the unified seed-proof
//! verifier (init.cpp), and by unit tests for their doubles.
void RegisterQSAVEVerifier(const uint256& verifier_id, const IQSAVEVerifier* verifier);

//! Convenience lookup against the global registry.
const IQSAVEVerifier* GetQSAVEVerifier(const uint256& verifier_id);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_VERIFIER_IFACE_H
