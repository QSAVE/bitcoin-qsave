// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: the recovery proof interface and its verifier
// registry.
//
// One interface serves every owner-release proof. Consensus fills a
// RecoveryProofInputs from the transaction and the Phase-A snapshot and hands
// it to the verifier registered under the VERIFIER ID that the recovery
// profile pins for the route named by the release record. The route rule id
// stays in the profile as the identity of the rule; it selects nothing at
// run time. Changing the profile's verifier id changes the verifier called.
//
// The registry is populated only by explicit single-threaded startup
// registration (init.cpp: the registered route's release verifier, the
// seed-proof release verifier and the verifier that refuses every release;
// unit tests register their own doubles). Lookup of an unknown id
// returns nullptr and the caller rejects with qsave-release-route-unknown
// (fail closed). A failed proof invalidates only the transaction that
// carried it; there is no in-transaction fallback to another route.
//
// INTERFACE FREEZE. RecoveryProofInputs and IRecoveryProofVerifier are the
// frozen boundary between the recovery rules and a proof verifier. A change
// to either is a change to RECOVERY_PROOF_INTERFACE_VERSION and to every
// verifier behind it.

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_ROUTES_ROUTE_IFACE_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_ROUTES_ROUTE_IFACE_H

#include <consensus/qsave/recovery/source.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE {

class IQSAVEVerifier;

namespace recovery {

inline constexpr uint32_t RECOVERY_PROOF_INTERFACE_VERSION = 1;

//! One release item as a proof verifier sees it. Everything here was either
//! recomputed by Phase A against the spent recovery script or read from the
//! transaction itself; nothing is taken on the prover's word.
struct RecoveryProofItem {
    //! The recovery output this item releases, and its value.
    COutPoint spent_outpoint;
    int64_t spent_amount{0};
    //! From the SPENT recovery script.
    uint256 recovery_id;
    uint256 source_set_hash;
    //! The item's source descriptors: the outputs that were redirected into
    //! this recovery output. Phase A checked that they hash to
    //! source_set_hash and that they reproduce recovery_id.
    std::vector<SourceDescriptor> sources;
    //! The commitment the proof must open, when the node knows one for this
    //! item. NULL means the node holds no expected commitment. The one
    //! source of one is the registered route: for a release through its
    //! verifier, release.cpp takes the commitment of the anchored record at
    //! the head of the artifact. A verifier that needs the value must reject
    //! NULL. The seed-proof route has none.
    uint256 expected_commitment;
    //! The item's destination output, exactly as in the transaction.
    std::vector<unsigned char> destination_spk;
    int64_t destination_amount{0};
    //! The per-item release message (release.h ComputeReleaseMessage). It
    //! commits to tx_digest below.
    uint256 item_message;
};

//! Everything a recovery proof verifier sees for one release transaction.
struct RecoveryProofInputs {
    uint32_t interface_version{RECOVERY_PROOF_INTERFACE_VERSION};
    uint256 network_id;
    uint256 activation_id;
    uint256 recovery_profile_id;
    uint256 recovery_policy_id;
    uint8_t route_number{0};
    uint256 route_rule_id;
    uint256 verifier_id;
    //! In transaction input order; never empty.
    std::vector<RecoveryProofItem> items;
    //! The exact-transaction digest (release.h ComputeReleaseTxDigest).
    uint256 tx_digest;
    //! What the proof signs: the single item's message, or the aggregate over
    //! the ordered item messages when there is more than one item.
    uint256 message;
    //! The proof bytes carried by the release record.
    std::span<const unsigned char> proof;
};

//! A recovery proof verifier. Stateless and deterministic; never reads the
//! UTXO view. CheckStructure is the cheap Phase-A shape test; Verify is the
//! Phase-B proof verification.
class IRecoveryProofVerifier
{
public:
    virtual ~IRecoveryProofVerifier() = default;
    virtual bool CheckStructure(const RecoveryProofInputs& inputs) const = 0;
    virtual bool Verify(const RecoveryProofInputs& inputs) const = 0;
};

//! Fail-closed lookup: nullptr when no verifier is registered for the id.
const IRecoveryProofVerifier* GetRecoveryProofVerifier(const uint256& verifier_id);

//! Startup-only registration (single-threaded init or unit-test fixture; no
//! locking by contract, like the IQSAVEVerifier registry). Re-registering an
//! id replaces it. Pointer lifetime is caller-managed.
void RegisterRecoveryProofVerifier(const uint256& verifier_id, const IRecoveryProofVerifier* verifier);

//! Presents a spend-side proof verifier (verifier_iface.h IQSAVEVerifier) as
//! a recovery proof verifier, for a verifier that proves one seed against one
//! source output. It accepts exactly one item with exactly one source and a
//! non-NULL expected commitment, and rejects everything else. The mapping:
//!   proof_bytes               <- inputs.proof
//!   proof_public_inputs_hash  <- inputs.message
//!   spent_scriptpubkeys[0]    <- the SOURCE scriptPubKey
//!   spent_amounts[0]          <- the SOURCE amount
//!   expected_commitments[0]   <- the item's expected commitment
//!   auth_modes[0]             <- HD_WALLET_ROOT
//!   network_id, activation_id <- as given
//! The descriptor pointer is left null: a recovery release has no bundle
//! descriptor. A wrapped verifier that dereferences it cannot be used here.
class SingleSourceSpendVerifierAdapter final : public IRecoveryProofVerifier
{
public:
    SingleSourceSpendVerifierAdapter(const IQSAVEVerifier& verifier, uint16_t proof_system_id,
                                     size_t max_proof_bytes)
        : m_verifier{verifier}, m_proof_system_id{proof_system_id}, m_max_proof_bytes{max_proof_bytes} {}
    bool CheckStructure(const RecoveryProofInputs& inputs) const override;
    bool Verify(const RecoveryProofInputs& inputs) const override;

private:
    const IQSAVEVerifier& m_verifier;
    const uint16_t m_proof_system_id;
    const size_t m_max_proof_bytes;
};

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_ROUTES_ROUTE_IFACE_H
