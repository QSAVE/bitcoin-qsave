// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: normalized transaction view, shared transaction hashes, and per-input
// qsave_message computation (the QSAVE protocol specification, "Normalized Transaction View", "Per-Input
// QSAVE Message", "Shared Transaction Hashes").
//
// The view blanks scriptSig/witness and substitutes a qsave_carrier_header for
// each QSAVE spend-carrier output. Spent amounts/scriptPubKeys are sourced from
// a std::vector<CTxOut> SNAPSHOT (taken in Phase A from the live UTXO view
// before UpdateCoins mutates it), never from the live view.

#ifndef BITCOIN_CONSENSUS_QSAVE_MESSAGE_H
#define BITCOIN_CONSENSUS_QSAVE_MESSAGE_H

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/pair.h> // CarrierKind
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <vector>

class CTransaction;
class CTxOut;

namespace QSAVE {

// =====================================================================
// Shared transaction hashes (the QSAVE protocol specification, "Shared Transaction Hashes")
// =====================================================================
// Computed once per transaction over the normalized view and the spent-output
// snapshot, then reused across every per-input qsave_message.

//! Whether the per-input message binds the spend's transaction id.
//! Under the paired carrier the
//! factor is made after the spend is signed, so the message binds the spend's
//! txid. A third party who changes a legacy input's scriptSig (and with it the
//! txid) invalidates every factor of the spend. Under the OP_RETURN carrier
//! the bundle sits in the spend's own outputs and cannot bind the txid (the
//! txid would depend on the bundle); there the txid is not bound.
enum class SpendTxidBinding : uint8_t {
    NOT_BOUND,    //!< OP_RETURN carrier (test-only in the shipping build)
    BOUND,        //!< paired carrier: the deployment carrier
};

//! The binding a profile's carrier gives: BOUND exactly under the paired carrier.
SpendTxidBinding SpendTxidBindingForCarrier(CarrierKind carrier_kind);

struct QSAVESharedTxHashes {
    uint256 qsave_tx_view_hash;         //!< TaggedHash("QSAVE/v1/tx-view", view)
    uint256 hash_prevouts;              //!< TaggedHash("QSAVE/v1/prevouts", ...)
    uint256 hash_amounts;               //!< TaggedHash("QSAVE/v1/amounts", ...)
    uint256 hash_scriptpubkeys;         //!< TaggedHash("QSAVE/v1/scriptpubkeys", ...)
    uint256 hash_sequences;             //!< TaggedHash("QSAVE/v1/sequences", ...)
    uint256 hash_non_qsave_outputs;     //!< TaggedHash("QSAVE/v1/non-qsave-outputs", ...)
    //! TaggedHash("QSAVE/v1/carrier-headers", ...). QSAVE: computed
    //! for transport completeness but NOT folded into the v1 consensus qsave_message
    //! — the per-input message (message.cpp ComputeQSAVEMessageImpl) binds only
    //! hash_{prevouts,amounts,scriptpubkeys,sequences,non_qsave_outputs}
    //! (carrier headers are rebound by ValidateCarrierLayout). Retained as
    //! the seam for an optional QSAVE protocol specification carrier-header binding; do not assume it is
    //! consensus-bound. Only the qsave_message round-trip fuzzer reads it today.
    uint256 hash_qsave_carrier_headers;
    //! The spend's txid (tx.GetHash()), present exactly
    //! when the binding is BOUND; then folded into every per-input message.
    std::optional<uint256> spend_txid;
};

// =====================================================================
// Normalized transaction view (the QSAVE protocol specification, "Normalized Transaction View")
// =====================================================================
// A proof-excluded view: scriptSig/witness blanked, QSAVE spend-carrier outputs
// replaced by their encoded carrier header. Carries the data needed to recompute
// the shared tx hashes and qsave_tx_view_hash deterministically.

struct QSAVETransactionView {
    int32_t version{0};
    uint32_t lock_time{0};

    struct ViewInput {
        COutPoint prevout;
        uint32_t sequence{0};
        // scriptSig and witness are blanked (empty) by construction.
    };
    struct ViewOutput {
        int64_t value{0};
        std::vector<unsigned char> script_pub_key; //!< real spk, or encoded carrier header
        bool is_qsave_carrier{false};
    };

    std::vector<ViewInput> vin;
    std::vector<ViewOutput> vout;

    //! Per-vout carrier headers, in vout order, for the outputs flagged
    //! is_qsave_carrier (feeds hash_qsave_carrier_headers).
    std::vector<qsave_carrier_header> carrier_headers;
};

//! Build the normalized QSAVE transaction view (the QSAVE protocol specification, "Normalized Transaction
//! View"). Substitutes a qsave_carrier_header (built from the parsed
//! proof_system_id/activation_id/binding_header_hash/transport_header_hash) for
//! each QSAVE spend-carrier output, identified via `spend_magic`. Blanks
//! scriptSig/witness on every input.
QSAVETransactionView BuildQSAVETransactionView(const CTransaction& tx,
                                               uint16_t proof_system_id,
                                               const uint256& activation_id,
                                               const QSAVEBindingHeader& binding_header,
                                               const QSAVETransportHeader& transport_header,
                                               const std::vector<unsigned char>& spend_magic);

//! Compute the shared transaction hashes over the view and the spent-output
//! snapshot (the QSAVE protocol specification, "Shared Transaction Hashes"). `spent_outputs` is the Phase-A
//! snapshot, one CTxOut per transaction input in input order.
QSAVESharedTxHashes ComputeQSAVESharedTxHashes(const QSAVETransactionView& view,
                                               const CTransaction& tx,
                                               const std::vector<CTxOut>& spent_outputs,
                                               SpendTxidBinding txid_binding);

//! Compute one per-input qsave_message (the QSAVE protocol specification, "Per-Input QSAVE Message"):
//! TaggedHash("QSAVE/v1/spend", consensus_domain || network_id || activation_id
//!   || ... || shared hashes || per-input fields from `claim`).
//! `spent_output` is the snapshotted CTxOut for this claim's input; `input_sequence`
//! is the spending input's nSequence (passed explicitly, never a hidden
//! SEQUENCE_FINAL default). Consensus callers use ComputeQSAVEMessages instead.
uint256 ComputeQSAVEMessage(const QSAVESharedTxHashes& shared,
                            const uint256& consensus_domain,
                            const uint256& network_id,
                            const uint256& activation_id,
                            uint16_t bundle_version,
                            uint16_t proof_system_id,
                            AggregationMode aggregation_mode,
                            const QSAVEClaim& claim,
                            const CTxOut& spent_output,
                            uint32_t input_sequence);

//! Compute the per-claim qsave_message for every claim, in claim order
//! (sorted by input_index). Builds the view and shared hashes internally from
//! the snapshot.
std::vector<uint256> ComputeQSAVEMessages(const QSAVETransactionView& view,
                                          const CTransaction& tx,
                                          const std::vector<CTxOut>& spent_outputs,
                                          const std::vector<QSAVEClaim>& claims,
                                          const uint256& consensus_domain,
                                          const uint256& network_id,
                                          const uint256& activation_id,
                                          uint16_t bundle_version,
                                          uint16_t proof_system_id,
                                          AggregationMode aggregation_mode,
                                          SpendTxidBinding txid_binding);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_MESSAGE_H
