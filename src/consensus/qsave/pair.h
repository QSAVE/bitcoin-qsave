// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the paired proof transaction, witness-carrier design 2.
//
// PROVISIONAL: the carrier may change. This file is built so that it can be kept or
// thrown away. The OP_RETURN carrier (carrier.h) stays and is the default; a
// profile value (QSAVEProductionProfile::carrier_kind) chooses between them.
//
// The design:
//
//   1. A spend that carries a factor bundle has one extra output: value zero,
//      the last output, paying the reserved carrier witness program (an
//      undefined witness version, so a node that does not know these rules
//      lets anyone spend it).
//   2. That output may be spent only by a proof transaction in the same block.
//      A carrier output left unspent at the end of its block makes the block
//      invalid, so none ever enters the set of unspent outputs.
//   3. The proof transaction has a fixed shape: one input (the carrier output,
//      empty scriptSig, final sequence), one output (value zero, a fixed
//      OP_RETURN script), fixed version and lock time. Its witness is the
//      bundle, in exactly one encoding. Nothing in it is free for a third
//      party to choose except bytes that then fail to parse or verify.
//   4. The spend is valid only with its proof transaction in the same block
//      and a bundle that verifies for the spend. The placement rule is a
//      profile value: immediately after the spend, or anywhere later in the
//      block.
//
// The bundle is carried as the existing chunk type (qsave_spend_chunk), one
// chunk per witness stack item, so the parser, the layout hash and every rule
// after the carrier are the ones the OP_RETURN carrier uses. The "carrier
// output index" a chunk's layout hash commits to is, here, its index in the
// witness stack.

#ifndef BITCOIN_CONSENSUS_QSAVE_PAIR_H
#define BITCOIN_CONSENSUS_QSAVE_PAIR_H

#include <consensus/qsave/carrier.h>
#include <consensus/qsave/bundle.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace QSAVE {

struct QSAVEProductionProfile; // profile.h
struct QSAVEConsensusLimits;   // profile.h

//! How a transaction's factor bundle travels. A profile value.
enum class CarrierKind : uint8_t {
    OUTPUT_OP_RETURN = 0, //!< OP_RETURN outputs of the spend itself (carrier.h)
    PAIRED_PROOF_TX = 1,  //!< witness of a paired proof transaction (this file)
};

//! The optional-stage switch. PROVISIONAL. What the rules mean between the
//! optional height and the mandatory height. A profile value.
enum class OptionalStageMode : uint8_t {
    //! The default: from the optional height a bundle that is present is held to
    //! every rule by consensus, and a malformed carrier makes a block invalid.
    CONSENSUS_FROM_OPTIONAL = 0,
    //! The alternative: before the mandatory height the rules
    //! are relay policy only. Upgraded nodes refuse to relay or mine a
    //! transaction that breaks them, and accept a block that contains one.
    RELAY_ONLY_BEFORE_ENFORCEMENT = 1,
};

//! Where in the block the proof transaction must be. A profile value.
enum class PairPlacement : uint8_t {
    IMMEDIATELY_AFTER = 0, //!< at the index right after its spend
    ANYWHERE_LATER = 1,    //!< at any later index in the same block
};

//! The proof transaction's fixed fields.
inline constexpr uint32_t PAIR_PROOF_TX_VERSION = 2;
inline constexpr uint32_t PAIR_PROOF_TX_LOCKTIME = 0;
inline constexpr uint32_t PAIR_PROOF_TX_SEQUENCE = 0xffffffff;

//! The paired-carrier profile values. Present only when carrier_kind is
//! PAIRED_PROOF_TX; derived at profile load (profile.cpp).
struct QSAVEPairCarrierProfile {
    //! Witness version of the reserved carrier program. Undefined in Bitcoin
    //! today, and not version 2 (BIP 360 draft, P2MR) or 3 (that draft's
    //! earlier choice).
    uint8_t witness_version{0};
    //! The reserved program (length is a profile value; 32 bytes here).
    std::vector<unsigned char> program;
    PairPlacement placement{PairPlacement::IMMEDIATELY_AFTER};
    //! OP_<witness_version> <program>: the one carrier scriptPubKey.
    CScript carrier_script;
    //! The proof transaction's one output script (OP_RETURN, fixed).
    CScript proof_output_script;
};

//! carrier_format_id of the paired carrier, from the base format id, the
//! witness version and the placement rule. Two nodes that differ in any of
//! them have different format ids, so different profile hashes.
uint256 ComputePairCarrierFormatId(const uint256& base_carrier_format_id,
                                   uint8_t witness_version,
                                   PairPlacement placement);

//! The reserved program: TaggedHash("QSAVE/v1/pair-carrier-program",
//! network_id || activation_id || carrier_format_id), 32 bytes. Tied to the
//! activation, so no output paying it exists before the activation is defined.
std::vector<unsigned char> ComputePairCarrierProgram(const uint256& network_id,
                                                     const uint256& activation_id,
                                                     const uint256& carrier_format_id);

//! Fill carrier_script and proof_output_script from the other fields.
//! `spend_magic` gives the four tag bytes of the proof transaction's output.
//! Returns false for a witness version outside 4..16 or an empty/oversized
//! program.
bool FinalizePairCarrierProfile(QSAVEPairCarrierProfile& pair,
                                const std::vector<unsigned char>& spend_magic);

//! Rule 1, for one transaction. Every output that pays the carrier script
//! must have value zero (qsave-pair-carrier-value-nonzero) and be the last
//! output (qsave-pair-carrier-not-last; this also makes it at most one). An
//! output in the OP_RETURN spend namespace has no meaning under this carrier
//! and is refused (qsave-pair-opreturn-carrier), so nothing is left out of
//! the transaction message. `has_carrier_out` reports whether the last output
//! is a carrier output.
bool CheckPairCarrierOutputs(const CTransaction& tx,
                             const QSAVEProductionProfile& profile,
                             bool& has_carrier_out,
                             const char*& reason);

//! Rule 3, everything but the witness: `proof_tx` has the fixed shape and its
//! one input is `carrier_outpoint`.
bool HasPairProofTxShape(const CTransaction& proof_tx,
                         const COutPoint& carrier_outpoint,
                         const QSAVEPairCarrierProfile& pair);

//! The carrier interface for readers outside Phase A (the decode RPC, relay
//! policy). What a transaction carries under the profile's carrier kind, read
//! with the consensus recognisers and nothing more lenient:
//!  - OP_RETURN carrier: the strict scan of the outputs. An output in the
//!    reserved namespace that is not a canonical carrier fails.
//!  - paired proof transaction: rule 1 on `tx`; if it has a carrier output and
//!    `proof_tx` is given, the fixed shape and the canonical witness.
//! Phase A's ReadCarriedBundle goes on from the same recognisers to parse and
//! validate the bundle against the profile.
struct CarriedChunks {
    //! OP_RETURN: number of carrier outputs. Pair: 1 when `tx` has the
    //! reserved carrier output, else 0.
    uint32_t carrier_outputs{0};
    //! False under the pair when `tx` has a carrier output and no proof
    //! transaction was given: the chunks are elsewhere.
    bool chunks_read{false};
    std::vector<QSAVECarrier> chunks;
};
bool ReadCarriedChunks(const CTransaction& tx,
                       const CTransaction* proof_tx,
                       const QSAVEProductionProfile& profile,
                       CarriedChunks& out,
                       const char*& reason);

//! Rule 3, the witness: read the bundle from the proof transaction's witness.
//! Each stack item is one serialized qsave_spend_chunk with nothing after it;
//! item i has chunk_index i; BINDING_DATA chunks come before PROOF_PAYLOAD
//! chunks; no payload is empty; every chunk but the last of its region is
//! full. On success `carriers_out` holds the chunks with carrier_output_index
//! set to the stack index.
bool ReadPairWitnessCarriers(const CTransaction& proof_tx,
                             const std::vector<unsigned char>& spend_magic,
                             const QSAVEConsensusLimits& limits,
                             std::vector<QSAVECarrier>& carriers_out,
                             const char*& reason);

//! The same reader over a run of witness items (a whole stack, or the items
//! that follow the recovery records in the proof transaction of a release
//! with fee-only inputs). Item i of the run has chunk_index i
//! and carrier_output_index i: a bundle has the same bytes wherever its run
//! starts.
bool ReadPairWitnessItems(std::span<const std::vector<unsigned char>> items,
                          const std::vector<unsigned char>& spend_magic,
                          const QSAVEConsensusLimits& limits,
                          std::vector<QSAVECarrier>& carriers_out,
                          const char*& reason);

//! Producer: the witness stack that ReadPairWitnessCarriers accepts for
//! `bundle`.
bool BuildPairWitnessStack(const QSAVEBundle& bundle,
                           const std::vector<unsigned char>& spend_magic,
                           const QSAVEConsensusLimits& limits,
                           std::vector<std::vector<unsigned char>>& stack_out,
                           const char*& reason);

//! Producer: the proof transaction for the spend `spend_txid` whose carrier
//! output is at index `carrier_vout`, with witness `stack`.
CMutableTransaction BuildPairProofTx(const Txid& spend_txid,
                                     uint32_t carrier_vout,
                                     const QSAVEPairCarrierProfile& pair,
                                     std::vector<std::vector<unsigned char>> stack);

//! The pairing of one block's transactions (rules 2 and 4, the part that
//! needs no coin view).
struct BlockPairing {
    //! For transaction i: the index of its proof transaction, or -1.
    std::vector<int32_t> proof_of;
    //! For transaction i: the index of the spend it is the proof transaction
    //! of, or -1.
    std::vector<int32_t> spend_of;
};

//! Check the block's pairs and report them.
//!  - a coinbase with a carrier output: qsave-pair-carrier-in-coinbase
//!  - rule 1 on every transaction (reasons above)
//!  - a transaction with an input that spends a carrier output of this block
//!    must have the proof-transaction shape (qsave-pair-proof-tx-shape) and
//!    be placed as the profile says (qsave-pair-proof-tx-order)
//!  - a carrier output that no transaction of this block spends:
//!    qsave-pair-proof-tx-missing
//! `bad_index` is the index of the transaction the reason is about.
bool CheckBlockPairing(const std::vector<CTransactionRef>& vtx,
                       const QSAVEProductionProfile& profile,
                       BlockPairing& pairing_out,
                       const char*& reason,
                       size_t& bad_index);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_PAIR_H
