// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the consensus verifier for a registered spend (QD5 Profile S),
// following the six steps of the QD5 signature-authority profile. It is all or nothing: a failure
// at any step means the factor is ABSENT, and the input then follows protective
// recovery. Nothing here rejects a transaction; the caller decides what an
// absent factor means for the input.
//
// The verifier is stateless apart from reading the anchor index. It takes the
// 32-byte transaction message (the exact-transaction digest, which the base
// spend rule computes) as an input and does not compute it.
//
// The factor bytes use this fixed layout, PROPOSED by this implementation (the reveal
// bundle of the QD4 record format is not pinned for Profile S, and no carrier is
// decided). Integers little-endian; the record comes first, at a fixed offset,
// so a node can find its registry entry and its anchor before reading the rest:
//
//   record_len(1) = 68 or 80 | record
//   ONLY for a batch record (format 0x42):
//     leaf_index(1) = 0 to 63 | path_count(1) = 6 | 6 sibling hashes of 32 bytes, from the leaf upwards
//   commitment_blind(32)
//   source_proof_len(2) | source_proof      (the BIP322 full signature)
//   public_key_len(2)   | public_key
//   signature_len(4)    | signature
//
// A batch opening carries no direction with each sibling (the QD4 record format has
// one): the tree is ordered, so the side of each sibling is bit `level` of the
// leaf index, and a second statement of it could only disagree.
//
// What is not built, and is therefore always ABSENT: superseding records
// (revision above 0), authenticated-successor records, and source families
// other than the four single-key ones.

#ifndef BITCOIN_CONSENSUS_QSAVE_REGISTERED_SPEND_VERIFIER_H
#define BITCOIN_CONSENSUS_QSAVE_REGISTERED_SPEND_VERIFIER_H

#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/factor_carrier.h>
#include <consensus/qsave/registered/registry.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::registered {

inline constexpr size_t MAX_SOURCE_PROOF_BYTES = 512; //!< the QD5 reference limit for a BIP322 source proof

//! The QD4 record format: a batch record has exactly 64 leaves in a complete tree of six levels.
//! The single-key source families the verifier takes are 0x00 to this value
//! (the QD4 record format: P2PKH, P2SH-P2WPKH, P2WPKH, Taproot key path). A record of
//! any other family is no factor. P2PK is not a family.
inline constexpr uint8_t MAX_SINGLE_KEY_SOURCE_FAMILY = 0x03;
inline constexpr uint32_t BATCH_LEAVES = 64;
inline constexpr size_t BATCH_PATH_STEPS = 6;
//! A batch record's item index is the batch index, and leaf i protects address
//! index item_index * 64 + i (the QD4 record format). The locator field is 31 bits wide
//! and the specification states no bound, but a BIP32 non-hardened index is
//! below 2^31, so the batch index must be below 2^25. At 2^25 the address index
//! would have bit 31 set (a hardened step); from 2^26 a 32-bit product wraps.
//! A batch record at or above
//! this limit is never a factor.
inline constexpr uint32_t BATCH_ITEM_INDEX_LIMIT = uint32_t{1} << 25;
static_assert(uint64_t{BATCH_ITEM_INDEX_LIMIT - 1} * BATCH_LEAVES + (BATCH_LEAVES - 1) == 0x7fffffffULL);

enum class FactorStatus : uint8_t {
    PRESENT,         //!< every step passed
    ABSENT,          //!< no factor carried, or a step failed
    RULE_NOT_ACTIVE, //!< the spend height is below the enforcement height; nothing was checked
};

struct FactorVerdict {
    FactorStatus status{FactorStatus::ABSENT};
    //! 0 = before the six steps (no factor carried, framing, or the record's
    //! structure); 1 to 6 = the step of the QD5 signature-authority profile that failed; 0 with
    //! PRESENT = nothing failed.
    int step{0};
    const char* reason{""};
    //! The verification cost to charge: the entry's verify_cost once step 1 has
    //! passed (it is known before any hashing), else 0.
    uint32_t cost{0};
};

//! Build the factor bytes (wallet side and tests).
std::vector<unsigned char> EncodeFactor(std::span<const unsigned char> record,
                                        std::span<const unsigned char> commitment_blind,
                                        std::span<const unsigned char> source_proof,
                                        std::span<const unsigned char> public_key,
                                        std::span<const unsigned char> signature);

//! Build the factor bytes for one leaf of a batch record (format 0x42).
//! `merkle_path` is the sibling hashes from the leaf upwards, concatenated.
std::vector<unsigned char> EncodeBatchFactor(std::span<const unsigned char> record,
                                             uint8_t leaf_index,
                                             std::span<const unsigned char> merkle_path,
                                             std::span<const unsigned char> commitment_blind,
                                             std::span<const unsigned char> source_proof,
                                             std::span<const unsigned char> public_key,
                                             std::span<const unsigned char> signature);

//! Verify one factor for one input.
//!   spent_script         the exact scriptPubKey of the output being spent
//!   transaction_message  the exact-transaction digest for this input
FactorVerdict VerifyRegisteredFactor(const Registry& registry,
                                     const AnchorIndex& anchors,
                                     std::span<const unsigned char> spent_script,
                                     const uint256& transaction_message,
                                     int spend_height,
                                     std::span<const unsigned char> factor);

//! The same steps for a caller that cannot read the anchor index and was
//! given, by one that can, the commitment of the anchored record (integration:
//! the recovery proof interface hands a verifier `expected_commitment` and no
//! database). Steps 0 to 4 and 6 are unchanged. Step 5 becomes: the commitment
//! is not null and the record's commitment_root equals it. The caller that
//! filled `expected_commitment` is the one that applied the registry's cutoff_rule and
//! the height rule to the record's anchor (recovery/release.cpp); a null value
//! is "not anchored" and is refused here.
FactorVerdict VerifyRegisteredFactorForCommitment(const Registry& registry,
                                                  const uint256& expected_commitment,
                                                  std::span<const unsigned char> spent_script,
                                                  const uint256& transaction_message,
                                                  std::span<const unsigned char> factor);

//! The record bytes at the head of a factor (the fixed offset the layout
//! gives them), by framing only: nothing about the record is checked. False if
//! the factor is too short or states a record length that is not 68 or 80.
bool FactorRecord(std::span<const unsigned char> factor, std::span<const unsigned char>& record);

//! The rule for one input, through a carrier. Below `enforcement_height` the
//! rule is not active and nothing is checked.
FactorVerdict CheckRegisteredInput(const Registry& registry,
                                   const AnchorIndex& anchors,
                                   const FactorCarrier& carrier,
                                   const CTransaction& tx,
                                   unsigned int input_index,
                                   const CTxOut& spent_output,
                                   const uint256& transaction_message,
                                   int spend_height,
                                   int enforcement_height);

} // namespace QSAVE::registered

#endif // BITCOIN_CONSENSUS_QSAVE_REGISTERED_SPEND_VERIFIER_H
