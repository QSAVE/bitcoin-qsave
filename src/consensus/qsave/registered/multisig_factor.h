// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the multisignature second factor (the QD5 signature-authority profile: "the source
// profile that states what is signed, by which keys and in what order").
//
// It applies to every plain m-of-n P2SH and P2WSH script, with one record for
// each signer from that signer's own seed. The source-profile byte, the family
// values, the descriptor keys and the factor layout below are the values this
// implementation uses; each is a constant in one place.
//
// THE RULE, in one paragraph. Each signer of an m-of-n multisignature script
// holds a seed. Before advance registration ends each signer registers, on their own, one
// ordinary QD4 record (68 or 80 bytes, formats 0x41 and 0x43) whose leaf
// commits to: the exact spent scriptPubKey, the SHA-256 of the exact policy
// script, the signer's POSITION in that script, the signer's Profile S public
// key, and a source proof made with the signer's classical key at that
// position. A spend carries, beside its m ordinary signatures, one Profile S
// signature over the exact transaction for each classical key that signed, and
// for no other key. The node works out which m keys signed from the ordinary
// signatures themselves; the spender does not get to say.
//
// WHAT IS COMMITTED AT REGISTRATION: one record per signer, not one per script.
//   - A signer needs nobody's cooperation to register, and reveals nothing
//     until the spend.
//   - The record binds the policy through the script: the asset descriptor
//     carries the scriptPubKey (key 6), the signer's position (key 11) and
//     SHA256(policy script) (key 12). The same keys under another threshold,
//     another order or another script type are another script, so another
//     asset hash, and the record does not open. Key 12 is there because a
//     P2SH scriptPubKey is a 160-bit hash; it binds the script at 256 bits.
//   - The source proof is the signer's own ECDSA signature, SIGHASH_ALL, over
//     the BIP322 to_sign transaction for (scriptPubKey, registration_message)
//     with the policy script as script code: the partial signature that signer
//     would contribute to a full BIP322 proof of the script. One signer cannot
//     satisfy an m-of-n script alone, so a full BIP322 proof is not asked for.
//   - Someone who registers first for another party's script gains nothing: a
//     record opens only with a source proof under the classical key at the
//     stated position. A thief who held ONE classical key before advance registration ends
//     can register a Profile S key for that one position; that is the power
//     the thief already had under the script (one key of n). Two valid records
//     for one position are each accepted (the registry's duplicate rule).
//
// THE SPEND. Entries are in ascending signer position. No position appears
// twice. ORDER OF SIGNING, under the paired carrier (the
// transaction message binds the spend's txid): the carrier output is
// added first; then the ordinary signatures are made, over that transaction;
// then the Profile S signatures, over the message of the signed transaction.
// For a P2WSH input the txid does not commit to the witness, so the two kinds
// of signature may be made in either order. For a legacy P2SH or a bare
// input the ordinary signatures are in the scriptSig, which the txid commits
// to: a Profile S signature made before them is over another message and is
// refused (step 6). Under the OP_RETURN carrier (tests of the base rule
// only) the message leaves out the txid and the Profile S signatures come
// first, because the bundle they travel in is an output the ordinary
// signatures cover.
//
// SCRIPT SHAPES COVERED: exactly "OP_m <key>*n OP_n OP_CHECKMULTISIG" with
// 1 <= m <= n <= 16 and keys of 33 bytes (02/03) or 65 bytes (04), as
//   0x10 bare multisignature          (the scriptPubKey is the policy script)
//   0x11 P2SH multisignature          (scriptPubKey OP_HASH160 <20> OP_EQUAL)
//   0x12 P2WSH multisignature         (scriptPubKey OP_0 <32>)
// with the one satisfaction shape of each. NOT COVERED, and therefore always
// ABSENT (the input follows protective recovery): P2SH-P2WSH; n above 16;
// OP_CHECKMULTISIGVERIFY; any script with a time lock, a hash lock, a branch
// or anything after OP_CHECKMULTISIG; Lightning funding, commitment and HTLC
// scripts spent by any path the shape above does not match; Taproot script
// paths and MuSig; batch records (format 0x42); superseding records.

#ifndef BITCOIN_CONSENSUS_QSAVE_REGISTERED_MULTISIG_FACTOR_H
#define BITCOIN_CONSENSUS_QSAVE_REGISTERED_MULTISIG_FACTOR_H

#include <consensus/amount.h>
#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/factor_carrier.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/registered/spend_verifier.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::registered {

//! QD4 record byte 7 for a multisignature signer record (the QD4 record
//! format says such a source "MUST NOT reuse 0x01"). A registry entry must list
//! it in source_profiles for these records to be indexed or accepted.
inline constexpr uint8_t SOURCE_PROFILE_MULTISIG_SIGNER = 0x02;

//! Locator source-family values.
inline constexpr uint8_t FAMILY_BARE_MULTISIG = 0x10;
inline constexpr uint8_t FAMILY_P2SH_MULTISIG = 0x11;
inline constexpr uint8_t FAMILY_P2WSH_MULTISIG = 0x12;

//! Asset-descriptor keys beyond those of the QD4 record format (0..7 script scope, 8..10
//! outpoint scope).
inline constexpr uint64_t ASSET_KEY_SIGNER_POSITION = 11;
inline constexpr uint64_t ASSET_KEY_POLICY_SCRIPT_HASH = 12;

//! Source-control proof type (key 0 of the QD4 source-control proof map; 1 is a full
//! BIP322 signature).
inline constexpr uint64_t SOURCE_PROOF_TYPE_MULTISIG_SIGNER = 2;

inline constexpr uint8_t MULTISIG_FACTOR_VERSION = 1;
inline constexpr size_t MULTISIG_MAX_KEYS = 16;

//! A parsed policy script.
struct MultisigPolicy {
    uint8_t threshold{0};
    std::vector<std::vector<unsigned char>> keys; //!< script order
    std::vector<unsigned char> script;            //!< the exact bytes
};

//! Exactly "OP_m <key>*n OP_n OP_CHECKMULTISIG", 1 <= m <= n <= 16, each key a
//! direct push of 33 bytes starting 02 or 03, or of 65 bytes starting 04, and a
//! valid curve point. Anything else is not a policy script here.
bool ParseMultisigPolicyScript(std::span<const unsigned char> script, MultisigPolicy& out);

//! The scriptPubKey a policy script has under a family. Empty for an unknown family.
std::vector<unsigned char> MultisigScriptPubKey(uint8_t family, std::span<const unsigned char> policy_script);

//! What a multisignature input reveals when it is spent.
struct MultisigSpendView {
    MultisigPolicy policy;
    std::vector<std::vector<unsigned char>> signatures; //!< the ordinary signatures, in satisfaction order
    SigVersion sigversion{SigVersion::BASE};
};

//! Read the one satisfaction shape of a family from an input:
//!   0x10  scriptSig = OP_0 push(sig)*m; no witness; the spent script is the policy script
//!   0x11  scriptSig = OP_0 push(sig)*m push(policy script); no witness; HASH160(policy script) is the spent hash
//!   0x12  empty scriptSig; witness = <empty> sig*m <policy script>; SHA256(policy script) is the spent program
//! Pushes must be minimal. Returns false with a reason for any other shape.
bool ReadMultisigSatisfaction(uint8_t family, const CTxIn& in, std::span<const unsigned char> spent_script,
                              MultisigSpendView& out, const char*& reason);

//! Which keys signed: the positions OP_CHECKMULTISIG matched, by the same walk
//! it uses (signatures and keys in order, each key tried once). Returns false
//! unless exactly `threshold` signatures match; `positions` is then ascending
//! with no repeats. `spent_outputs` has one entry per transaction input.
bool IdentifyMultisigSigners(const CTransaction& tx, unsigned int input_index, const std::vector<CTxOut>& spent_outputs,
                             const MultisigSpendView& view, std::vector<uint8_t>& positions);

using Hash32 = std::array<unsigned char, 32>;

//! asset_hash of a signer record: TH("QD4/v1/asset", deterministic CBOR of
//! {0:"bitcoin", 1:network, 2:family, 3:account, 4:change, 5:address_index,
//!  6:scriptPubKey, 7:0, 11:position, 12:SHA256(policy script)}).
Hash32 MultisigSignerAssetHash(uint8_t network_id, uint8_t family, uint16_t account, uint8_t change, uint32_t address_index,
                               std::span<const unsigned char> script_pub_key, uint8_t position,
                               std::span<const unsigned char> policy_script);

//! TH("QD4/v1/source-control-proof", cbor{0: 2, 1: signer_proof}).
Hash32 MultisigSourceProofHash(std::span<const unsigned char> signer_proof);

//! The hash a signer's source proof signs: the SIGHASH_ALL signature hash of
//! input 0 of the BIP322 to_sign transaction for (script_pub_key,
//! registration_message), with the policy script as script code, amount 0,
//! and the legacy algorithm for 0x10 and 0x11 or BIP143 for 0x12.
bool MultisigSignerProofSighash(uint8_t family, std::span<const unsigned char> script_pub_key,
                                std::span<const unsigned char> policy_script,
                                std::span<const unsigned char> registration_message, uint256& sighash);

//! A signer proof is one strictly DER-encoded low-S ECDSA signature followed by
//! the byte 0x01, valid for the sighash above under `classical_key`.
bool VerifyMultisigSignerProof(uint8_t family, std::span<const unsigned char> script_pub_key,
                               std::span<const unsigned char> policy_script,
                               std::span<const unsigned char> classical_key,
                               std::span<const unsigned char> registration_message,
                               std::span<const unsigned char> signer_proof);

//! One signer's part of the factor.
struct MultisigFactorEntry {
    uint8_t position{0};
    std::vector<unsigned char> single_factor; //!< EncodeFactor(record, blind, signer proof, public key, signature)
};

//! Factor bytes for one multisignature input:
//!   version(1) = 1 | family(1) | count(1) | count * { position(1) | length(4, LE) | single_factor }
//! where single_factor has the layout of spend_verifier.h for a single record,
//! with the signer proof in the place of the BIP322 full signature.
std::vector<unsigned char> EncodeMultisigFactor(uint8_t family, const std::vector<MultisigFactorEntry>& entries);

//! The signer records of a multisignature factor, by framing only (nothing
//! about a record is checked): for each entry, in factor order, its position
//! and its record bytes. False if the bytes do not frame as a multisignature
//! factor. Used while the chain state is held, to look the records up.
bool MultisigFactorRecords(std::span<const unsigned char> factor,
                           std::vector<std::pair<uint8_t, std::span<const unsigned char>>>& records);

//! The commitment the claim of a multisignature input names, when the factor
//! travels in a bundle (registered/lane.h):
//!   TaggedHash("QSAVE/v1/registered-route/multisig-commitment",
//!              count(1) || { position(1) || commitment_root(32) } * count)
//! over the factor's entries in order. The claim is hashed into the message
//! every signer's Profile S signature covers, so this ties the signed claim
//! to the records that were opened.
uint256 MultisigClaimCommitment(const std::vector<std::pair<uint8_t, std::span<const unsigned char>>>& records);

//! True iff some entry of the registry admits multisignature signer records
//! (source profile 0x02). A registry that does not has no multisignature
//! factor, and a multisignature coin under it follows protective recovery.
bool RegistryAdmitsMultisig(const Registry& registry);

struct MultisigVerdict {
    FactorStatus status{FactorStatus::ABSENT};
    //! 0 framing and shape; 1 key and signature lengths; 2 which keys signed,
    //! the count and the order; 3 the record opens; 4 the source proof;
    //! 5 the anchor and the end of advance registration; 6 the Profile S signature.
    int step{0};
    const char* reason{""};
    //! The cost charged: the sum of the entries' verify_cost, known once the
    //! framing has been read and before any hashing.
    uint32_t cost{0};
    std::vector<uint8_t> signers; //!< the positions that signed, when PRESENT
};

//! Verify the factor for one multisignature input. All or nothing: a failure
//! anywhere means ABSENT and the input follows protective recovery.
//!   spent_outputs        one entry per input of `tx` (the ordinary signature
//!                        hashes need them all)
//!   transaction_message  the exact-transaction digest for this input
MultisigVerdict VerifyMultisigFactor(const Registry& registry, const AnchorIndex& anchors, const CTransaction& tx,
                                     unsigned int input_index, const std::vector<CTxOut>& spent_outputs,
                                     const uint256& transaction_message, int spend_height,
                                     std::span<const unsigned char> factor);

//! The rule for one input, through a carrier. Below `enforcement_height`
//! nothing is checked.
MultisigVerdict CheckMultisigInput(const Registry& registry, const AnchorIndex& anchors, const FactorCarrier& carrier,
                                   const CTransaction& tx, unsigned int input_index,
                                   const std::vector<CTxOut>& spent_outputs, const uint256& transaction_message,
                                   int spend_height, int enforcement_height);

} // namespace QSAVE::registered

#endif // BITCOIN_CONSENSUS_QSAVE_REGISTERED_MULTISIG_FACTOR_H
