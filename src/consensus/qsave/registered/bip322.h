// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: BIP322 "full" proof verification as the QD4 source-control proof
// (the QD4 record format), for the four single-key source families of the QD4
// locator: P2PKH, P2SH-P2WPKH, P2WPKH and P2TR key path. This is
// consensus code: the script flags are listed here one by one and do not
// follow the node's relay policy, which may change between releases.
//
// Read for this file: BIP322 version 2.1.0 (2026-10-23) and its two vector
// files. From its "required rules": every signature uses SIGHASH_ALL, or
// SIGHASH_DEFAULT where the output type has it; LOW_S, STRICTENC, NULLFAIL,
// MINIMALDATA, CLEANSTACK, MINIMALIF. From its "upgradeable rules": to_sign
// version 0 or 2, no upgradable NOP, no witness version above 1, no annex,
// unknown leaf version, OP_SUCCESS or unknown key type. Here every family has
// ONE exact satisfaction shape, checked before the script runs, so that none of
// the upgrade mechanisms and no script other than the family's can be reached.

#ifndef BITCOIN_CONSENSUS_QSAVE_REGISTERED_BIP322_H
#define BITCOIN_CONSENSUS_QSAVE_REGISTERED_BIP322_H

#include <primitives/transaction.h>
#include <script/interpreter.h>

#include <span>

namespace QSAVE::registered {

//! The fixed flag set a source-control proof is verified under.
inline constexpr script_verify_flags BIP322_PROOF_SCRIPT_FLAGS{
    SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_STRICTENC |
    SCRIPT_VERIFY_MINIMALDATA | SCRIPT_VERIFY_CLEANSTACK | SCRIPT_VERIFY_MINIMALIF | SCRIPT_VERIFY_NULLFAIL |
    SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE | SCRIPT_VERIFY_CONST_SCRIPTCODE};

bool IsP2WPKHScript(std::span<const unsigned char> script_pub_key);

//! Whether a script has the exact shape of a QD4 source family:
//! 0x00 P2PKH (25 bytes), 0x01 P2SH (23 bytes), 0x02 P2WPKH (22 bytes), 0x03
//! P2TR (34 bytes). False for every other family value.
bool ScriptMatchesFamily(uint8_t source_family, std::span<const unsigned char> script_pub_key);

//! Which fields of to_sign are fixed.
enum class Bip322Fields {
    //! Version 0, lock time 0, sequence 0: the only form a QD4 source proof may
    //! take. This is what consensus uses.
    DEFAULTS,
    //! Version 0 or 2; lock time and sequence not checked (BIP322, verification
    //! step 1.4). Used ONLY by the tests that run the vectors published with
    //! the BIP, whose full signatures set version 2 and a lock time.
    AS_PUBLISHED,
};

//! BIP322 to_spend: version 0, locktime 0, one input (prevout 000...000:0xFFFFFFFF,
//! sequence 0, scriptSig OP_0 PUSH32[message_hash]), one output (value 0, the
//! script). message_hash = TaggedHash("BIP0322-signed-message", message).
CMutableTransaction Bip322ToSpend(std::span<const unsigned char> script_pub_key, std::span<const unsigned char> message);

//! BIP322 to_sign, unsigned: version 0, locktime 0, one input spending
//! to_spend:0 with sequence 0, one output (value 0, OP_RETURN).
CMutableTransaction Bip322ToSign(const CMutableTransaction& to_spend);

//! Verify a full BIP322 proof (the serialized to_sign transaction with its
//! witness) for a script of the stated source family and a message. The script
//! must have the family's shape; the bytes must parse with nothing left over
//! and re-serialize to the same bytes; to_sign must have one input spending
//! to_spend:0 and one zero-value OP_RETURN output; the satisfaction must have
//! exactly the family's shape:
//!   0x00 P2PKH        scriptSig = push(signature) push(33-byte key); no witness
//!   0x01 P2SH-P2WPKH  scriptSig = push(0x0014 || 20 bytes); witness = signature, 33-byte key
//!   0x02 P2WPKH       empty scriptSig; witness = signature, 33-byte key
//!   0x03 P2TR         empty scriptSig; witness = one BIP340 signature of 64 bytes
//!                     (SIGHASH_DEFAULT) or 65 bytes ending 0x01 (SIGHASH_ALL)
//! an ECDSA signature must end with SIGHASH_ALL; and the script must verify
//! under BIP322_PROOF_SCRIPT_FLAGS. A P2SH script whose redeem script is not a
//! P2WPKH program, a P2TR script-path spend, a multisignature script and a
//! P2PK script have no shape here and are refused.
bool VerifyBip322Full(uint8_t source_family, std::span<const unsigned char> script_pub_key, std::span<const unsigned char> message,
                      std::span<const unsigned char> full_signature, Bip322Fields fields = Bip322Fields::DEFAULTS);

//! VerifyBip322Full for family 0x02 with the default fields. Strict: the script must be
//! P2WPKH; the bytes must parse with nothing left over and re-serialize to the
//! same bytes; to_sign must have exactly the canonical shape (version 0,
//! locktime 0, one input spending to_spend:0 with sequence 0 and an empty
//! scriptSig, one zero-value OP_RETURN output); the witness must be exactly a
//! signature and a 33-byte key; and the script must verify under
//! BIP322_PROOF_SCRIPT_FLAGS.
bool VerifyBip322FullP2WPKH(std::span<const unsigned char> script_pub_key, std::span<const unsigned char> message,
                            std::span<const unsigned char> full_signature);

} // namespace QSAVE::registered

#endif // BITCOIN_CONSENSUS_QSAVE_REGISTERED_BIP322_H
