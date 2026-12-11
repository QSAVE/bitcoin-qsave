// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: script-witness cross-check (the QSAVE protocol specification, "Witness Cross-Check For Script-Path
// Claims"). For each in-scope claim whose prevout_script_type reveals
// a script in the live scriptSig/witness, parse that executed script, compute the
// The QSAVE protocol specification script_hash, and compare it to the claim's asserted value.
// The SCRIPT_POLICY_ROOT arm is removed: the Taproot
// script-path case and the check that a script-policy script commits the
// claim's Cx. A claim's auth mode must be one its proof
// system declares, and no proof system a profile can load declares
// SCRIPT_POLICY_ROOT, so no claim reaches either. A later proof system that
// declares the mode brings its own cross-check with it.
// This check is OUTSIDE qsave_message (the normalized view blanks scriptSig and
// witness) and independent of the aggregate proof; it runs in Phase B because it
// needs the live witness still present in `tx`.

#include <consensus/qsave/crosscheck.h>

#include <consensus/qsave/errors.h>
#include <consensus/validation.h> // TxValidationState
#include <crypto/sha256.h>        // CSHA256 (used directly below)
#include <hash.h>                 // HashWriter, TaggedHash, Hash160
#include <primitives/transaction.h>
#include <pubkey.h>               // XOnlyPubKey
#include <script/interpreter.h>   // ComputeTapleafHash / ComputeTaprootMerkleRoot, taproot constants, witness sizes
#include <script/script.h>        // CScript, CScriptWitness, ANNEX_TAG
#include <uint256.h>

#include <cassert>
#include <cstring>
#include <span>
#include <vector>

namespace QSAVE {

namespace {

//! Compare a freshly computed script hash against the QSAVE-asserted `script_hash`
//! (stored as a uint256). HASH160 results occupy the low `len` bytes; the rest of
//! the asserted value must be zero. SHA256/tagged/taproot results are full 32 bytes.
bool AssertedHashEquals(const uint256& asserted, const unsigned char* computed, size_t len)
{
    assert(len <= uint256::size());
    if (std::memcmp(asserted.begin(), computed, len) != 0) return false;
    // Any bytes beyond the computed width must be zero in the asserted value, so a
    // 20-byte HASH160 cannot collide with a padded 32-byte commitment.
    for (size_t i = len; i < uint256::size(); ++i) {
        if (asserted.begin()[i] != 0) return false;
    }
    return true;
}

//! Recover the last data push of a (push-only) scriptSig: the BIP16 redeem script.
//! Returns false if the scriptSig is malformed or reveals no data push.
bool LastScriptSigPush(const CScript& script_sig, std::vector<unsigned char>& out)
{
    CScript::const_iterator pc = script_sig.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    bool have_push = false;
    while (pc < script_sig.end()) {
        data.clear();
        if (!script_sig.GetOp(pc, opcode, data)) return false;
        if (opcode <= OP_PUSHDATA4) {
            out = data;
            have_push = true;
        }
    }
    return have_push;
}

} // namespace

bool ValidateScriptWitnessCrossCheck(const std::vector<QSAVEClaim>& claims,
                                     const CTransaction& tx,
                                     const std::vector<CTxOut>& spent,
                                     TxValidationState& state)
{
    // `spent` is the Phase-A snapshot, one CTxOut per claim input in claim order.
    if (spent.size() != claims.size()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
    }

    for (size_t i = 0; i < claims.size(); ++i) {
        const QSAVEClaim& claim = claims[i];
        const CTxOut& prevout = spent[i];

        // Only script-revealing claims are cross-checked (the QSAVE protocol specification list); all other
        // prevout_script_types bind through the proof/qsave_message alone.
        // QSAVE: BARE_MULTISIG / BARE_SCRIPT are
        // removed from the v1 script-revealing set — they are out of QSAVE scope
        // (see SelectInScopeInputs) so no such claim can reach here; listing them
        // would be dead and would diverge from the QSAVE protocol specification script-revealing set.
        const bool in_scope =
            claim.prevout_script_type == PrevoutScriptType::P2SH_LEGACY_SCRIPT ||
            claim.prevout_script_type == PrevoutScriptType::P2WSH ||
            claim.prevout_script_type == PrevoutScriptType::P2SH_P2WSH;
        if (!in_scope) continue;

        // The asserted script-matching inputs must have been populated by Phase B.
        // Absence here is a programming error in the caller, not attacker input;
        // fail closed with the mismatch reason rather than trusting an empty value.
        if (!claim.script_matching.present) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
        }

        // Locate the spending input for this claim (claim.input_index indexes tx.vin).
        if (claim.input_index >= tx.vin.size()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
        }
        const CTxIn& txin = tx.vin[claim.input_index];
        const uint256& asserted = claim.script_matching.script_hash;

        switch (claim.prevout_script_type) {
        case PrevoutScriptType::P2SH_LEGACY_SCRIPT: {
            // The QSAVE protocol specification: parse the redeem script from the last push of scriptSig; require
            // HASH160(redeem_script) == asserted script_hash.
            std::vector<unsigned char> redeem;
            if (!LastScriptSigPush(txin.scriptSig, redeem)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            const uint160 h = Hash160(redeem);
            if (!AssertedHashEquals(asserted, h.begin(), uint160::size())) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            break;
        }
        case PrevoutScriptType::P2WSH: {
            // The QSAVE protocol specification: parse the witness script from the last witness element; require
            // SHA256(witness_script) == asserted script_hash.
            if (txin.scriptWitness.stack.empty()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            const std::vector<unsigned char>& witness_script = txin.scriptWitness.stack.back();
            uint256 sha;
            CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(sha.begin());
            if (!AssertedHashEquals(asserted, sha.begin(), uint256::size())) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            break;
        }
        case PrevoutScriptType::P2SH_P2WSH: {
            // The QSAVE protocol specification: the scriptSig reveals the canonical v0 witness program (redeem
            // script) committing to SHA256(witness_script) per BIP141; the witness
            // script is the last witness element. Verify the BIP141 P2SH-P2WSH
            // commitment, then require SHA256(witness_script) == asserted script_hash.
            std::vector<unsigned char> redeem;
            if (!LastScriptSigPush(txin.scriptSig, redeem)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            if (txin.scriptWitness.stack.empty()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            const std::vector<unsigned char>& witness_script = txin.scriptWitness.stack.back();
            uint256 sha;
            CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(sha.begin());

            // Redeem must be the canonical v0/32-byte witness program for SHA256(ws).
            const CScript redeem_script(redeem.begin(), redeem.end());
            int witness_version{0};
            std::vector<unsigned char> witness_program;
            if (!redeem_script.IsWitnessProgram(witness_version, witness_program) ||
                witness_version != 0 || witness_program.size() != WITNESS_V0_SCRIPTHASH_SIZE ||
                std::memcmp(witness_program.data(), sha.begin(), WITNESS_V0_SCRIPTHASH_SIZE) != 0) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            if (!AssertedHashEquals(asserted, sha.begin(), uint256::size())) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            break;
        }
        case PrevoutScriptType::BARE_MULTISIG:
        case PrevoutScriptType::BARE_SCRIPT: {
            // The QSAVE protocol specification: the executed script IS the prevout scriptPubKey; require
            // TaggedHash("QSAVE/v1/bare-script", scriptPubKey) == asserted script_hash.
            const CScript& spk = prevout.scriptPubKey;
            const uint256 h = (HashWriter{TaggedHash("QSAVE/v1/bare-script")}
                               << std::span<const unsigned char>{spk.data(), spk.size()})
                                  .GetSHA256();
            if (asserted != h) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
            }
            break;
        }
        default:
            // Unreachable: in_scope already filtered to the handled types.
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_SCRIPT_WITNESS_MISMATCH);
        }
    }

    return true;
}

} // namespace QSAVE
