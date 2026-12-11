// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/scripttype.h>

#include <primitives/transaction.h>
#include <script/interpreter.h> // WITNESS_V0_KEYHASH_SIZE / WITNESS_V0_SCRIPTHASH_SIZE
#include <script/script.h>
#include <script/solver.h>

#include <vector>

namespace QSAVE {

PrevoutScriptType MapTxoutType(TxoutType type)
{
    // Base mapping from the standard Solver TxoutType onto the QSAVE protocol specification
    // prevout_script_type enumeration. This deliberately maps SCRIPTHASH to
    // P2SH_LEGACY_SCRIPT; nested-P2SH disambiguation (P2SH_P2WPKH/P2SH_P2WSH)
    // requires the redeem script and is handled in ClassifyPrevout.
    switch (type) {
    case TxoutType::PUBKEY:
        return PrevoutScriptType::P2PK;
    case TxoutType::PUBKEYHASH:
        return PrevoutScriptType::P2PKH;
    case TxoutType::SCRIPTHASH:
        return PrevoutScriptType::P2SH_LEGACY_SCRIPT;
    case TxoutType::WITNESS_V0_KEYHASH:
        return PrevoutScriptType::P2WPKH;
    case TxoutType::WITNESS_V0_SCRIPTHASH:
        return PrevoutScriptType::P2WSH;
    case TxoutType::WITNESS_V1_TAPROOT:
        return PrevoutScriptType::P2TR;
    case TxoutType::MULTISIG:
        return PrevoutScriptType::BARE_MULTISIG;
    case TxoutType::NULL_DATA:
        // OP_RETURN scripts are provably unspendable: out of QSAVE scope (the QSAVE protocol specification).
        return PrevoutScriptType::PROVABLY_UNSPENDABLE;
    case TxoutType::ANCHOR:
        // Pay-to-anchor is a defined standard witness program QSAVE does not
        // authorize: classify as UNKNOWN_STANDARD.
        return PrevoutScriptType::UNKNOWN_STANDARD;
    case TxoutType::WITNESS_UNKNOWN:
        // Witness versions not otherwise recognized are standard-but-unknown.
        return PrevoutScriptType::UNKNOWN_STANDARD;
    case TxoutType::NONSTANDARD:
        return PrevoutScriptType::UNKNOWN_NONSTANDARD;
    } // no default: exhaustive over TxoutType so new values surface as warnings
    return PrevoutScriptType::UNKNOWN_NONSTANDARD;
}

PrevoutScriptType ClassifyPrevout(const CTxOut& prevout, const CTxIn& txin)
{
    std::vector<std::vector<unsigned char>> solutions;
    const TxoutType base = Solver(prevout.scriptPubKey, solutions);

    // Only SCRIPTHASH (P2SH) needs nested-witness disambiguation; everything
    // else is fully determined by the scriptPubKey via the base mapping.
    if (base != TxoutType::SCRIPTHASH) {
        return MapTxoutType(base);
    }

    // P2SH: the redeem script is the last data push of the spending scriptSig.
    // A valid P2SH spend has a push-only scriptSig (consensus rule, BIP16:
    // interpreter.cpp enforces SCRIPT_ERR_SIG_PUSHONLY); we parse its final push
    // as the redeem script and test whether it is a witness program to
    // distinguish P2SH_P2WPKH / P2SH_P2WSH / P2SH_LEGACY_SCRIPT.
    const CScript& script_sig = txin.scriptSig;
    // QSAVE: require the canonical push-only scriptSig (BIP16). A scriptSig that
    // is not push-only is consensus-invalid for a P2SH spend (it fails with
    // SCRIPT_ERR_SIG_PUSHONLY during script verification), so it can never
    // establish a valid nested-witness redeem script. Mirror that here rather
    // than silently ignoring interleaved non-push opcodes: classify as legacy
    // P2SH (the conservative non-nested default) without attempting extraction.
    if (!script_sig.IsPushOnly()) {
        return PrevoutScriptType::P2SH_LEGACY_SCRIPT;
    }
    std::vector<unsigned char> last_push;
    bool have_push = false;
    {
        CScript::const_iterator pc = script_sig.begin();
        opcodetype opcode;
        std::vector<unsigned char> data;
        while (pc < script_sig.end()) {
            data.clear();
            if (!script_sig.GetOp(pc, opcode, data)) {
                // Malformed scriptSig: cannot recover a redeem script. Treat as
                // legacy P2SH (no nested witness program established).
                return PrevoutScriptType::P2SH_LEGACY_SCRIPT;
            }
            // QSAVE: scriptSig is push-only (checked above), so every opcode here
            // is a push (opcode <= OP_16). Data pushes (opcode <= OP_PUSHDATA4)
            // carry bytes; OP_0/OP_1..OP_16/OP_1NEGATE are numeric pushes whose
            // GetOp `data` is empty/non-redeem. The last *data* push is the
            // redeem script per BIP16.
            if (opcode <= OP_PUSHDATA4) {
                // Pushdata op (including OP_0/empty push): record as candidate
                // redeem script. The last data push is the redeem script.
                last_push = data;
                have_push = true;
            }
        }
    }

    if (!have_push) {
        // No redeem script revealed (e.g. empty scriptSig): cannot be nested
        // witness; classify as legacy P2SH.
        return PrevoutScriptType::P2SH_LEGACY_SCRIPT;
    }

    const CScript redeem_script(last_push.begin(), last_push.end());
    int witness_version{0};
    std::vector<unsigned char> witness_program;
    if (redeem_script.IsWitnessProgram(witness_version, witness_program)) {
        // BIP141 canonical nested forms:
        //   v0, 20-byte program  -> P2SH-P2WPKH
        //   v0, 32-byte program  -> P2SH-P2WSH
        if (witness_version == 0) {
            if (witness_program.size() == WITNESS_V0_KEYHASH_SIZE) {
                return PrevoutScriptType::P2SH_P2WPKH;
            }
            if (witness_program.size() == WITNESS_V0_SCRIPTHASH_SIZE) {
                return PrevoutScriptType::P2SH_P2WSH;
            }
        }
        // Any other witness version/length nested inside P2SH is a standard
        // witness program QSAVE does not authorize (e.g. nested P2TR, future
        // versions): UNKNOWN_STANDARD.
        return PrevoutScriptType::UNKNOWN_STANDARD;
    }

    // Redeem script is not a witness program: classic P2SH-wrapped script.
    return PrevoutScriptType::P2SH_LEGACY_SCRIPT;
}

} // namespace QSAVE
