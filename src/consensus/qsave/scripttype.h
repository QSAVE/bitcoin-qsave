// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: consensus-critical prevout_script_type classifier.
// Solver gives the base TxoutType but is not sufficient: it has no distinct
// nested-P2SH variant (P2SH-P2WPKH/P2SH-P2WSH both classify as SCRIPTHASH).
// ClassifyPrevout extracts the redeem script from scriptSig and tests it to
// distinguish the QSAVE protocol specification enum values 11/12, and maps the remaining TxoutType
// values onto the QSAVE protocol specification PrevoutScriptType enumeration. This mapping is
// deterministic and a fork-relevant test-vector fixture.

#ifndef BITCOIN_CONSENSUS_QSAVE_SCRIPTTYPE_H
#define BITCOIN_CONSENSUS_QSAVE_SCRIPTTYPE_H

#include <consensus/qsave/bundle.h> // PrevoutScriptType

enum class TxoutType; // src/script/solver.h
class CTxOut;
class CTxIn;

namespace QSAVE {

//! Classify the spent output for QSAVE scoping/auth-mode rules.
//! `prevout` is the spent CTxOut (from the UTXO view); `txin` is the spending
//! input, used to recover the redeem script for nested-P2SH detection
//! (Solver classifies both P2SH-P2WPKH and P2SH-P2WSH as SCRIPTHASH).
//! Consensus-critical and deterministic.
PrevoutScriptType ClassifyPrevout(const CTxOut& prevout, const CTxIn& txin);

//! Map a base TxoutType onto the QSAVE protocol specification PrevoutScriptType, WITHOUT nested-P2SH
//! disambiguation. SCRIPTHASH maps to P2SH_LEGACY_SCRIPT here; callers needing
//! the P2SH_P2WPKH/P2SH_P2WSH distinction must use ClassifyPrevout, which
//! inspects the redeem script. ANCHOR/WITNESS_UNKNOWN/NONSTANDARD map to the
//! UNKNOWN_* values and NULL_DATA maps to PROVABLY_UNSPENDABLE.
PrevoutScriptType MapTxoutType(TxoutType type);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_SCRIPTTYPE_H
