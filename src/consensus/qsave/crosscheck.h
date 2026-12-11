// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: script-witness cross-check for script-path claims (the QSAVE protocol specification, "Witness
// Cross-Check For Script-Path Claims"). Runs in Phase B because it
// needs the live scriptSig/witness (still present in `tx`); the prevout data
// comes from the Phase-A spent-output snapshot. For each in-scope claim whose
// prevout_script_type reveals a script (P2SH_LEGACY_SCRIPT, P2WSH, P2SH_P2WSH)
// it parses the executed script, computes the QSAVE protocol specification script_hash, and compares
// to the QSAVE-asserted value. (The SCRIPT_POLICY_ROOT arm, with the Taproot
// script-path case, is removed: no loadable profile reaches it.)

#ifndef BITCOIN_CONSENSUS_QSAVE_CROSSCHECK_H
#define BITCOIN_CONSENSUS_QSAVE_CROSSCHECK_H

#include <consensus/qsave/bundle.h>

#include <vector>

class CTransaction;
class CTxOut;
class TxValidationState;

namespace QSAVE {

//! Cross-check the executed redeem/witness/leaf script against each script-path
//! claim's asserted script (the QSAVE protocol specification ValidateScriptWitnessCrossCheck). `spent` is the
//! Phase-A snapshot, one CTxOut per claim input. On mismatch, sets `state`
//! invalid with errors::QSAVE_SCRIPT_WITNESS_MISMATCH and returns false.
//! Claims whose prevout_script_type does not reveal a script are skipped.
bool ValidateScriptWitnessCrossCheck(const std::vector<QSAVEClaim>& claims,
                                    const CTransaction& tx,
                                    const std::vector<CTxOut>& spent,
                                    TxValidationState& state);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_CROSSCHECK_H
