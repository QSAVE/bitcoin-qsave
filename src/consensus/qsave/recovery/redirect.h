// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: protective-redirection ENTRY validation.
// Implements the conditional-spending draft's six protective-redirection
// rules on the entry side: sources rebuilt and re-hashed from the live view,
// every spendable output a recognized recovery output, only permitted
// zero-value record carriers besides, and both recovery fee caps with checked
// arithmetic. Runs entirely in Phase A (cheap, deterministic, pre-UpdateCoins).

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_REDIRECT_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_REDIRECT_H

#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/template.h>

#include <cstdint>
#include <vector>

class CCoinsViewCache;
class CTransaction;
class TxValidationState;

namespace QSAVE {

struct QSAVEProductionProfile;

namespace recovery {

//! The witness-script metadata an ENTRY record implies (shared by consensus
//! recognition, the test builders, and the functional harness).
RecoveryScriptMetadata EntryMetadataFromRecord(const RecoveryRecord& record);

//! The entry record as it stands for ONE input of its redirection: the same
//! record with the source hashes of that one descriptor and the recovery
//! identifier computed from them. The recovery output of input i is the
//! script of EntryMetadataFromRecord(EntryRecordForSource(record, source i)).
//! For a redirection of one input this is the record itself, field for field.
RecoveryRecord EntryRecordForSource(const RecoveryRecord& record, const SourceDescriptor& source);

//! Validate a protective-redirection transaction. Its shape is fixed.
//! With n inputs, outputs 0 to n-1 are the recovery
//! outputs, output i that of input i and of no other; the only other outputs
//! are the entry record's own carriers. Output i holds no more than input i,
//! and what input i pays as fee (its value less output i) is at most 1/n of
//! each of the two recovery fee caps of the whole transaction. One input and
//! one output is the case n = 1. `record` is the already-decoded canonical ENTRY record and
//! `carrier_vouts` the vout indexes of its recovery-record carrier outputs
//! (from ExtractRecoveryCarriers). On success accumulates the profile's
//! entry cost row into `cost_out`. On failure sets `state` with the exact
//! errors:: reason and returns false.
//!
//! Fee-only inputs. `fee_only` names, in ascending
//! order, the inputs that carry a valid second factor of their own and pay
//! only the fee: they have no recovery output. The caller (verify.cpp) takes
//! them from the claims of the factor bundle in the paired proof transaction
//! and holds each to the rules of an ordinary spend; this function does not
//! check a factor. The other inputs are the factorless ones, m in number:
//! the k-th of them, in input order, has recovery output k, wherever the
//! fee-only inputs sit. Outputs: m recovery outputs, the record's carriers,
//! and with `pair_carrier_last` the pair's carrier output as the last one.
//! What a factorless input pays as fee is at most 1/n of each cap, n
//! counting every input; the caps of the whole transaction are unchanged.
bool CheckProtectiveRedirection(const CTransaction& tx,
                                const CCoinsViewCache& view,
                                const QSAVEProductionProfile& profile,
                                const RecoveryRecord& record,
                                const std::vector<uint32_t>& carrier_vouts,
                                TxValidationState& state,
                                int64_t& cost_out,
                                const std::vector<uint32_t>& fee_only = {},
                                bool pair_carrier_last = false);

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_REDIRECT_H
