// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/recovery/redirect.h>

#include <coins.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>

#include <algorithm>
#include <limits>

namespace QSAVE {
namespace recovery {

RecoveryScriptMetadata EntryMetadataFromRecord(const RecoveryRecord& record)
{
    RecoveryScriptMetadata meta;
    meta.record_version = record.recovery_record_version;
    meta.network_id = record.network_id;
    meta.activation_id = record.activation_id;
    meta.recovery_profile_id = record.recovery_profile_id;
    meta.recovery_policy_id = record.recovery_policy_id;
    meta.recovery_id = record.recovery_id;
    meta.source_set_hash = record.source_set_hash;
    return meta;
}

RecoveryRecord EntryRecordForSource(const RecoveryRecord& record, const SourceDescriptor& source)
{
    RecoveryRecord one = record;
    one.source_set_hash = SourceSetHash({source});
    one.source_classification_hash = SourceClassificationHash({source});
    one.recovery_id = ComputeRecoveryId(one);
    return one;
}

bool CheckProtectiveRedirection(const CTransaction& tx,
                                const CCoinsViewCache& view,
                                const QSAVEProductionProfile& profile,
                                const RecoveryRecord& record,
                                const std::vector<uint32_t>& carrier_vouts,
                                TxValidationState& state,
                                int64_t& cost_out,
                                const std::vector<uint32_t>& fee_only,
                                bool pair_carrier_last)
{
    const QSAVERecoveryProfile& rec = *profile.recovery;

    // Rule 2 of the entry battery: every record identity field must equal the
    // active profile's pinned value. Unknown or substituted values fail closed
    // with the existing unknown-profile-value reason.
    if (record.network_id != profile.network_id ||
        record.activation_id != profile.activation_id ||
        record.conditional_profile_hash != rec.conditional_profile_hash ||
        record.automatic_factor_registry_hash != rec.automatic_factor_registry_hash ||
        record.post_quantum_native_registry_hash != rec.post_quantum_native_registry_hash ||
        record.recovery_profile_id != rec.recovery_profile_id ||
        record.recovery_profile_hash != rec.recovery_profile_hash ||
        record.recovery_policy_id != rec.recovery_policy_id) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_UNKNOWN_PROFILE_VALUE);
    }

    // Rule 3: rebuild every source descriptor from the live view and require
    // the record's source commitments and recovery identifier to match the
    // recomputation exactly (the record binds every spent prevout).
    const size_t n = tx.vin.size();
    std::vector<SourceDescriptor> sources;
    sources.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        const Coin& coin = view.AccessCoin(tx.vin[i].prevout);
        if (coin.IsSpent()) {
            // Impossible after CheckTxInputs; treat as a binding failure
            // rather than asserting in the consensus path.
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_RECORD_BINDING_MISMATCH);
        }
        sources.push_back(BuildSourceDescriptor(rec, i, tx.vin[i], coin.out, coin.IsCoinBase()));
        // A pay-to-anchor input has no place in a transfer to recovery. It
        // has no owner, so a recovery output for it would hold a coin nobody
        // can claim; and as an input with no output it would be a second
        // kind of fee-only input, one that carries no factor, where the
        // fee-only rule admits exactly the inputs a factor claims. Refusing it
        // keeps the counting of inputs as it is: every input of a transfer is
        // either factorless with its own recovery output or claimed by a
        // factor. A keyless coin is spent in a transaction of its own.
        if (sources.back().classification == RecoveryInputClass::KEYLESS_ANCHOR) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_ENTRY_ANCHOR_INPUT);
        }
    }
    if (SourceSetHash(sources) != record.source_set_hash ||
        SourceClassificationHash(sources) != record.source_classification_hash) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_RECORD_BINDING_MISMATCH);
    }
    if (ComputeRecoveryId(record) != record.recovery_id) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_ID_MISMATCH);
    }

    // Fee-only inputs. The caller
    // names them: the inputs a factor bundle in the paired proof transaction
    // claims, each of which the spend rule holds to everything an ordinary
    // spend is held to. They have no recovery output; all they hold is fee.
    // Every other input is FACTORLESS and has its own recovery output. The
    // k-th factorless input, in the order of the inputs, has output k: the
    // fee-only inputs may sit anywhere among them and do not move an output.
    // The record's source commitments above are over EVERY input, the
    // fee-only ones included, as they always were over every spent prevout.
    if (!std::is_sorted(fee_only.begin(), fee_only.end()) ||
        std::adjacent_find(fee_only.begin(), fee_only.end()) != fee_only.end() ||
        (!fee_only.empty() && fee_only.back() >= n) ||
        (!fee_only.empty() && (!pair_carrier_last || !profile.pair.has_value()))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_BUNDLE_INVALID);
    }
    std::vector<uint32_t> factorless;
    factorless.reserve(n - fee_only.size());
    for (uint32_t i = 0; i < n; ++i) {
        if (!std::binary_search(fee_only.begin(), fee_only.end(), i)) factorless.push_back(i);
    }
    const size_t m = factorless.size();
    if (m == 0) {
        // Nothing goes to recovery: this is no redirection.
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_BUNDLE_INVALID);
    }
    // One owner script for each transfer. With more than one
    // factorless input, every factorless input spends the same scriptPubKey.
    // Assets that follow outputs and not keys (Runes, and anything else that
    // falls to the first output that is not OP_RETURN) land in recovery
    // output 0 whichever input held them. With one script, output 0 is a
    // recovery output of the same owner: the same factor, or the same claim
    // on evidence, releases it. A person who holds a victim's classical key
    // can no longer put a coin of their own first and collect the victim's
    // assets in their own recovery output. Fee-only inputs are not
    // factorless, have no output, and are not held to this.
    for (size_t k = 1; k < m; ++k) {
        if (sources[factorless[k]].script_pub_key != sources[factorless[0]].script_pub_key) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
        }
    }
    // With a factor bundle in the paired proof transaction, the transaction's
    // last output is the pair's carrier output (pair.h: value zero, the last
    // output; CheckPairCarrierOutputs has held it to that). It is the one
    // output a redirection may have beside its recovery outputs and the
    // record's own carriers, and only then.
    const uint32_t tail_outputs = pair_carrier_last ? 1 : 0;
    if (pair_carrier_last &&
        (!profile.pair.has_value() || tx.vout.empty() || tx.vout.back().nValue != 0 ||
         tx.vout.back().scriptPubKey != profile.pair->carrier_script)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }

    // The shape of a factorless transfer to recovery. Each input has its own recovery
    // output, whose script commits to that ONE source: the source-set hash of
    // its one descriptor and the recovery identifier computed from it, under
    // the record's nonce. A recovery output therefore names exactly one
    // source whatever else the transaction spends, and both owner release
    // verifiers and the pool route work on it alone. With one input the
    // per-source values are the record's own, so nothing about a redirection
    // of one coin changes.
    std::vector<CScript> expected_spk;
    expected_spk.reserve(m);
    for (uint32_t i : factorless) {
        expected_spk.push_back(RecoveryScriptPubKey(BuildRecoveryWitnessScript(
            EntryMetadataFromRecord(n == 1 ? record : EntryRecordForSource(record, sources[i])), rec)));
    }

    // The same scripts in sorted order, to look an output up in.
    std::vector<CScript> known_spk = expected_spk;
    std::sort(known_spk.begin(), known_spk.end());

    // Rule 4: classify every output. A spendable output is valid only when it
    // is byte-exactly the P2WSH of a witness script reconstructed from the
    // record + profile for one of the sources (the five-condition recognition
    // collapses into the rebuild-and-compare because keys and profile hash
    // come from the pinned profile). The only permitted non-recovery outputs
    // are the record's own zero-value carrier outputs.
    std::vector<uint32_t> recovery_vouts;
    for (uint32_t vout = 0; vout < tx.vout.size(); ++vout) {
        const CTxOut& out = tx.vout[vout];
        const bool is_carrier =
            std::find(carrier_vouts.begin(), carrier_vouts.end(), vout) != carrier_vouts.end();
        if (is_carrier) {
            if (out.nValue != 0) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
            }
            continue;
        }
        if (pair_carrier_last && vout + 1 == tx.vout.size()) continue; // checked above
        // Output k is compared with the k-th factorless input's script first,
        // which is where a well-formed redirection has it; the search of the
        // others only decides which refusal a malformed one gets.
        if ((vout < m && out.scriptPubKey == expected_spk[vout]) ||
            std::binary_search(known_spk.begin(), known_spk.end(), out.scriptPubKey)) {
            recovery_vouts.push_back(vout);
            continue;
        }
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    if (recovery_vouts.empty()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_OUTPUT_UNRECOGNIZED);
    }
    // Exactly one recovery output for each factorless input (and none for
    // a fee-only one). A coin can not be cut
    // into pieces, whatever their values (a zero-value second output
    // included): each piece could leave recovery only by a release of its
    // own, paid from that piece. Nor can several coins be paid into one
    // output.
    if (recovery_vouts.size() != m) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_ENTRY_OUTPUT_COUNT);
    }
    // In the order of the inputs: output k is the k-th factorless input's.
    // (The outputs are m in number and each is one of the m scripts, which
    // differ from one another because their sources do; so this also refuses
    // one input's script twice with another's missing.)
    for (uint32_t i = 0; i < m; ++i) {
        if (recovery_vouts[i] != i || tx.vout[i].scriptPubKey != expected_spk[i]) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_ENTRY_OUTPUT_ORDER);
        }
    }
    // Canonical carriers: the record's
    // carriers are the final outputs and are, byte for byte, the one
    // canonical encoding of the record (chunk split and push opcode). Without
    // this, one entry record would have many valid transactions, and nothing but the
    // spent inputs' own first-factor signatures would choose between them.
    // (The carriers are followed only by the pair's carrier output, where there is one.)
    uint32_t after_carriers = 0;
    if (tx.vout.size() < carrier_vouts.size() + tail_outputs ||
        !CheckCanonicalRecordCarrierRun(tx, rec.recovery_magic, RecordKind::ENTRY,
                                        EncodeEntryRecord(record),
                                        static_cast<uint32_t>(tx.vout.size() - carrier_vouts.size() - tail_outputs),
                                        after_carriers) ||
        after_carriers + tail_outputs != tx.vout.size()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
    }
    if (RecoveryOutputsHash(tx, recovery_vouts) != record.recovery_outputs_hash) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_RECORD_BINDING_MISMATCH);
    }

    // Rule 5: recovery fee caps, both limbs, checked arithmetic.
    int64_t total_in = 0;
    for (const SourceDescriptor& sd : sources) {
        if (sd.amount < 0 || total_in > std::numeric_limits<int64_t>::max() - sd.amount) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_FEE_EXCEEDED);
        }
        total_in += sd.amount;
    }
    int64_t total_out = 0;
    for (const CTxOut& out : tx.vout) {
        if (out.nValue < 0 || total_out > std::numeric_limits<int64_t>::max() - out.nValue) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                 errors::QSAVE_RECOVERY_FEE_EXCEEDED);
        }
        total_out += out.nValue;
    }
    // No merging: no output holds more than its own input. With
    // several inputs this is what keeps one owner's value out of another's
    // output, and a fee-only input's value out of every output. (With
    // one input it is total_out > total_in, which keeps the reason it had.)
    if (n > 1) {
        for (uint32_t i = 0; i < m; ++i) {
            if (tx.vout[i].nValue > sources[factorless[i]].amount) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_RECOVERY_ENTRY_VALUE_MOVED);
            }
        }
    }
    // total_in >= total_out is guaranteed by CheckTxInputs (rule 1); recompute
    // defensively rather than trusting a caller-passed fee.
    if (total_out > total_in) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    const int64_t fee = total_in - total_out;
    if (fee > rec.maximum_recovery_absolute_fee) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    const int64_t weight = GetTransactionWeight(tx); // <= MAX_BLOCK_WEIGHT
    // ceil(weight * rate / 1000) with overflow guard: weight <= 4e6 and rate
    // is profile-validated positive; the product bound is checked explicitly.
    if (rec.maximum_recovery_fee_rate > std::numeric_limits<int64_t>::max() / std::max<int64_t>(weight, 1)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    const int64_t weight_cap = (weight * rec.maximum_recovery_fee_rate + 999) / 1000;
    if (fee > weight_cap) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    // The first-satoshi rule. Number
    // the satoshis of the transaction's inputs in input order, and let the
    // outputs take them in output order, first in, first out; what no output
    // takes is the fee. For the k-th factorless input, at input index i:
    //     P = the sum of the values of inputs 0 .. i-1 (every input, fee-only
    //         ones included)
    //     Q = the sum of the values of outputs 0 .. k-1 (the recovery outputs
    //         in front of its own, which is output k)
    //     o = the value of output k
    // The input's first satoshi is number P. Output k takes numbers Q to
    // Q + o - 1. P >= Q always (each recovery output holds at most its own
    // input's value, checked above, and fee-only inputs add to P only), so
    // the first satoshi lands in output k exactly when
    //     P - Q < o.
    // P - Q is what the inputs in front paid as fee. With nothing in front
    // it is 0, and the rule says o >= 1: no recovery output is empty, and a
    // coin's own fee is its LAST satoshis. So an asset that sits on a coin's
    // first satoshi cannot be pushed into the fee or into another output by
    // an input placed in front, nor paid away whole as fee.
    {
        int64_t in_front = 0;  // P
        int64_t out_front = 0; // Q
        size_t k = 0;
        for (uint32_t i = 0; i < n; ++i) {
            if (k < m && factorless[k] == i) {
                const int64_t own = tx.vout[k].nValue;
                if (in_front - out_front >= own) {
                    return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                         errors::QSAVE_RECOVERY_ENTRY_FIRST_SATOSHI);
                }
                out_front += own;
                ++k;
            }
            in_front += sources[i].amount; // each within the money range (CheckTxInputs); the sum is total_in
        }
    }
    // The share of the fee: what input i pays (its value less its
    // output) is at most 1/n of each cap of the whole transaction, rounded
    // down. No input can be made to carry another's fee: the most one coin
    // pays beside n-1 others is no more than an equal share of the most all
    // of them may pay. The shares may be unequal below that (a small coin
    // may pay less). With one input this is the two checks above.
    // n counts the fee-only inputs too. Adding fee-only inputs makes
    // the transaction heavier and so raises its cap by weight; dividing by
    // every input keeps what a factorless coin may lose from growing with
    // them. A fee-only input has no share to check: all of its value is fee,
    // its owner authorised this exact transaction with both factors, and it
    // is inside the two caps of the whole transaction above, which are not
    // relaxed for it.
    if (n > 1) {
        const int64_t count = static_cast<int64_t>(n);
        const int64_t share_cap = std::min(rec.maximum_recovery_absolute_fee, weight_cap) / count;
        for (uint32_t i = 0; i < m; ++i) {
            // 0 <= vout[i] <= amount of its input was checked above.
            if (sources[factorless[i]].amount - tx.vout[i].nValue > share_cap) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                                     errors::QSAVE_RECOVERY_ENTRY_FEE_SHARE_EXCEEDED);
            }
        }
    }

    // The entry cost row, once for each input (each has its own source
    // hashes, identifier and script to rebuild). n is at most the number of
    // inputs a block holds, and the row is profile-validated positive.
    cost_out += rec.entry_record_cost * static_cast<int64_t>(n);
    return true;
}

} // namespace recovery
} // namespace QSAVE
