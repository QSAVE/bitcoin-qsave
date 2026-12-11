// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the paired proof transaction, witness-carrier design 2.
// PROVISIONAL: the carrier may change. See pair.h.

#include <consensus/qsave/pair.h>

#include <consensus/qsave/carrier.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <hash.h>
#include <serialize.h>
#include <streams.h>

#include <ios>
#include <map>

namespace QSAVE {

uint256 ComputePairCarrierFormatId(const uint256& base_carrier_format_id,
                                   uint8_t witness_version,
                                   PairPlacement placement)
{
    HashWriter h{TaggedHash("QSAVE/v1/carrier-format/paired-proof-tx")};
    h << base_carrier_format_id << witness_version << static_cast<uint8_t>(placement);
    return h.GetSHA256();
}

std::vector<unsigned char> ComputePairCarrierProgram(const uint256& network_id,
                                                     const uint256& activation_id,
                                                     const uint256& carrier_format_id)
{
    HashWriter h{TaggedHash("QSAVE/v1/pair-carrier-program")};
    h << network_id << activation_id << carrier_format_id;
    const uint256 full = h.GetSHA256();
    return std::vector<unsigned char>(full.begin(), full.end());
}

bool FinalizePairCarrierProfile(QSAVEPairCarrierProfile& pair,
                                const std::vector<unsigned char>& spend_magic)
{
    // Versions 0 and 1 are defined (BIP 141, BIP 341). Version 2 is the BIP 360
    // draft's choice and 3 was its earlier one; both are refused here so a
    // profile cannot be loaded onto them by mistake.
    if (pair.witness_version < 4 || pair.witness_version > 16) return false;
    // BIP 141: a witness program is 2 to 40 bytes.
    if (pair.program.size() < 2 || pair.program.size() > 40) return false;
    if (spend_magic.size() != QSAVE_SPEND_MAGIC_BYTES) return false;

    pair.carrier_script = CScript() << CScript::EncodeOP_N(pair.witness_version) << pair.program;
    int version = 0;
    std::vector<unsigned char> program;
    if (!pair.carrier_script.IsWitnessProgram(version, program) ||
        version != pair.witness_version || program != pair.program) {
        return false;
    }
    // OP_RETURN and a four-byte tag. With this script the proof transaction's
    // serialization without witness is 66 bytes: over the 65-byte relay
    // minimum and not the 64 bytes that are ambiguous in a Merkle tree.
    pair.proof_output_script = CScript() << OP_RETURN
                                         << std::vector<unsigned char>(spend_magic.begin(), spend_magic.begin() + 4);
    return true;
}

bool CheckPairCarrierOutputs(const CTransaction& tx,
                             const QSAVEProductionProfile& profile,
                             bool& has_carrier_out,
                             const char*& reason)
{
    has_carrier_out = false;
    if (!profile.pair.has_value()) {
        reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
        return false;
    }
    const CScript& carrier_script = profile.pair->carrier_script;
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        const CTxOut& out = tx.vout[i];
        if (out.scriptPubKey == carrier_script) {
            if (out.nValue != 0) {
                reason = errors::QSAVE_PAIR_CARRIER_VALUE_NONZERO;
                return false;
            }
            if (i + 1 != tx.vout.size()) {
                reason = errors::QSAVE_PAIR_CARRIER_NOT_LAST;
                return false;
            }
            has_carrier_out = true;
            continue;
        }
        if (IsQSAVECarrierOutput(out, profile.spend_magic) ||
            IsInQSAVESpendNamespace(out.scriptPubKey, profile.spend_magic)) {
            reason = errors::QSAVE_PAIR_OPRETURN_CARRIER;
            return false;
        }
    }
    return true;
}

bool HasPairProofTxShape(const CTransaction& proof_tx,
                         const COutPoint& carrier_outpoint,
                         const QSAVEPairCarrierProfile& pair)
{
    if (proof_tx.version != PAIR_PROOF_TX_VERSION) return false;
    if (proof_tx.nLockTime != PAIR_PROOF_TX_LOCKTIME) return false;
    if (proof_tx.vin.size() != 1) return false;
    const CTxIn& in = proof_tx.vin[0];
    if (in.prevout != carrier_outpoint) return false;
    if (!in.scriptSig.empty()) return false;
    if (in.nSequence != PAIR_PROOF_TX_SEQUENCE) return false;
    if (proof_tx.vout.size() != 1) return false;
    if (proof_tx.vout[0].nValue != 0) return false;
    if (proof_tx.vout[0].scriptPubKey != pair.proof_output_script) return false;
    return true;
}

bool ReadPairWitnessCarriers(const CTransaction& proof_tx,
                             const std::vector<unsigned char>& spend_magic,
                             const QSAVEConsensusLimits& limits,
                             std::vector<QSAVECarrier>& carriers_out,
                             const char*& reason)
{
    carriers_out.clear();
    if (proof_tx.vin.size() != 1) {
        reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
        return false;
    }
    return ReadPairWitnessItems(proof_tx.vin[0].scriptWitness.stack, spend_magic, limits, carriers_out, reason);
}

bool ReadPairWitnessItems(std::span<const std::vector<unsigned char>> stack,
                          const std::vector<unsigned char>& spend_magic,
                          const QSAVEConsensusLimits& limits,
                          std::vector<QSAVECarrier>& carriers_out,
                          const char*& reason)
{
    carriers_out.clear();
    if (spend_magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
        reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
        return false;
    }
    if (stack.empty() || stack.size() > limits.max_spend_chunks_per_tx) {
        reason = errors::QSAVE_PAIR_WITNESS_NONCANONICAL;
        return false;
    }
    carriers_out.reserve(stack.size());
    for (size_t i = 0; i < stack.size(); ++i) {
        QSAVECarrier carrier;
        carrier.carrier_output_index = static_cast<uint32_t>(i);
        try {
            SpanReader reader{stack[i]};
            reader >> carrier.chunk;
            if (!reader.empty()) {
                reason = errors::QSAVE_PAIR_WITNESS_NONCANONICAL; // bytes after the chunk
                return false;
            }
        } catch (const std::ios_base::failure&) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        if (carrier.chunk.magic != spend_magic) {
            reason = errors::MALFORMED_QSAVE_CARRIER;
            return false;
        }
        carriers_out.push_back(std::move(carrier));
    }
    const size_t n = carriers_out.size();
    for (size_t i = 0; i < n; ++i) {
        const qsave_spend_chunk& c = carriers_out[i].chunk;
        if (c.chunk_index != i || c.chunk_payload.empty()) {
            reason = errors::QSAVE_PAIR_WITNESS_NONCANONICAL;
            return false;
        }
        if (i + 1 < n) {
            const qsave_spend_chunk& next = carriers_out[i + 1].chunk;
            if (c.chunk_role == ChunkRole::PROOF_PAYLOAD && next.chunk_role == ChunkRole::BINDING_DATA) {
                reason = errors::QSAVE_PAIR_WITNESS_NONCANONICAL;
                return false;
            }
            if (c.chunk_role == next.chunk_role &&
                c.chunk_payload.size() != limits.max_chunk_payload_bytes) {
                reason = errors::QSAVE_PAIR_WITNESS_NONCANONICAL;
                return false;
            }
        }
    }
    return true;
}

bool ReadCarriedChunks(const CTransaction& tx,
                       const CTransaction* proof_tx,
                       const QSAVEProductionProfile& profile,
                       CarriedChunks& out,
                       const char*& reason)
{
    out = CarriedChunks{};
    switch (profile.carrier_kind) {
    case CarrierKind::OUTPUT_OP_RETURN:
        if (!ScanQSAVECarriers(tx, profile.spend_magic, out.chunks, reason)) return false;
        out.carrier_outputs = static_cast<uint32_t>(out.chunks.size());
        out.chunks_read = true;
        return true;
    case CarrierKind::PAIRED_PROOF_TX: {
        bool has_carrier_out = false;
        if (!CheckPairCarrierOutputs(tx, profile, has_carrier_out, reason)) return false;
        if (!has_carrier_out) {
            if (proof_tx != nullptr) {
                reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
                return false;
            }
            out.chunks_read = true; // nothing carried
            return true;
        }
        out.carrier_outputs = 1;
        if (proof_tx == nullptr) return true; // chunks_read stays false
        const COutPoint carrier_outpoint{tx.GetHash(), static_cast<uint32_t>(tx.vout.size() - 1)};
        if (!HasPairProofTxShape(*proof_tx, carrier_outpoint, *profile.pair)) {
            reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
            return false;
        }
        if (!ReadPairWitnessCarriers(*proof_tx, profile.spend_magic, profile.consensus_limits, out.chunks, reason)) {
            return false;
        }
        out.chunks_read = true;
        return true;
    }
    }
    reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
    return false;
}

bool BuildPairWitnessStack(const QSAVEBundle& bundle,
                           const std::vector<unsigned char>& spend_magic,
                           const QSAVEConsensusLimits& limits,
                           std::vector<std::vector<unsigned char>>& stack_out,
                           const char*& reason)
{
    stack_out.clear();
    std::vector<qsave_spend_chunk> chunks;
    if (!EncodeQSAVEBundleToChunks(bundle, spend_magic, /*first_carrier_vout=*/0, limits, chunks, reason)) {
        return false;
    }
    stack_out.reserve(chunks.size());
    for (const qsave_spend_chunk& chunk : chunks) {
        std::vector<unsigned char> item;
        VectorWriter w{item, 0};
        w << chunk;
        stack_out.push_back(std::move(item));
    }
    return true;
}

CMutableTransaction BuildPairProofTx(const Txid& spend_txid,
                                     uint32_t carrier_vout,
                                     const QSAVEPairCarrierProfile& pair,
                                     std::vector<std::vector<unsigned char>> stack)
{
    CMutableTransaction mtx;
    mtx.version = PAIR_PROOF_TX_VERSION;
    mtx.nLockTime = PAIR_PROOF_TX_LOCKTIME;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint{spend_txid, carrier_vout};
    mtx.vin[0].nSequence = PAIR_PROOF_TX_SEQUENCE;
    mtx.vin[0].scriptWitness.stack = std::move(stack);
    mtx.vout.emplace_back(0, pair.proof_output_script);
    return mtx;
}

bool CheckBlockPairing(const std::vector<CTransactionRef>& vtx,
                       const QSAVEProductionProfile& profile,
                       BlockPairing& pairing_out,
                       const char*& reason,
                       size_t& bad_index)
{
    const size_t n = vtx.size();
    pairing_out.proof_of.assign(n, -1);
    pairing_out.spend_of.assign(n, -1);
    bad_index = 0;
    if (!profile.pair.has_value()) {
        reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
        return false;
    }
    const QSAVEPairCarrierProfile& pair = *profile.pair;

    // Rule 1 on every transaction; remember which ones have a carrier output.
    std::map<Txid, size_t> spends; // txid -> index, for transactions with a carrier output
    for (size_t i = 0; i < n; ++i) {
        const CTransaction& tx = *vtx[i];
        bool has_carrier_out = false;
        if (!CheckPairCarrierOutputs(tx, profile, has_carrier_out, reason)) {
            bad_index = i;
            return false;
        }
        if (!has_carrier_out) continue;
        if (tx.IsCoinBase()) {
            reason = errors::QSAVE_PAIR_CARRIER_IN_COINBASE;
            bad_index = i;
            return false;
        }
        spends.emplace(tx.GetHash(), i);
    }
    if (spends.empty()) return true;

    // Rules 2 and 3: whatever spends a carrier output of this block is a proof
    // transaction, in the fixed shape, in its place.
    for (size_t i = 0; i < n; ++i) {
        const CTransaction& tx = *vtx[i];
        if (tx.IsCoinBase()) continue;
        for (const CTxIn& in : tx.vin) {
            const auto it = spends.find(in.prevout.hash);
            if (it == spends.end()) continue;
            const size_t s = it->second;
            const uint32_t carrier_vout = static_cast<uint32_t>(vtx[s]->vout.size() - 1);
            if (in.prevout.n != carrier_vout) continue; // another output of that spend
            if (!HasPairProofTxShape(tx, COutPoint{vtx[s]->GetHash(), carrier_vout}, pair)) {
                reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
                bad_index = i;
                return false;
            }
            const bool placed = (pair.placement == PairPlacement::IMMEDIATELY_AFTER) ? (i == s + 1) : (i > s);
            if (!placed) {
                reason = errors::QSAVE_PAIR_PROOF_TX_ORDER;
                bad_index = i;
                return false;
            }
            if (pairing_out.proof_of[s] != -1) {
                // A second spender of the same carrier output. The block is
                // invalid as a double spend in any case; name it here.
                reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
                bad_index = i;
                return false;
            }
            pairing_out.proof_of[s] = static_cast<int32_t>(i);
            pairing_out.spend_of[i] = static_cast<int32_t>(s);
        }
    }

    // Rule 2: no carrier output outlives its block.
    for (const auto& [txid, s] : spends) {
        if (pairing_out.proof_of[s] == -1) {
            reason = errors::QSAVE_PAIR_PROOF_TX_MISSING;
            bad_index = s;
            return false;
        }
    }
    return true;
}

} // namespace QSAVE
