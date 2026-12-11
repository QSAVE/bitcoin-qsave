// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: fuzz the paired proof transaction (witness-carrier design 2).
// PROVISIONAL: the BIP drafts do not yet fix this carrier; it may change.
//
// Two targets. Both run on bytes a peer or a miner chooses, in the consensus
// path, so they must never crash or read out of bounds, and what they accept
// must have one encoding.
//
//   qsave_pair_proof_tx        the shape check of a proof transaction, on a
//                              deserialized transaction;
//   qsave_pair_witness_bundle  the chunk reader and the bundle parser, on a
//                              witness stack.
//
// The input format is plain (no FuzzedDataProvider), so that seeds can be
// written by the unit test (qsave_pair_carrier_tests, with
// QSAVE_PAIR_FUZZ_SEED_DIR set) and by a driver without libFuzzer:
//
//   bytes 0..15   the spend magic the reader is given. The seeds hold the
//                 magic of the regtest pair profile; a mutated magic takes
//                 the wrong-magic branches.
//   byte  16      selector: bits 0-1 chunk ceiling {80, 400, 100000, 400000},
//                 bits 2-3 chunk-count ceiling {2, 8, 2000, 8000},
//                 bit 4 (proof_tx only) use the input's own outpoint
//   rest          proof_tx: a serialized transaction with witness
//                 witness_bundle: items, each a 3-byte little-endian length
//                 and that many bytes

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <consensus/qsave/pair.h>
#include <consensus/qsave/profile.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>
#include <test/util/qsave_recovery_doubles.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <ios>
#include <optional>
#include <span>
#include <vector>

using namespace QSAVE;

namespace {

constexpr size_t HEADER_BYTES{QSAVE_SPEND_MAGIC_BYTES + 1};

struct Setup {
    std::vector<unsigned char> magic;
    QSAVEConsensusLimits limits;
    QSAVEPairCarrierProfile pair;
    //! The regtest pair profile with `limits`; what consensus validates a
    //! parsed bundle against (ValidateCarrierLayout).
    QSAVEProductionProfile profile;
    bool own_outpoint{false};
};

const QSAVEProductionProfile& BaseProfile()
{
    static const QSAVEProductionProfile profile{[] {
        // The test registry in force for the life of the process: the
        // profile's proof system is the registered lane.
        static const qsave_test::RecoveryDoublesScope doubles;
        qsave_test::ProfileOptions options;
        options.pair_carrier = true;
        options.placement = PairPlacement::IMMEDIATELY_AFTER;
        auto p = qsave_test::BuildRecoveryProfile(/*optional_height=*/0, /*mandatory_height=*/0, options);
        assert(p.has_value());
        return *p;
    }()};
    return profile;
}

std::optional<Setup> ReadSetup(std::span<const uint8_t> buffer)
{
    if (buffer.size() < HEADER_BYTES) return std::nullopt;
    Setup s;
    s.magic.assign(buffer.begin(), buffer.begin() + QSAVE_SPEND_MAGIC_BYTES);
    const uint8_t sel{buffer[QSAVE_SPEND_MAGIC_BYTES]};
    static constexpr uint32_t CHUNK[4]{80, 400, 100000, 400000};
    static constexpr uint32_t COUNT[4]{2, 8, 2000, 8000};
    s.profile = BaseProfile();
    s.profile.consensus_limits.max_bundle_bytes = 400000;
    s.profile.consensus_limits.max_chunk_payload_bytes = CHUNK[sel & 3];
    s.profile.consensus_limits.max_spend_chunks_per_tx = COUNT[(sel >> 2) & 3];
    s.limits = s.profile.consensus_limits;
    s.own_outpoint = (sel & 0x10) != 0;
    s.pair = *s.profile.pair;
    return s;
}

//! What the chunk reader accepts has one encoding, and a bundle that parses
//! from it survives a round trip through the producer.
void CheckWitness(const CTransaction& proof_tx, const Setup& s)
{
    std::vector<QSAVECarrier> carriers;
    const char* reason = nullptr;
    if (!ReadPairWitnessCarriers(proof_tx, s.magic, s.limits, carriers, reason)) {
        assert(reason != nullptr);
        return;
    }
    assert(proof_tx.vin.size() == 1);
    const auto& stack = proof_tx.vin[0].scriptWitness.stack;
    assert(!stack.empty());
    assert(carriers.size() == stack.size());
    assert(carriers.size() <= s.limits.max_spend_chunks_per_tx);
    for (size_t i = 0; i < carriers.size(); ++i) {
        assert(carriers[i].carrier_output_index == i);
        assert(carriers[i].chunk.chunk_index == i);
        assert(!carriers[i].chunk.chunk_payload.empty());
        // One encoding: the chunk serializes back to the item, byte for byte.
        std::vector<unsigned char> again;
        VectorWriter w{again, 0};
        w << carriers[i].chunk;
        assert(again == stack[i]);
    }

    reason = nullptr;
    QSAVEBundle bundle;
    if (!EnforceSingleLogicalBundle(carriers, reason) ||
        !ParseCanonicalQSAVEBundle(carriers, bundle, reason)) {
        assert(reason != nullptr);
        return;
    }
    // Parsing alone does not make a bundle consistent with its own headers;
    // consensus goes on to ValidateCarrierLayout (verify.cpp,
    // ParseAndValidateCarrier). A bundle that passes it has one encoding: the
    // producer, given the parsed bundle and the same ceilings, gives back the
    // witness it was read from, byte for byte.
    if (s.magic != s.profile.spend_magic) return;
    reason = nullptr;
    if (!ValidateCarrierLayout(bundle, carriers, s.profile, reason)) {
        assert(reason != nullptr);
        return;
    }
    std::vector<std::vector<unsigned char>> stack2;
    const char* enc_reason = nullptr;
    const bool rebuilt = BuildPairWitnessStack(bundle, s.magic, s.limits, stack2, enc_reason);
    assert(rebuilt);
    assert(stack2 == stack);
}

} // namespace

FUZZ_TARGET(qsave_pair_proof_tx)
{
    const std::optional<Setup> s = ReadSetup(buffer);
    if (!s) return;
    CMutableTransaction mtx;
    try {
        SpanReader reader{buffer.subspan(HEADER_BYTES)};
        reader >> TX_WITH_WITNESS(mtx);
    } catch (const std::ios_base::failure&) {
        return;
    }
    const CTransaction tx{mtx};

    COutPoint outpoint{Txid::FromUint256(uint256{7}), 1};
    if (s->own_outpoint && !tx.vin.empty()) outpoint = tx.vin[0].prevout;

    if (HasPairProofTxShape(tx, outpoint, s->pair)) {
        // The shape leaves nothing free but the witness: building the proof
        // transaction for this outpoint and this witness gives the same bytes.
        assert(tx.vin.size() == 1 && tx.vout.size() == 1);
        assert(tx.vin[0].prevout == outpoint);
        const CMutableTransaction rebuilt = BuildPairProofTx(
            outpoint.hash, outpoint.n, s->pair, tx.vin[0].scriptWitness.stack);
        assert(CTransaction{rebuilt}.GetWitnessHash() == tx.GetWitnessHash());
        assert(CTransaction{rebuilt}.GetHash() == tx.GetHash());
        // 66 bytes without witness: over the 65-byte minimum, not 64.
        assert(::GetSerializeSize(TX_NO_WITNESS(tx)) == 66);
        // No other outpoint has this proof transaction.
        assert(!HasPairProofTxShape(tx, COutPoint{outpoint.hash, outpoint.n + 1}, s->pair));
    }
    if (tx.vin.size() == 1) CheckWitness(tx, *s);

    // Rules 1 and 2 on a block made of this transaction and a spend it may
    // or may not belong to: no crash, and a reason on every failure.
    const QSAVEProductionProfile& profile = s->profile;
    bool has_carrier_out = false;
    const char* reason = nullptr;
    if (!CheckPairCarrierOutputs(tx, profile, has_carrier_out, reason)) assert(reason != nullptr);
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vout.emplace_back(0, CScript() << OP_TRUE);
    CMutableTransaction spend;
    spend.vin.resize(1);
    spend.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{3}), 0};
    spend.vout.emplace_back(1000, CScript() << OP_TRUE);
    spend.vout.emplace_back(0, s->pair.carrier_script);
    const std::vector<CTransactionRef> vtx{MakeTransactionRef(coinbase), MakeTransactionRef(spend), MakeTransactionRef(tx)};
    BlockPairing pairing;
    size_t bad = 0;
    reason = nullptr;
    if (CheckBlockPairing(vtx, profile, pairing, reason, bad)) {
        assert(pairing.proof_of.size() == vtx.size() && pairing.spend_of.size() == vtx.size());
        // The spend has a carrier output, so the block is valid only if the
        // fuzzed transaction is its proof transaction.
        assert(pairing.proof_of[1] == 2 && pairing.spend_of[2] == 1);
        assert(HasPairProofTxShape(tx, COutPoint{CTransaction{spend}.GetHash(), 1}, s->pair));
    } else {
        assert(reason != nullptr);
        assert(bad < vtx.size());
    }
}

FUZZ_TARGET(qsave_pair_witness_bundle)
{
    const std::optional<Setup> s = ReadSetup(buffer);
    if (!s) return;
    std::vector<std::vector<unsigned char>> stack;
    size_t pos = HEADER_BYTES;
    while (pos + 3 <= buffer.size() && stack.size() < 9000) {
        const size_t len = buffer[pos] | (size_t{buffer[pos + 1]} << 8) | (size_t{buffer[pos + 2]} << 16);
        pos += 3;
        const size_t take = std::min(len, buffer.size() - pos);
        stack.emplace_back(buffer.begin() + pos, buffer.begin() + pos + take);
        pos += take;
    }
    const CMutableTransaction proof = BuildPairProofTx(Txid::FromUint256(uint256{5}), 1, s->pair, stack);
    const CTransaction proof_tx{proof};
    assert(HasPairProofTxShape(proof_tx, COutPoint{Txid::FromUint256(uint256{5}), 1}, s->pair));
    CheckWitness(proof_tx, *s);
}
