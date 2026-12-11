// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: fuzz the OP_RETURN spend-carrier extraction and canonical bundle parse
// path: ExtractQSAVECarriers -> EnforceSingleLogicalBundle ->
// ParseMinimalBundleHeader -> ParseCanonicalQSAVEBundle. These run on attacker-
// supplied transaction outputs in the consensus path, so they must never crash,
// never out-of-bounds read, and the canonical-decode results must round-trip.

#include <chainparams.h>
#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <consensus/qsave/profile.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>
#include <common/args.h>
#include <util/chaintype.h>

#include <cassert>
#include <cstdint>
#include <ios>
#include <memory>
#include <optional>
#include <vector>

using namespace QSAVE;

namespace {

//! Build a plausible 16-byte spend magic from the fuzz stream. Half the time it
//! is well-formed (the only path that yields non-empty carriers), the other half
//! is a wrong length to exercise the fail-closed branch in ExtractQSAVECarriers.
std::vector<unsigned char> ConsumeSpendMagic(FuzzedDataProvider& provider)
{
    if (provider.ConsumeBool()) {
        const std::vector<uint8_t> m = provider.ConsumeBytes<uint8_t>(QSAVE_SPEND_MAGIC_BYTES);
        std::vector<unsigned char> magic(m.begin(), m.end());
        magic.resize(QSAVE_SPEND_MAGIC_BYTES, 0); // pad if the stream ran out
        return magic;
    }
    const std::vector<uint8_t> m =
        provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 40));
    return std::vector<unsigned char>(m.begin(), m.end());
}

//! Wrap arbitrary payload bytes into an OP_RETURN data-carrier scriptPubKey.
CScript MakeOpReturn(const std::vector<unsigned char>& payload)
{
    return CScript() << OP_RETURN << payload;
}

} // namespace

FUZZ_TARGET(qsave_carrier)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    const std::vector<unsigned char> spend_magic = ConsumeSpendMagic(provider);

    // Assemble a transaction whose outputs mix:
    //  - well-formed QSAVE carriers: OP_RETURN <magic || serialized chunk>
    //  - magic-prefixed-but-malformed carriers
    //  - unrelated outputs
    // so the extractor sees both the happy path and adversarial framing.
    CMutableTransaction mtx;
    mtx.version = provider.ConsumeIntegral<int32_t>();
    mtx.nLockTime = provider.ConsumeIntegral<uint32_t>();

    const int num_outputs = provider.ConsumeIntegralInRange<int>(0, 12);
    for (int i = 0; i < num_outputs; ++i) {
        CTxOut out;
        out.nValue = 0;
        const uint8_t kind = provider.ConsumeIntegral<uint8_t>() % 4;
        switch (kind) {
        case 0: {
            // Well-formed carrier: build a chunk, serialize, prepend magic.
            qsave_spend_chunk chunk;
            chunk.magic = spend_magic;
            chunk.version = provider.ConsumeIntegral<uint16_t>();
            chunk.logical_bundle_id = ConsumeUInt256(provider);
            chunk.chunk_index = provider.ConsumeIntegral<uint16_t>();
            chunk.chunk_count = provider.ConsumeIntegral<uint16_t>();
            chunk.chunk_role = static_cast<ChunkRole>(provider.ConsumeIntegral<uint8_t>());
            chunk.binding_header_hash = ConsumeUInt256(provider);
            chunk.transport_header_hash = ConsumeUInt256(provider);
            const std::vector<uint8_t> pl =
                provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 64));
            chunk.chunk_payload.assign(pl.begin(), pl.end());
            // Sometimes set the declared length consistently, sometimes not.
            chunk.chunk_payload_length = provider.ConsumeBool()
                                             ? static_cast<uint32_t>(chunk.chunk_payload.size())
                                             : provider.ConsumeIntegral<uint32_t>();
            DataStream ser{};
            ser << chunk;
            std::vector<unsigned char> payload(UCharCast(ser.data()),
                                               UCharCast(ser.data()) + ser.size());
            out.scriptPubKey = MakeOpReturn(payload);
            break;
        }
        case 1: {
            // Magic prefix, then arbitrary (likely malformed) chunk bytes.
            std::vector<unsigned char> payload = spend_magic;
            const std::vector<uint8_t> tail =
                provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 80));
            payload.insert(payload.end(), tail.begin(), tail.end());
            out.scriptPubKey = MakeOpReturn(payload);
            break;
        }
        case 2: {
            // OP_RETURN with unrelated payload (no magic prefix).
            const std::vector<uint8_t> p =
                provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 40));
            out.scriptPubKey = MakeOpReturn(std::vector<unsigned char>(p.begin(), p.end()));
            break;
        }
        default: {
            // Arbitrary (possibly non-OP_RETURN) script.
            out.scriptPubKey = ConsumeScript(provider);
            break;
        }
        }
        mtx.vout.push_back(std::move(out));
    }

    const CTransaction tx{mtx};

    // --- Extraction must never crash on any input. ---
    const std::vector<QSAVECarrier> carriers = ExtractQSAVECarriers(tx, spend_magic);

    // Carriers are always returned in ascending vout order (header contract).
    for (size_t i = 1; i < carriers.size(); ++i) {
        assert(carriers[i - 1].carrier_output_index < carriers[i].carrier_output_index);
        assert(carriers[i].carrier_output_index < tx.vout.size());
    }

    // Determinism: extracting twice yields the same indices.
    const std::vector<QSAVECarrier> carriers2 = ExtractQSAVECarriers(tx, spend_magic);
    assert(carriers.size() == carriers2.size());
    for (size_t i = 0; i < carriers.size(); ++i) {
        assert(carriers[i].carrier_output_index == carriers2[i].carrier_output_index);
    }

    // Any carrier that retained its 16-byte magic must canonically round-trip:
    // re-serializing the parsed chunk and re-reading must reproduce the encoding.
    for (const QSAVECarrier& c : carriers) {
        if (c.chunk.magic.size() != QSAVE_SPEND_MAGIC_BYTES) continue;
        DataStream ser{};
        ser << c.chunk;
        qsave_spend_chunk reparsed{};
        try {
            SpanReader r{ser};
            r >> reparsed;
            assert(r.empty());
        } catch (const std::ios_base::failure&) {
            assert(false); // a self-serialized chunk must always decode
        }
        DataStream ser2{};
        ser2 << reparsed;
        assert(ser.size() == ser2.size());
        assert(std::equal(ser.begin(), ser.end(), ser2.begin()));
    }

    // --- The downstream parse steps must never crash; they set `reason` on
    // failure. We do not assert success (most random inputs fail), only that the
    // calls are total and produce stable results. ---
    const char* reason = nullptr;
    (void)EnforceSingleLogicalBundle(carriers, reason);

    uint16_t version = 0, proof_system_id = 0;
    uint256 activation_id;
    AggregationMode aggregation_mode = AggregationMode::PER_TRANSACTION;
    reason = nullptr;
    (void)ParseMinimalBundleHeader(carriers, version, proof_system_id, activation_id,
                                   aggregation_mode, reason);

    QSAVEBundle bundle;
    reason = nullptr;
    const bool parsed = ParseCanonicalQSAVEBundle(carriers, bundle, reason);
    if (parsed) {
        // Exercise the highest-logic carrier function (it recomputes
        // binding/transport/layout hashes, the chunk_index bijection, and per-
        // descriptor expected_proof_length). Just fuzz for crashes/UB on a parsed
        // bundle; accept/reject are both valid. Use the regtest profile's limits.
        static const std::unique_ptr<const CChainParams> params =
            CreateChainParams(ArgsManager{}, ChainType::REGTEST);
        static const std::optional<QSAVEProductionProfile> profile =
            LoadQSAVEProfile(*params);
        if (profile) {
            const char* vreason = nullptr;
            (void)ValidateCarrierLayout(bundle, carriers, *profile, vreason);
        }
        // A bundle that parses canonically must re-serialize and re-parse to an
        // identical encoding (canonical round-trip of the reassembled bundle).
        DataStream ser{};
        ser << bundle;
        QSAVEBundle bundle2{};
        try {
            SpanReader r{ser};
            r >> bundle2;
            assert(r.empty());
        } catch (const std::ios_base::failure&) {
            assert(false);
        }
        DataStream ser2{};
        ser2 << bundle2;
        assert(ser.size() == ser2.size());
        assert(std::equal(ser.begin(), ser.end(), ser2.begin()));

        // Parsing again from the same carriers is deterministic.
        QSAVEBundle bundle_again;
        const char* reason_again = nullptr;
        const bool parsed_again =
            ParseCanonicalQSAVEBundle(carriers, bundle_again, reason_again);
        assert(parsed_again);
        DataStream ser_again{};
        ser_again << bundle_again;
        assert(ser.size() == ser_again.size());
        assert(std::equal(ser.begin(), ser.end(), ser_again.begin()));
    }
}
